//! `query_state` reports the daemon's audit-key fingerprint (#619).
//!
//! The fingerprint is what lets a client pin the key it is talking to. The whole
//! property rests on the value being recomputable from the `.pub` file an
//! operator already has, so this test does **not** call the new helper to decide
//! what the answer should be: it reads `<db_dir>/audit-key.pub`, hex-decodes the
//! 32 raw Ed25519 bytes, hashes them with a fresh `Sha256`, and compares. An
//! implementation that hashed the private seed, the hex string, or a decoy key
//! would still pass a test that asked the helper twice, and would silently pin
//! the wrong thing.

use std::io;
use std::sync::Arc;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sysknife_daemon::dispatcher::connection_handler_with_executor;
use sysknife_daemon::executor::{ActionExecutor, ExecutionOutput, ExecutorError};
use sysknife_daemon::state::{DaemonConfig, DaemonState};
use sysknife_daemon::state_collector::CommandRunner;
use sysknife_daemon::transport::{framing::FramedStream, listen::ListenTarget};
use tempfile::tempdir;
use tokio::net::UnixStream;

struct MockRunner;

impl CommandRunner for MockRunner {
    fn run(&self, _program: &str, _args: &[&str]) -> Result<String, io::Error> {
        Ok(String::new())
    }
}

struct MockExecutor;

#[async_trait::async_trait]
impl ActionExecutor for MockExecutor {
    async fn execute(
        &self,
        _spec: &sysknife_daemon::actions::ActionSpec,
    ) -> Result<ExecutionOutput, ExecutorError> {
        Ok(ExecutionOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
        })
    }
}

/// SHA-256 of the 32 raw public key bytes, computed without touching the code
/// under test.
fn expected_fingerprint(pub_path: &std::path::Path) -> String {
    let raw = std::fs::read_to_string(pub_path).expect("<key>.pub must exist");
    let key_hex = raw.trim();
    assert_eq!(
        key_hex.len(),
        64,
        "the .pub file is 64 hex chars of a 32-byte key, got {key_hex:?}"
    );
    let bytes = hex::decode(key_hex).expect("the .pub file is hex");
    assert_eq!(bytes.len(), 32, "32 raw Ed25519 public key bytes");
    hex::encode(Sha256::digest(&bytes))
}

async fn query_state_against(state: DaemonState) -> Value {
    let (client, server) = UnixStream::pair().unwrap();
    let runner: Arc<dyn CommandRunner + Send + Sync> = Arc::new(MockRunner);
    let executor: Arc<dyn ActionExecutor> = Arc::new(MockExecutor);
    let caller = sysknife_daemon::auth::CallerAttribution::from_peer_uid(
        1000,
        sysknife_types::CallerRole::Observer,
    );
    tokio::spawn(async move {
        connection_handler_with_executor(server, state, runner, executor, caller).await;
    });

    let mut framed = FramedStream::new(client);
    let req = serde_json::to_vec(&json!({
        "type": "query_state",
        "request_id": "fingerprint-test",
    }))
    .unwrap();
    framed.send(&req).await.unwrap();
    let raw = framed.recv().await.unwrap();
    serde_json::from_slice(&raw).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn query_state_reports_the_sha256_fingerprint_of_the_pub_file() {
    let dir = tempdir().unwrap();
    let config = DaemonConfig::new(
        ListenTarget::Unix(dir.path().join("daemon.sock")),
        dir.path().join("daemon.sqlite"),
    );
    let state = DaemonState::open(config).unwrap();

    // The key the daemon loaded lives beside the database; the `.pub` sibling is
    // written once, at generation.
    let pub_path = dir.path().join("audit-key.pub");
    let expected = expected_fingerprint(&pub_path);

    let resp = query_state_against(state).await;
    assert_eq!(resp["type"], "state_response", "unexpected reply: {resp}");
    let reported = resp["state"]["audit_key_fingerprint"]
        .as_str()
        .unwrap_or_else(|| {
            panic!(
                "the daemon must report the fingerprint, got state: {}",
                resp["state"]
            )
        });

    assert_eq!(
        reported, expected,
        "the fingerprint must be the SHA-256 of the 32 raw public key bytes"
    );
    assert_eq!(reported.len(), 64, "lowercase hex of a 32-byte digest");
    assert!(
        reported
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "lowercase hex only, got {reported:?}"
    );
    assert_ne!(
        reported,
        std::fs::read_to_string(&pub_path).unwrap().trim(),
        "the fingerprint is a hash of the key, never the key itself"
    );
}
