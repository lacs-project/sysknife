//! `sysknife history` prints a table for people and JSON under `--json` (#959).
//!
//! Driven through the real binary because the flag was lost in `dispatch`,
//! between the parser and `run_history`, where no unit test of either one looks.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

const TRANSACTION_ID: &str = "7062d85c-3b1e-7c44-9a53-0f6d2b8e41aa";
const CREATED_AT: &str = "2026-12-20T09:15:30.250Z";
const TABLE: &str = "Transaction history (1 entries):\n\n  7062d85c  GetDiskUsage  succeeded";

/// Answers both history requests: the typed `query_history` and the
/// `ListJobHistory` action whose text the daemon formats itself.
struct FakeDaemon {
    dir: tempfile::TempDir,
    requests: Arc<Mutex<Vec<Value>>>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl FakeDaemon {
    fn start(entries: Value) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("daemon.sock")).unwrap();
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let seen = Arc::clone(&requests);
        let stopped = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("accept: {e}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut size = [0; 4];
                if stream.read_exact(&mut size).is_err() {
                    continue;
                }
                let mut bytes = vec![0; u32::from_le_bytes(size) as usize];
                if stream.read_exact(&mut bytes).is_err() {
                    continue;
                }
                let req: Value = serde_json::from_slice(&bytes).unwrap();
                let response = match req["type"].as_str() {
                    Some("query_history") => json!({
                        "type": "history_response",
                        "request_id": req["request_id"],
                        "entries": entries,
                    }),
                    Some("query_action") => json!({
                        "type": "query_action_response",
                        "request_id": req["request_id"],
                        "output": TABLE,
                    }),
                    other => panic!("unexpected request type {other:?}"),
                };
                seen.lock().unwrap().push(req);
                let response = serde_json::to_vec(&response).unwrap();
                let _ = stream.write_all(&(response.len() as u32).to_le_bytes());
                let _ = stream.write_all(&response);
            }
        });

        Self {
            dir,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_sysknife"))
            .env_clear()
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.dir.path())
            .env("XDG_DATA_HOME", self.dir.path())
            .env("SYSKNIFE_SOCKET", self.dir.path().join("daemon.sock"))
            .args(args)
            .output()
            .expect("the sysknife binary runs")
    }

    /// The requests received, after shutting the daemon down so the list is final.
    fn finish(mut self) -> Vec<Value> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            handle.join().unwrap();
        }
        std::mem::take(&mut *self.requests.lock().unwrap())
    }
}

fn one_entry() -> Value {
    json!([{
        "transaction_id": TRANSACTION_ID,
        "action_name": "GetDiskUsage",
        "risk_level": "low",
        "status": "succeeded",
        "summary": "GetDiskUsage preview (low-risk)",
        "created_at": CREATED_AT,
    }])
}

fn stdout_of(out: &Output) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout.clone()).unwrap()
}

#[test]
fn json_history_prints_every_field_of_the_entries() {
    let daemon = FakeDaemon::start(one_entry());
    let out = daemon.run(&["--json", "history"]);
    let requests = daemon.finish();

    let stdout = stdout_of(&out);
    let printed: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("stdout must be one JSON document ({e}):\n{stdout}"));
    // The table cuts the id to 8 characters and has no timestamp or risk level.
    assert_eq!(printed, one_entry());
    assert_eq!(requests.len(), 1);
}

#[test]
fn json_history_without_entries_prints_an_empty_array() {
    let daemon = FakeDaemon::start(json!([]));
    let out = daemon.run(&["history", "--json"]);
    daemon.finish();

    assert_eq!(stdout_of(&out), "[]\n");
}

#[test]
fn plain_history_still_prints_the_table() {
    let daemon = FakeDaemon::start(one_entry());
    let out = daemon.run(&["history"]);
    daemon.finish();

    assert_eq!(stdout_of(&out), format!("{TABLE}\n"));
}

#[test]
fn both_formats_send_the_same_filters() {
    let filters = [
        "history",
        "--limit",
        "5",
        "--status",
        "rolled_back",
        "--action",
        "InstallPackages",
        "--since",
        "2026-01-15T12:30:00+02:00",
    ];
    let daemon = FakeDaemon::start(one_entry());
    stdout_of(&daemon.run(&filters));
    stdout_of(&daemon.run(&[&["--json"], &filters[..]].concat()));
    let requests = daemon.finish();

    let [table, json] = &requests[..] else {
        panic!("expected one request per run, got {requests:?}");
    };
    // The cutoff in UTC, not the string from the command line.
    assert_eq!(json["since"], "2026-01-15T10:30:00Z");
    assert_eq!(json["limit"], 5);
    assert_eq!(json["status_filter"], "rolled_back");
    assert_eq!(json["action_filter"], "InstallPackages");
    for key in ["limit", "status_filter", "action_filter", "since"] {
        assert_eq!(json[key], table["params"][key], "{key}");
    }
}

#[test]
fn json_history_reports_a_daemon_error_on_stderr() {
    // Entries of the wrong shape stand in for a daemon the CLI cannot read.
    let daemon = FakeDaemon::start(json!([{ "transaction_id": 7 }]));
    let out = daemon.run(&["--json", "history"]);
    daemon.finish();

    assert_eq!(out.status.code(), Some(4));
    assert!(out.stdout.is_empty(), "stdout must stay parseable");
    assert!(!out.stderr.is_empty());
}
