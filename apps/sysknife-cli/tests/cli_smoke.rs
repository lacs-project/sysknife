//! T1 — end-to-end smoke tests for the `sysknife` binary via `assert_cmd`.
//!
//! Before this batch, the binary had **zero** integration tests — every
//! argparse change, every `main.rs` wiring tweak, every stdout/stderr
//! stream confusion shipped undetected and surfaced as production bugs.
//! These tests boot the actual compiled binary (no mocking, no library
//! short-circuit) and exercise the failure surfaces a user is most
//! likely to hit:
//!
//!   1. `--help` returns 0 and prints something that mentions every
//!      top-level subcommand.
//!   2. `doctor` against an unreachable daemon returns non-zero and
//!      writes the failure to stderr while leaving stdout empty; with
//!      `--json` the failure envelope goes to stdout instead, because
//!      that is what automation parses.
//!   3. `history --since "not-a-timestamp"` returns non-zero with a
//!      clear error rather than panicking.
//!   4. Unknown subcommands surface as clap usage errors.
//!
//! All tests set `SYSKNIFE_SOCKET` to a non-existent absolute path so
//! the daemon-touching commands fail fast with a connection error
//! instead of trying the production `/run/sysknife/daemon.sock`.

use assert_cmd::prelude::*;
use predicates::prelude::*;
use std::process::Command;
use std::sync::Arc;
use sysknife_daemon::audit_chain::{AuditKey, ChainRow};
use sysknife_daemon::auth::CallerPrincipal;
use sysknife_daemon::transactions::{NewTransaction, TransactionStore};
use sysknife_types::{CallerRole, RiskLevel};

/// Path the CLI tries to connect to in tests — points at a directory we
/// own so the failure mode is "ENOENT" rather than "ECONNREFUSED on a
/// stale socket".
fn fake_socket(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("does-not-exist.sock")
}

fn cli() -> Command {
    Command::cargo_bin("sysknife").expect("sysknife binary builds")
}

#[test]
fn fleet_hosts_rejects_an_empty_inventory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inventory.toml");
    std::fs::write(&path, "").unwrap();
    cli()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .args(["fleet", "hosts"])
        .arg(path)
        .assert()
        .code(4)
        .stderr(predicate::str::contains("inventory has no hosts"));
}

#[test]
fn fleet_hosts_prints_all_hosts_without_connecting() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("inventory.toml");
    let hosts: Vec<_> = (1..=3)
        .map(|i| {
            serde_json::json!({
                "name": format!("web-{i}"),
                "socket": format!("unix:///missing/web-{i}.sock"),
                "key": format!("{i:064x}"),
            })
        })
        .collect();
    let contents = hosts
        .iter()
        .map(|h| {
            format!(
                "[[host]]\nname = {}\nsocket = {}\nkey = {}\n",
                h["name"], h["socket"], h["key"]
            )
        })
        .collect::<String>();
    std::fs::write(&path, contents).unwrap();
    let output = cli()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .args(["fleet", "hosts"])
        .arg(&path)
        .arg("--json")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output).unwrap(),
        serde_json::json!(hosts)
    );
    cli()
        .args(["fleet", "hosts"])
        .arg(path)
        .assert()
        .success()
        .stdout(predicate::str::contains("web-1"))
        .stdout(predicate::str::contains("web-3"))
        .stdout(predicate::str::contains(format!("{:064x}", 1)).not());
}

#[test]
fn help_lists_every_top_level_subcommand() {
    let output = cli()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("doctor"))
        .stdout(predicate::str::contains("history"))
        .stdout(predicate::str::contains("audit"))
        .stdout(predicate::str::contains("mcp-server"))
        .stdout(predicate::str::contains("completions"))
        .stdout(predicate::str::contains("daemon work may continue"));
    drop(output);
}

#[test]
fn unknown_subcommand_via_clap_usage_error() {
    // clap's external-subcommand mechanism turns any unknown first arg
    // into the free-form intent, so `sysknife nonsense-command` goes
    // through the planning path. To force a clap error we use an
    // unknown FLAG instead.
    cli()
        .arg("--no-such-flag")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unexpected").or(predicate::str::contains("unknown")));
}

#[test]
fn doctor_fails_loudly_when_daemon_socket_is_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    cli()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .arg("doctor")
        .assert()
        .failure()
        // The stream matters: automation parses stdout for the `--json` form,
        // so a diagnostic that leaks onto stdout corrupts it. Assert the
        // failure text lands on stderr and that stdout stays clean.
        .stderr(predicate::str::contains("daemon"))
        .stdout(predicate::str::is_empty());
}

#[test]
fn doctor_json_failure_goes_to_stdout_not_stderr() {
    // The counterpart contract: with `--json`, the machine-readable failure
    // envelope belongs on stdout so automation can parse it. Without this,
    // nothing pins which stream carries which form.
    let dir = tempfile::tempdir().unwrap();
    cli()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .args(["doctor", "--json"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("\"ok\":false"));
}

#[test]
fn doctor_missing_provider_key_still_reports_json() {
    // With the provider set but its key missing, `doctor` used to bail at
    // BrainConfig::from_env() before ever contacting the daemon — stdout
    // was empty and `--json` consumers got nothing to parse.
    // After the fix the daemon is checked first, the config error goes into
    // a `warnings` array, and provider/model read "unknown".
    let dir = tempfile::tempdir().unwrap();
    let out = cli()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .env("SYSKNIFE_LLM_PROVIDER", "anthropic")
        .env_remove("ANTHROPIC_API_KEY")
        .args(["--json", "doctor"])
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).expect("stdout must be valid JSON");
    assert_eq!(json["ok"], false);
    assert_eq!(json["provider"], "unknown");
    assert_eq!(json["model"], "unknown");
    let warnings = json["warnings"]
        .as_array()
        .expect("warnings must be an array");
    assert!(
        warnings.iter().any(|w| {
            let s = w.as_str().unwrap_or_default();
            s.contains("brain config") || s.contains("API_KEY")
        }),
        "warnings should mention the config error: {warnings:?}",
    );
}

#[test]
fn history_rejects_unknown_status_before_opening_the_socket() {
    let dir = tempfile::tempdir().unwrap();
    cli()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .arg("history")
        .arg("--status")
        .arg("Succeeded")
        .assert()
        // clap's usage error, as for a bad `--max-risk`. Code 4 would mean the
        // value got as far as the daemon connection.
        .code(2)
        .stderr(predicate::str::contains("--status").and(predicate::str::contains("succeeded")));
}

#[test]
fn history_rejects_unparseable_since_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    cli()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .arg("history")
        .arg("--since")
        .arg("not-a-timestamp")
        .assert()
        // The specific code is the contract, not merely "non-zero": a bad
        // `--since` is a config/usage error (4), and automation distinguishes
        // that from an execution failure (2) or a rejected plan (1).
        .code(4);
}

#[test]
fn audit_verify_exits_with_code_2_when_the_key_file_is_missing() {
    // `run_audit_verify` documents 0 = intact, 1 = tampered, 2 = could not
    // verify, and warns that "a CI pipeline expecting 0 or 1 must not
    // silently pass on a missing key file". Nothing pinned that: the only
    // exit-code coverage was `error.rs`'s pure mapping test, which cannot
    // catch the binary collapsing 2 into 0 or 1.
    let dir = tempfile::tempdir().unwrap();
    cli()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .env("XDG_DATA_HOME", dir.path())
        .env("HOME", dir.path())
        .args(["audit", "verify", "--pubkey"])
        .arg(dir.path().join("no-such-key.pub"))
        .assert()
        .code(2);
}

fn audit_fixture_cli(dir: &tempfile::TempDir) -> Command {
    let mut command = cli();
    command
        .env("SYSKNIFE_SOCKET", fake_socket(dir))
        .env("SYSKNIFE_DATABASE_PATH", dir.path().join("daemon.sqlite"))
        .env_remove("SYSKNIFE_CHECKPOINT_DB")
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .env("XDG_DATA_HOME", dir.path())
        .args(["audit", "verify", "--pubkey"])
        .arg(dir.path().join("audit-key.pub"));
    command
}

fn assert_empty_unanchored_store_is_inconclusive(dir: &tempfile::TempDir) {
    for json in [false, true] {
        let mut command = audit_fixture_cli(dir);
        if json {
            command.arg("--json");
        }
        let output = command.output().expect("run audit verify on empty store");
        assert_eq!(
            output.status.code(),
            Some(2),
            "json={json}; stdout: {}; stderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if json {
            let report: serde_json::Value =
                serde_json::from_slice(&output.stdout).expect("one JSON report");
            assert_eq!(report["status"], "cannot_verify");
            assert_eq!(report["chain"]["rows_checked"], 0);
            assert_eq!(report["approval_events"]["rows_checked"], 0);
            assert_eq!(report["rows_censused"], 0);
            assert_eq!(report["audit_anchor"]["configured"], false);
        } else {
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(text.starts_with("CANNOT VERIFY:"), "{text}");
            assert!(text.contains("empty"), "{text}");
            assert!(!text.starts_with("OK:"), "{text}");
        }
    }
}

#[test]
fn audit_verify_fresh_empty_unanchored_store_is_inconclusive() {
    let dir = tempfile::tempdir().expect("create audit fixture");
    let key =
        AuditKey::load_or_generate(&dir.path().join("audit-key")).expect("generate audit key");
    let store = TransactionStore::open_with_key(dir.path().join("daemon.sqlite"), Arc::new(key))
        .expect("create fresh empty store");
    assert!(store.fetch_chain_rows().unwrap().is_empty());
    assert!(store.fetch_event_rows().unwrap().is_empty());
    drop(store);
    assert_empty_unanchored_store_is_inconclusive(&dir);
}

#[test]
fn audit_verify_erased_recreated_empty_unanchored_store_is_inconclusive() {
    let dir = tempfile::tempdir().expect("create audit fixture");
    let db_path = dir.path().join("daemon.sqlite");
    let key = AuditKey::load_or_generate(&dir.path().join("audit-key"))
        .expect("generate retained audit key");
    let store = TransactionStore::open_with_key(&db_path, Arc::new(key.clone()))
        .expect("create populated audit store");
    store
        .record(NewTransaction {
            request_id: "erased-store".to_string(),
            request_hash: "erased-store-hash".to_string(),
            action_name: "UpdateSystem".to_string(),
            risk_level: RiskLevel::High,
            summary: "Synthetic audit fixture; no action is executed".to_string(),
            warnings: vec![],
            caller_role: CallerRole::Dev,
            caller_principal: CallerPrincipal::Uid(1000),
        })
        .expect("record signed fixture row");
    assert_eq!(store.fetch_chain_rows().unwrap().len(), 1);
    drop(store);
    let output = audit_fixture_cli(&dir).arg("--json").output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "intact");
    assert_eq!(report["chain"]["rows_checked"], 1);

    // Erase this test's database, retaining the same public/private key pair.
    // The readable replacement is indistinguishable from a fresh empty store.
    std::fs::remove_file(&db_path).expect("erase isolated fixture database");
    let store = TransactionStore::open_with_key(&db_path, Arc::new(key))
        .expect("recreate readable empty store");
    assert!(store.fetch_chain_rows().unwrap().is_empty());
    assert!(store.fetch_event_rows().unwrap().is_empty());
    drop(store);
    assert_empty_unanchored_store_is_inconclusive(&dir);
}

#[test]
fn audit_verify_exit_code_prefers_broken_chain_to_inconclusive_anchor() {
    let dir = tempfile::tempdir().expect("create CLI fixture directory");
    let db_path = dir.path().join("daemon.sqlite");
    let key =
        AuditKey::load_or_generate(&dir.path().join("audit-key")).expect("generate audit key");
    let store = TransactionStore::open_with_key(&db_path, Arc::new(key.clone()))
        .expect("create audit store");
    store
        .record(NewTransaction {
            request_id: "broken-chain-exit-code".to_string(),
            request_hash: "broken-chain-exit-code-hash".to_string(),
            action_name: "UpdateSystem".to_string(),
            risk_level: RiskLevel::High,
            summary: "Upgrade the system".to_string(),
            warnings: vec![],
            caller_role: CallerRole::Dev,
            caller_principal: CallerPrincipal::Uid(1000),
        })
        .expect("record audit row");
    drop(store);

    let wrong_key_path = dir.path().join("wrong-audit-key");
    let wrong_key = AuditKey::load_or_generate(&wrong_key_path).expect("generate mismatched key");
    assert_ne!(key.verifying_key_hex(), wrong_key.verifying_key_hex());

    cli()
        .env("SYSKNIFE_DATABASE_PATH", &db_path)
        .env("SYSKNIFE_CHECKPOINT_DB", "not-a-postgres-url")
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .args(["audit", "verify", "--pubkey"])
        .arg(dir.path().join("wrong-audit-key.pub"))
        .assert()
        // The wrong public key makes the local chain Broken (1), while the
        // unusable configured anchor is CannotVerify (2). A break must win.
        .code(1);
}

#[tokio::test]
#[ignore = "live Postgres; set SYSKNIFE_TEST_POSTGRES_URL and run with --ignored"]
async fn audit_verify_exits_with_code_1_when_anchor_is_truncated() {
    use sqlx_postgres::{PgConnectOptions, PgPoolOptions};
    use std::str::FromStr;
    use sysknife_daemon::audit_chain::resolve_audit_key_path;
    use sysknife_daemon::checkpoint_sink::{CheckpointSink, PostgresCheckpointSink};

    let required = std::env::var_os("SYSKNIFE_REQUIRE_POSTGRES").is_some();
    let url = std::env::var("SYSKNIFE_TEST_POSTGRES_URL")
        .ok()
        .filter(|url| !url.is_empty());
    let Some(url) = url else {
        assert!(
            !required,
            "SYSKNIFE_REQUIRE_POSTGRES is set but SYSKNIFE_TEST_POSTGRES_URL is unset"
        );
        return;
    };
    assert!(
        url.contains("sysknife_test"),
        "refusing destructive integration test against a non-test database"
    );

    const SCHEMA: &str = "cli_smoke_anchor_exit";
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(PgConnectOptions::from_str(&url).expect("valid test URL"))
        .await
        .expect("connect for schema setup");
    for statement in [
        format!("DROP SCHEMA IF EXISTS {SCHEMA} CASCADE"),
        format!("CREATE SCHEMA {SCHEMA}"),
    ] {
        sqlx_core::query::query(sqlx_core::sql_str::AssertSqlSafe(statement))
            .execute(&admin)
            .await
            .expect("prepare isolated schema");
    }
    let separator = if url.contains('?') { '&' } else { '?' };
    let scoped_url = format!("{url}{separator}options=-csearch_path%3D{SCHEMA}");

    let dir = tempfile::tempdir().expect("create CLI fixture directory");
    let db_path = dir.path().join("daemon.sqlite");
    let key =
        AuditKey::load_or_generate(&resolve_audit_key_path(&db_path)).expect("generate audit key");
    let store = TransactionStore::open_with_key(&db_path, Arc::new(key.clone()))
        .expect("create audit store");
    store
        .record(NewTransaction {
            request_id: "anchor-exit-code".to_string(),
            request_hash: "anchor-exit-code-hash".to_string(),
            action_name: "UpdateSystem".to_string(),
            risk_level: RiskLevel::High,
            summary: "Upgrade the system".to_string(),
            warnings: vec![],
            caller_role: CallerRole::Dev,
            caller_principal: CallerPrincipal::Uid(1000),
        })
        .expect("record intact local chain");
    drop(store);

    let sink = PostgresCheckpointSink::connect(&scoped_url)
        .await
        .expect("connect checkpoint sink");
    sink.append(&key.sign_checkpoint(2, "anchored-tip-beyond-local-chain", "2026-09-02T12:00:00Z"))
        .await
        .expect("store checkpoint beyond the local tip");
    drop(sink);

    let output = cli()
        .env("SYSKNIFE_DATABASE_PATH", &db_path)
        .env("SYSKNIFE_CHECKPOINT_DB", &scoped_url)
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .args(["audit", "verify", "--json"])
        .output()
        .expect("run audit verify");

    sqlx_core::query::query(sqlx_core::sql_str::AssertSqlSafe(format!(
        "DROP SCHEMA {SCHEMA} CASCADE"
    )))
    .execute(&admin)
    .await
    .expect("drop isolated schema");

    assert_eq!(
        output.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let doc: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("--json emits one document");
    assert_eq!(
        doc["status"],
        "broken",
        "the --json verdict must reflect the anchor: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn audit_export_emits_the_stored_rows_as_parseable_json() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("daemon.sqlite");
    let key = Arc::new(AuditKey::load_or_generate(&dir.path().join("audit-key")).unwrap());
    let store = TransactionStore::open_with_key(&db_path, key).unwrap();
    for request_id in ["req-1", "req-2"] {
        store
            .record(NewTransaction {
                request_id: request_id.to_string(),
                request_hash: format!("hash-{request_id}"),
                action_name: "UpdateSystem".to_string(),
                risk_level: RiskLevel::High,
                summary: "Upgrade the system".to_string(),
                warnings: vec![],
                caller_role: CallerRole::Dev,
                caller_principal: CallerPrincipal::Uid(1000),
            })
            .unwrap();
    }
    let stored = store.fetch_chain_rows().unwrap();
    drop(store);

    let output = cli()
        .env("SYSKNIFE_DATABASE_PATH", &db_path)
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .args(["audit", "export", "--limit", "1"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["version"], 1);
    assert_eq!(document["partial"], true);
    assert!(document["events"].is_array());
    let exported: Vec<ChainRow> = serde_json::from_value(document["chain"].clone()).unwrap();
    assert_eq!(exported.len(), 1);
    assert_eq!(exported[0], stored[0]);
    assert_eq!(
        exported[0].chain_hash.as_bytes(),
        stored[0].chain_hash.as_bytes()
    );
}

#[test]
fn audit_export_rejects_an_invalid_since_timestamp() {
    let dir = tempfile::tempdir().unwrap();
    cli()
        .env("SYSKNIFE_DATABASE_PATH", dir.path().join("unused.sqlite"))
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .args(["audit", "export", "--since", "not-a-timestamp"])
        .assert()
        .code(4)
        .stderr(predicate::str::contains("--since"));
}

/// Missing checkpoint configuration has the same exit code as invalid audit
/// export configuration, before any key, database, or daemon is consulted.
#[test]
fn audit_checkpoint_without_a_database_is_a_configuration_error() {
    let dir = tempfile::tempdir().unwrap();
    cli()
        .env_clear()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .env("XDG_CONFIG_HOME", dir.path())
        .env("XDG_DATA_HOME", dir.path())
        .env("HOME", dir.path())
        .args(["audit", "checkpoint"])
        .assert()
        .code(4)
        .stderr(predicate::str::contains("config/daemon error"))
        .stderr(predicate::str::contains(
            "no checkpoint database configured",
        ))
        .stdout(predicate::str::is_empty());

    // Once an external checkpoint database is configured, checkpointing must
    // read the same selected audit store as verify/export before connecting to
    // the sink. The deliberately invalid sink URL lets the test distinguish a
    // local-store lookup failure from reaching the external connection step.
    let db_path = dir.path().join("system-daemon.sqlite");
    let key_path = sysknife_daemon::audit_chain::resolve_audit_key_path(&db_path);
    let key = AuditKey::load_or_generate(&key_path).expect("create selected audit key");
    drop(
        TransactionStore::open_with_key(&db_path, Arc::new(key))
            .expect("create selected audit database"),
    );
    cli()
        .env_clear()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .env("SYSKNIFE_DATABASE_PATH", &db_path)
        .env("SYSKNIFE_CHECKPOINT_DB", "not-a-postgres-url")
        .env("XDG_CONFIG_HOME", dir.path())
        .env("XDG_DATA_HOME", dir.path())
        .env("HOME", dir.path())
        .args(["audit", "checkpoint"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "connecting to checkpoint database failed",
        ));
}

/// An empty intent fails inside the planner before any provider request, so
/// this pins the real process's planning-failure exit without an LLM service.
#[test]
fn a_blank_intent_returns_the_planning_failure_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    cli()
        .env_clear()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .env("XDG_CONFIG_HOME", dir.path())
        .env("XDG_DATA_HOME", dir.path())
        .env("HOME", dir.path())
        .env("SYSKNIFE_LLM_PROVIDER", "ollama")
        .env("SYSKNIFE_LLM_MODEL", "test-model")
        .args(["--dry-run", " "])
        .assert()
        .code(3)
        .stderr(predicate::str::contains("planning failed"))
        .stdout(predicate::str::is_empty());
}

#[test]
fn a_flag_after_the_intent_is_a_usage_error_before_planning() {
    let dir = tempfile::tempdir().unwrap();
    cli()
        .env_clear()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .env("XDG_CONFIG_HOME", dir.path())
        .env("XDG_DATA_HOME", dir.path())
        .env("HOME", dir.path())
        .env("SYSKNIFE_LLM_PROVIDER", "ollama")
        .env("SYSKNIFE_LLM_MODEL", "test-model")
        // Nothing listens on port 9, so a run that gets to planning exits 3.
        .env("SYSKNIFE_OLLAMA_URL", "http://127.0.0.1:9")
        .args(["--yes", "check disk usage", "--dry-run"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "'--dry-run' is a flag of sysknife",
        ))
        .stderr(predicate::str::contains("planning").not())
        .stdout(predicate::str::is_empty());
}

/// A listening TCP socket completes the local provider's connection but never
/// returns an HTTP response. No real provider or daemon can be contacted.
#[test]
fn a_planning_timeout_does_not_claim_an_execution_failure() {
    let dir = tempfile::tempdir().unwrap();
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let provider_url = format!("http://{}", listener.local_addr().unwrap());
    let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel();
    let accept_thread = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(8);
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    accepted_tx
                        .send(Ok(stream))
                        .expect("send accepted provider connection");
                    return;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if stop_rx.try_recv().is_ok() {
                        return;
                    }
                    if std::time::Instant::now() >= deadline {
                        let _ = accepted_tx.send(Err(
                            "the CLI did not reach the local provider before the test deadline"
                                .to_string(),
                        ));
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => {
                    let _ = accepted_tx.send(Err(error.to_string()));
                    return;
                }
            }
        }
    });

    let mut command = assert_cmd::Command::cargo_bin("sysknife").expect("sysknife binary builds");
    command
        .timeout(std::time::Duration::from_secs(10))
        .env_clear()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .env("XDG_CONFIG_HOME", dir.path())
        .env("XDG_DATA_HOME", dir.path())
        .env("HOME", dir.path())
        .env("SYSKNIFE_LLM_PROVIDER", "ollama")
        .env("SYSKNIFE_LLM_MODEL", "test-model")
        .env("SYSKNIFE_OLLAMA_URL", provider_url)
        .args(["--dry-run", "--json", "--timeout", "5", "check disk usage"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("operation timed out after 5s"))
        .stderr(predicate::str::contains("execution failed").not())
        .stdout(predicate::str::is_empty());

    let provider_connection = match accepted_rx.recv_timeout(std::time::Duration::from_secs(3)) {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            let _ = stop_tx.send(());
            accept_thread
                .join()
                .expect("provider listener thread should exit");
            panic!("the CLI did not reach the local provider: {error}");
        }
        Err(error) => {
            let _ = stop_tx.send(());
            accept_thread
                .join()
                .expect("provider listener thread should exit");
            panic!("the CLI did not reach the local provider: {error}");
        }
    };
    accept_thread
        .join()
        .expect("provider listener thread should exit");
    drop(provider_connection);
}

#[test]
fn completions_subcommand_emits_a_shell_script() {
    cli()
        .arg("completions")
        .arg("bash")
        .assert()
        .success()
        // Bash completion scripts always start with `#!/usr/bin/env`
        // or define a `_sysknife` function — either is fine.
        .stdout(predicate::str::contains("_sysknife").or(predicate::str::starts_with("#")));
}

/// `--timeout` is the only bound on a scripted invocation that would
/// otherwise hang, and nothing exercised it.
///
/// The daemon has to *accept and then stay silent*: an unreachable socket
/// fails fast for an unrelated reason and would prove nothing about the
/// timeout. The listener thread is deliberately detached — joining it would
/// block the test forever, since it has no reason to stop accepting.
#[test]
fn timeout_flag_bounds_a_daemon_that_accepts_but_never_replies() {
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let socket_path = dir.path().join("silent.sock");
    let listener = UnixListener::bind(&socket_path).expect("bind test socket");

    std::thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept() {
            // Hold the connection open and never write a reply.
            held.push(stream);
        }
    });

    let started = std::time::Instant::now();
    cli()
        .env("SYSKNIFE_SOCKET", &socket_path)
        .args(["--timeout", "1", "doctor"])
        .assert()
        // A command timeout keeps exit 2 but must not claim an action ran.
        .code(2)
        .stderr(predicate::str::contains("operation timed out after 1s"))
        .stderr(predicate::str::contains("execution failed").not());

    let elapsed = started.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "--timeout 1 must give up promptly against a silent daemon, took {elapsed:?}"
    );
}

/// `audit export` must give the same diagnosis as `audit verify` when the store
/// exists but cannot be read.
///
/// `Path::exists()` answers false for both ENOENT and EACCES, so probing with
/// it told an operator the root-owned 0700 system store did not exist and to
/// start the daemon, while the daemon was running and the fix was sudo. Export
/// was written without the `path_is_present` call that verify has carried since
/// #275.
///
/// Skipped as root, which stats straight through mode 000; the assertion on the
/// captured precondition is what turns that into a skip rather than a false
/// pass.
#[test]
#[cfg(unix)]
fn audit_export_distinguishes_unreadable_from_absent() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let store_dir = dir.path().join("state");
    std::fs::create_dir_all(&store_dir).unwrap();
    let db = store_dir.join("daemon.sqlite");
    std::fs::write(&db, b"not really a database").unwrap();
    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

    // Capture the probe on this side of the restore. A test that chmods back
    // first and then probes reads the restored state and proves nothing.
    let unreadable = std::fs::metadata(&db).is_err();

    let assertion = if unreadable {
        Some(
            cli()
                .env("SYSKNIFE_DATABASE_PATH", &db)
                .env("SYSKNIFE_SOCKET", fake_socket(&dir))
                .args(["audit", "export"])
                .assert()
                .failure(),
        )
    } else {
        None
    };

    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    match assertion {
        Some(a) => {
            a.stderr(
                predicate::str::contains("not readable")
                    .or(predicate::str::contains("Permission denied")),
            );
        }
        None => {
            // Running as root, so mode 000 is not a barrier and there is
            // nothing to assert. Say so rather than passing quietly.
            eprintln!("skipped: this user stats through mode 000 (probably root)");
        }
    }
}
// ---------------------------------------------------------------------------
// --dangerously-skip-approval: the two-key rule, exercised on the real binary
// ---------------------------------------------------------------------------

/// The flag on its own must stop the run and explain the second key.
///
/// Driven through the compiled binary rather than the pure resolver, because
/// the property under test is that `dispatch` refuses *before* reaching a
/// subcommand. A unit test on `UnattendedConsent` would still pass if that
/// wiring were dropped.
#[test]
fn the_skip_approval_flag_alone_refuses_and_names_the_second_key() {
    let dir = tempfile::tempdir().unwrap();
    cli()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .env_remove("SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT")
        .args(["--dangerously-skip-approval", "doctor"])
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT")
                .and(predicate::str::contains("as root")),
        );
}

/// A value that is not exactly `1` must not satisfy the environment half. A
/// profile carrying `=0` or `=false` is the accident this guards against.
#[test]
fn a_non_exact_consent_value_does_not_arm_the_flag() {
    let dir = tempfile::tempdir().unwrap();
    for value in ["0", "false", "true", "yes", ""] {
        cli()
            .env("SYSKNIFE_SOCKET", fake_socket(&dir))
            .env("SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT", value)
            .args(["--dangerously-skip-approval", "doctor"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT",
            ));
    }
}

/// With both keys the refusal is gone and the banner is on stderr. The command
/// still fails, because the socket does not exist, and that is the point: the
/// run proceeded past the consent gate and failed for its own reason.
#[test]
fn both_keys_print_the_banner_and_let_the_command_run() {
    let dir = tempfile::tempdir().unwrap();
    cli()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .env("SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT", "1")
        .args(["--dangerously-skip-approval", "doctor"])
        .assert()
        .stderr(
            predicate::str::contains("UNATTENDED MODE")
                .and(predicate::str::contains("approval gate is OFF"))
                .and(predicate::str::contains("polkit allowlist"))
                .and(predicate::str::contains("is not set to").not()),
        );
}

/// The environment variable on its own changes nothing. An operator who exports
/// it in a profile and forgets has not armed anything.
#[test]
fn the_consent_variable_alone_is_inert() {
    let dir = tempfile::tempdir().unwrap();
    cli()
        .env("SYSKNIFE_SOCKET", fake_socket(&dir))
        .env("SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT", "1")
        .args(["doctor"])
        .assert()
        .stderr(predicate::str::contains("UNATTENDED MODE").not());
}

/// `--help` has to carry the warning too. The flag is discovered there, and a
/// help entry that reads like an ordinary option teaches the wrong thing.
#[test]
fn help_says_what_the_skip_approval_flag_does_and_does_not_do() {
    cli()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("--dangerously-skip-approval"));

    cli().arg("--help").assert().success().stdout(
        predicate::str::contains("SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT")
            .or(predicate::str::contains("Requires")),
    );
}

/// #558 — a Postgres-backed deployment with a configured anchor must get the
/// real cross-check, not a permanent "sqlite backend only" exit 2.
///
/// The daemon anchors a Postgres chain every 15 minutes
/// (`spawn_periodic_anchor` reads through the `AuditStore` trait), but both
/// readers disagreed with that: `verify_configured_anchor` short-circuited
/// every Postgres config with `CannotVerify`, and `sysknife audit checkpoint`
/// ignored `[storage]` and opened a SQLite store only. A correctly configured
/// Postgres deployment therefore got a permanent exit 2, which teaches the
/// operator to ignore 2.
///
/// Done-when, end to end through the real binary: anchor a Postgres chain
/// with `audit checkpoint`, truncate the tail, and expect `Truncated`
/// (exit 1) from `audit verify`.
#[tokio::test]
#[ignore = "live Postgres; set SYSKNIFE_TEST_POSTGRES_URL and run with --include-ignored"]
async fn postgres_backend_checkpoint_anchors_and_verify_reports_truncation() {
    use sqlx_postgres::{PgConnectOptions, PgPoolOptions};
    use std::str::FromStr;
    use sysknife_daemon::audit_chain::resolve_audit_key_path;
    use sysknife_daemon::store::postgres::{PostgresConfig, PostgresStore};
    use sysknife_daemon::store::AuditStore;

    let required = std::env::var_os("SYSKNIFE_REQUIRE_POSTGRES").is_some();
    let url = std::env::var("SYSKNIFE_TEST_POSTGRES_URL")
        .ok()
        .filter(|url| !url.is_empty());
    let Some(url) = url else {
        assert!(
            !required,
            "SYSKNIFE_REQUIRE_POSTGRES is set but SYSKNIFE_TEST_POSTGRES_URL is unset"
        );
        return;
    };
    assert!(
        url.contains("sysknife_test"),
        "refusing destructive integration test against a non-test database"
    );

    const CHAIN_SCHEMA: &str = "cli_smoke_pg_chain";
    const ANCHOR_SCHEMA: &str = "cli_smoke_pg_anchor";
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(PgConnectOptions::from_str(&url).expect("valid test URL"))
        .await
        .expect("connect for schema setup");
    for statement in [
        format!("DROP SCHEMA IF EXISTS {CHAIN_SCHEMA} CASCADE"),
        format!("CREATE SCHEMA {CHAIN_SCHEMA}"),
        format!("DROP SCHEMA IF EXISTS {ANCHOR_SCHEMA} CASCADE"),
        format!("CREATE SCHEMA {ANCHOR_SCHEMA}"),
    ] {
        sqlx_core::query::query(sqlx_core::sql_str::AssertSqlSafe(statement))
            .execute(&admin)
            .await
            .expect("prepare isolated schemas");
    }
    let separator = if url.contains('?') { '&' } else { '?' };
    let chain_url = format!("{url}{separator}options=-csearch_path%3D{CHAIN_SCHEMA}");
    let anchor_url = format!("{url}{separator}options=-csearch_path%3D{ANCHOR_SCHEMA}");

    // A Postgres deployment keeps the signing key on local disk beside the
    // (vestigial) default database path; the CLI resolves it the same way.
    let dir = tempfile::tempdir().expect("create CLI fixture directory");
    let db_path = dir.path().join("daemon.sqlite");
    let key =
        AuditKey::load_or_generate(&resolve_audit_key_path(&db_path)).expect("generate audit key");

    // Two rows in the Postgres chain, signed with that key.
    let store_cfg = PostgresConfig {
        url: chain_url.clone(),
        ..PostgresConfig::default()
    };
    let store = PostgresStore::connect(&store_cfg, Arc::new(key.clone()))
        .await
        .expect("connect postgres store");
    for request_id in ["pg-anchor-1", "pg-anchor-2"] {
        store
            .record(NewTransaction {
                request_id: request_id.to_string(),
                request_hash: format!("hash-{request_id}"),
                action_name: "UpdateSystem".to_string(),
                risk_level: RiskLevel::High,
                summary: "Upgrade the system".to_string(),
                warnings: vec![],
                caller_role: CallerRole::Dev,
                caller_principal: CallerPrincipal::Uid(1000),
            })
            .await
            .expect("record postgres chain row");
    }
    drop(store);

    // config.toml selects the Postgres backend, the way a real deployment does.
    let config_root = dir.path().join("cfg");
    std::fs::create_dir_all(config_root.join("sysknife")).expect("create config dir");
    std::fs::write(
        config_root.join("sysknife/config.toml"),
        format!("[storage]\nbackend = \"postgres\"\nurl = \"{chain_url}\"\n"),
    )
    .expect("write config.toml");

    // Step 1: `audit checkpoint` must honour [storage] and anchor the
    // Postgres chain (before the fix it demanded a local SQLite file).
    let checkpoint = cli()
        .env("XDG_CONFIG_HOME", &config_root)
        .env("HOME", dir.path())
        .env("SYSKNIFE_DATABASE_PATH", &db_path)
        .env("SYSKNIFE_CHECKPOINT_DB", &anchor_url)
        .args(["audit", "checkpoint"])
        .output()
        .expect("run audit checkpoint");
    assert_eq!(
        checkpoint.status.code(),
        Some(0),
        "audit checkpoint must anchor a postgres chain\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&checkpoint.stdout),
        String::from_utf8_lossy(&checkpoint.stderr)
    );

    // Control, before anything is deleted: `audit verify` must find the
    // anchored tip in the Postgres chain. An empty row set also reads as
    // Truncated, so step 3 alone passes a verify that reads no rows (#824).
    let intact = cli()
        .env("XDG_CONFIG_HOME", &config_root)
        .env("HOME", dir.path())
        .env("SYSKNIFE_DATABASE_PATH", &db_path)
        .env("SYSKNIFE_CHECKPOINT_DB", &anchor_url)
        .args(["audit", "verify", "--json"])
        .output()
        .expect("run audit verify on the intact chain");
    assert_eq!(
        intact.status.code(),
        Some(0),
        "an intact anchored postgres chain must verify with exit 0\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&intact.stdout),
        String::from_utf8_lossy(&intact.stderr)
    );
    let intact_doc: serde_json::Value =
        serde_json::from_slice(&intact.stdout).expect("--json emits one document");
    assert_eq!(
        intact_doc["audit_anchor"]["status"],
        "consistent",
        "the anchor check must find the anchored tip in the postgres chain: {}",
        String::from_utf8_lossy(&intact.stdout)
    );

    // Step 2: an attacker with write access to the store deletes the tail.
    sqlx_core::query::query(sqlx_core::sql_str::AssertSqlSafe(format!(
        "DELETE FROM {CHAIN_SCHEMA}.transactions WHERE seq = 2"
    )))
    .execute(&admin)
    .await
    .expect("truncate the chain tail");

    // Step 3: `audit verify` cross-checks the anchor and reports the
    // truncation (before the fix: CannotVerify "sqlite backend only", exit 2).
    let verify = cli()
        .env("XDG_CONFIG_HOME", &config_root)
        .env("HOME", dir.path())
        .env("SYSKNIFE_DATABASE_PATH", &db_path)
        .env("SYSKNIFE_CHECKPOINT_DB", &anchor_url)
        .args(["audit", "verify", "--json"])
        .output()
        .expect("run audit verify");

    for schema in [CHAIN_SCHEMA, ANCHOR_SCHEMA] {
        sqlx_core::query::query(sqlx_core::sql_str::AssertSqlSafe(format!(
            "DROP SCHEMA {schema} CASCADE"
        )))
        .execute(&admin)
        .await
        .expect("drop isolated schema");
    }

    assert_eq!(
        verify.status.code(),
        Some(1),
        "a truncated postgres chain with an anchor must fail verify with exit 1\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
    let doc: serde_json::Value =
        serde_json::from_slice(&verify.stdout).expect("--json emits one document");
    assert_eq!(
        doc["audit_anchor"]["status"],
        "truncated",
        "the anchor check must report the truncation: {}",
        String::from_utf8_lossy(&verify.stdout)
    );
    // Seq 1 survives the delete. Naming it shows the verdict was measured
    // against the truncated postgres chain; an empty read ends at seq=0.
    let detail = doc["audit_anchor"]["detail"].as_str().unwrap_or_default();
    assert!(
        detail.contains("seq=2 was anchored but the chain now ends at seq=1."),
        "the truncation must be measured against the postgres chain, got: {detail}"
    );
    assert_eq!(doc["status"], "broken");
}

// ---------------------------------------------------------------------------
// REPL exit status for piped intents (#646)
// ---------------------------------------------------------------------------

/// A `sysknife` command wired to fail inside the planner before it reaches a
/// daemon: the provider is named and its key is empty, so every intent stops at
/// `BrainConfig` with exit code 4. The environment is cleared so an exported
/// provider or turn-limit variable cannot change the failure, and `HOME`,
/// `XDG_DATA_HOME` and `XDG_CONFIG_HOME` point at the temporary directory so
/// neither the REPL history nor the configuration touches the real one.
fn repl_cli(dir: &tempfile::TempDir) -> assert_cmd::Command {
    let mut command = assert_cmd::Command::cargo_bin("sysknife").expect("sysknife binary builds");
    command
        .env_clear()
        .env("SYSKNIFE_SOCKET", fake_socket(dir))
        .env("XDG_DATA_HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .env("HOME", dir.path())
        .env("SYSKNIFE_LLM_PROVIDER", "anthropic")
        .env("ANTHROPIC_API_KEY", "");
    command
}

/// Piped input alone must reach the failure: this test deliberately omits
/// `--non-interactive`, so only the non-terminal stdin branch applies.
#[test]
fn repl_piped_intent_failure_sets_the_exit_code() {
    let dir = tempfile::tempdir().unwrap();
    repl_cli(&dir)
        .write_stdin("list services\n")
        .assert()
        .code(4)
        .stderr(predicate::str::contains("ANTHROPIC_API_KEY"));
}

/// `exit` after a failed intent must not clear the code recorded earlier.
#[test]
fn repl_piped_intent_failure_survives_exit() {
    let dir = tempfile::tempdir().unwrap();
    repl_cli(&dir)
        .arg("--non-interactive")
        .write_stdin("list services\nexit\n")
        .assert()
        .code(4);
}

/// An immediately empty input is a clean session, not a failure.
#[test]
fn repl_piped_empty_input_exits_zero() {
    let dir = tempfile::tempdir().unwrap();
    repl_cli(&dir)
        .arg("--non-interactive")
        .write_stdin("")
        .assert()
        .code(0);
}

/// A session without a failed intent keeps the ordinary success exit code.
#[test]
fn repl_piped_clean_session_exits_zero() {
    let dir = tempfile::tempdir().unwrap();
    repl_cli(&dir)
        .arg("--non-interactive")
        .write_stdin("exit\n")
        .assert()
        .code(0);
}
