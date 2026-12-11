//! The issue's motivating scenario: you have an `audit-key.pub` and no way to know
//! it is the live daemon's key (#619).
//!
//! `sysknife audit verify --pubkey` reads a local store and a local `.pub` file; the
//! audit subcommands never open the daemon socket, so there is no probe to make.
//! The fingerprint is computed from the key the command is *about to trust* and
//! compared to the pin, which is exactly the check the operator wants and works
//! with no daemon reachable — including the `--from` path, which is the one an
//! auditor on another machine uses.
//!
//! Every test here runs with **no daemon at all**: a stray `SYSKNIFE_SOCKET`
//! pointing at a missing path, so a refusal can only have come from the key file.

use assert_cmd::prelude::*;
use predicates::prelude::*;
use std::process::Command;
use std::sync::Arc;
use sysknife_daemon::audit_chain::AuditKey;
use sysknife_daemon::auth::CallerPrincipal;
use sysknife_daemon::transactions::{NewTransaction, TransactionStore};
use sysknife_types::{CallerRole, JobState, RiskLevel};

/// A socket that cannot exist, so any attempt to consult a daemon fails loudly
/// rather than silently succeeding on the developer's machine.
const NO_DAEMON: &str = "/tmp/sysknife-audit-pin-619-no-daemon/daemon.sock";

fn cli(dir: &tempfile::TempDir) -> Command {
    let mut cmd = Command::cargo_bin("sysknife").unwrap();
    cmd.env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .env("SYSKNIFE_DATABASE_PATH", dir.path().join("daemon.sqlite"))
        .env("SYSKNIFE_SOCKET", NO_DAEMON)
        .env_remove("SYSKNIFE_CHECKPOINT_DB");
    cmd
}

/// A three-row chain signed by a freshly generated key, plus the `.pub` sibling the
/// daemon writes, in the same temp dir so a test can remove either independently.
fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let key = AuditKey::load_or_generate(&dir.path().join("audit-key")).unwrap();
    let store =
        TransactionStore::open_with_key(dir.path().join("daemon.sqlite"), Arc::new(key)).unwrap();
    for index in 0..3 {
        let transaction = store
            .record(NewTransaction {
                request_id: format!("req-{index}"),
                request_hash: format!("hash-{index}"),
                action_name: "UpdateSystem".into(),
                risk_level: RiskLevel::High,
                summary: "Upgrade the system".into(),
                warnings: vec![],
                caller_role: CallerRole::Dev,
                caller_principal: CallerPrincipal::Uid(1000),
            })
            .unwrap();
        if index < 2 {
            store
                .update_status(&transaction.transaction_id, JobState::Running)
                .unwrap();
        }
    }
    dir
}

/// The fingerprint of the fixture's key, recomputed from the `.pub` file rather
/// than asked of the code under test.
fn fingerprint_of_pub(dir: &tempfile::TempDir) -> String {
    let raw = std::fs::read_to_string(dir.path().join("audit-key.pub")).unwrap();
    let key_hex = raw.trim();
    sysknife_daemon::audit_chain::fingerprint_of_verifying_key_hex(key_hex)
        .expect("the fixture .pub file is a real key")
}

fn pubkey_path(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("audit-key.pub")
}

#[test]
fn a_matching_pin_verifies_the_chain_through_the_pub_file() {
    let dir = fixture();
    let pin = fingerprint_of_pub(&dir);
    cli(&dir)
        .env("SYSKNIFE_DAEMON_KEY", &pin)
        .args(["audit", "verify", "--pubkey"])
        .arg(pubkey_path(&dir))
        .arg("--json")
        .assert()
        .success()
        .stdout(predicate::str::contains("\"intact\""));
}

#[test]
fn a_wrong_pin_refuses_a_readable_chain_with_exit_2_and_names_both_values() {
    let dir = fixture();
    let real = fingerprint_of_pub(&dir);
    // A well-formed pin that is not this host's key: same shape, different value.
    let wrong = "0000000000000000000000000000000000000000000000000000000000000000";
    assert_ne!(real, wrong);

    let assert = cli(&dir)
        .env("SYSKNIFE_DAEMON_KEY", wrong)
        .args(["audit", "verify", "--pubkey"])
        .arg(pubkey_path(&dir))
        .assert()
        .code(2)
        // Each value against the label it belongs to: both-appear is not the same as
        // both-labelled, and a swapped message would tell the operator the opposite
        // of what happened.
        .stdout(predicate::str::contains(format!(
            "SYSKNIFE_DAEMON_KEY: {wrong}"
        )))
        .stdout(predicate::str::contains(format!(
            "key file fingerprint: {real}"
        )));
    let output = assert.get_output();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("CANNOT VERIFY: the audit key at"),
        "the audit exit-2 path is a cannot-verify verdict naming the key file, \
         not a fault:\n{stdout}"
    );
    assert!(
        stdout.contains("audit-key.pub"),
        "the reason must name the key file it read:\n{stdout}"
    );
    // The renderer owns the verdict prefix; the reason must not repeat it.
    assert!(
        !stdout.contains("CANNOT VERIFY: cannot verify"),
        "the verdict must not be printed twice:\n{stdout}"
    );
    // The chain itself is fine; only the key is wrong. Keep the distinction
    // visible so nobody debugs a pin failure as a tampered log.
    assert!(
        !stdout.contains("\"broken\""),
        "a pin refusal is not a broken chain:\n{stdout}"
    );
}

#[test]
fn the_offline_from_path_is_gated_too() {
    let dir = fixture();
    let export_path = dir.path().join("export.json");
    let exported = cli(&dir)
        .args(["audit", "export"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    std::fs::write(&export_path, &exported).unwrap();

    // Without a pin the export verifies: this is the control, so a failure below
    // cannot be blamed on the export or the key being unusable.
    cli(&dir)
        .args(["audit", "verify", "--from"])
        .arg(&export_path)
        .arg("--pubkey")
        .arg(pubkey_path(&dir))
        .assert()
        .success();

    let real = fingerprint_of_pub(&dir);
    let wrong = "1111111111111111111111111111111111111111111111111111111111111111";
    cli(&dir)
        .env("SYSKNIFE_DAEMON_KEY", wrong)
        .args(["audit", "verify", "--from"])
        .arg(&export_path)
        .arg("--pubkey")
        .arg(pubkey_path(&dir))
        .assert()
        .code(2)
        .stdout(predicate::str::contains(wrong))
        .stdout(predicate::str::contains(real));
}

#[test]
fn a_different_hosts_pub_file_is_refused() {
    let dir = fixture();
    let other = fixture();
    let pin = fingerprint_of_pub(&dir);
    let other_pub = pubkey_path(&other);
    let other_fp = fingerprint_of_pub(&other);
    assert_ne!(pin, other_fp, "the two fixture keys must differ");

    cli(&dir)
        .env("SYSKNIFE_DAEMON_KEY", &pin)
        .args(["audit", "verify", "--pubkey"])
        .arg(&other_pub)
        .assert()
        .code(2)
        .stdout(predicate::str::contains(pin))
        .stdout(predicate::str::contains(other_fp));
}

#[test]
fn a_malformed_pin_is_refused_on_the_key_file_path() {
    let dir = fixture();
    cli(&dir)
        .env("SYSKNIFE_DAEMON_KEY", "not-a-fingerprint")
        .args(["audit", "verify", "--pubkey"])
        .arg(pubkey_path(&dir))
        .assert()
        .code(2)
        .stdout(predicate::str::contains("SYSKNIFE_DAEMON_KEY"));
}

#[test]
fn an_unset_pin_leaves_audit_verify_exactly_as_it_was() {
    let dir = fixture();
    cli(&dir)
        .env_remove("SYSKNIFE_DAEMON_KEY")
        .args(["audit", "verify", "--pubkey"])
        .arg(pubkey_path(&dir))
        .arg("--json")
        .assert()
        .success()
        .stdout(predicate::str::contains("\"intact\""));
}
