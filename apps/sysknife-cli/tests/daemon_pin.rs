//! `SYSKNIFE_DAEMON_KEY` against a live daemon (#619).
//!
//! Driven through the real binary because the pin is enforced in `dispatch`,
//! before any subcommand runs, and the interesting question is not "does the
//! comparison work" — that is unit-tested in `src/daemon_pin.rs` — but "does the
//! binary refuse, with which exit code, after how many round trips, and does it
//! refuse before sending anything it would then have to take back".
//!
//! The frame counter is the load-bearing part. A refusal that happens *after* the
//! command has already asked the daemon to do something is not a refusal, and a
//! guard that dials the daemon on every run when no pin is set would tax every
//! unpinned operator for a feature they did not turn on. Both are only observable
//! as a count of frames the daemon actually received.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const FINGERPRINT: &str = "3a7f1c9e5b2d8046f1c3a5e7b9d0f2a4c6e8b0d2f4a6c8e0b2d4f6a8c0e2b4d6";
const OTHER_FINGERPRINT: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";

/// What the fake daemon puts in `state.audit_key_fingerprint`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reported {
    Fingerprint(&'static str),
    /// An older daemon: the field is not in the reply at all.
    Nothing,
}

struct FakeDaemon {
    dir: tempfile::TempDir,
    frames: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl FakeDaemon {
    fn start(reported: Reported) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("daemon.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let frames = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let seen = Arc::clone(&frames);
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
                seen.fetch_add(1, Ordering::SeqCst);
                let req: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(
                    req["type"], "query_state",
                    "the pin probe must be a read-only query_state, never a mutating request"
                );
                let mut state = serde_json::json!({
                    "host_name": "testhost",
                    "deployment": "",
                });
                if let Reported::Fingerprint(fp) = reported {
                    state["audit_key_fingerprint"] = serde_json::json!(fp);
                }
                let response = serde_json::to_vec(&serde_json::json!({
                    "type": "state_response",
                    "request_id": req["request_id"],
                    "state": state,
                }))
                .unwrap();
                let _ = stream.write_all(&(response.len() as u32).to_le_bytes());
                let _ = stream.write_all(&response);
            }
        });

        Self {
            dir,
            frames,
            stop,
            handle: Some(handle),
        }
    }

    fn socket(&self) -> std::path::PathBuf {
        self.dir.path().join("daemon.sock")
    }

    /// Frames received so far, after shutting the daemon down so the count is
    /// final.
    fn finish(mut self) -> usize {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            handle.join().unwrap();
        }
        self.frames.load(Ordering::SeqCst)
    }
}

/// A healthy config for everything except the pin, so an exit code of 4 can only
/// mean the pin refused.
fn command(daemon: &FakeDaemon) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sysknife"));
    cmd.env_clear()
        .env("HOME", daemon.dir.path())
        .env("XDG_CONFIG_HOME", daemon.dir.path())
        .env("XDG_DATA_HOME", daemon.dir.path())
        .env("SYSKNIFE_SOCKET", daemon.socket())
        .env("SYSKNIFE_LLM_PROVIDER", "ollama")
        .env("SYSKNIFE_LLM_MODEL", "test")
        .env("SYSKNIFE_OLLAMA_URL", "http://127.0.0.1:1");
    cmd
}

fn stderr_of(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

#[test]
fn a_matching_pin_runs_the_command_and_prints_the_fingerprint() {
    let daemon = FakeDaemon::start(Reported::Fingerprint(FINGERPRINT));
    let out = command(&daemon)
        .env("SYSKNIFE_DAEMON_KEY", FINGERPRINT)
        .arg("doctor")
        .output()
        .expect("the sysknife binary runs");
    let frames = daemon.finish();

    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(
        out.status.code(),
        Some(0),
        "a matching pin must not change a healthy run. stdout: {stdout} stderr: {}",
        stderr_of(&out)
    );
    assert!(
        stdout.contains(FINGERPRINT),
        "doctor must print the full fingerprint so it can be pasted into the pin:\n{stdout}"
    );
    // One frame for the pin probe, one for doctor's own state read. Exactly two
    // also proves the probe ran once rather than once per command.
    assert_eq!(
        frames, 2,
        "expected the pin probe plus doctor's own query_state"
    );
}

#[test]
fn a_different_fingerprint_refuses_before_the_command_reaches_the_daemon() {
    let daemon = FakeDaemon::start(Reported::Fingerprint(OTHER_FINGERPRINT));
    let out = command(&daemon)
        .env("SYSKNIFE_DAEMON_KEY", FINGERPRINT)
        .arg("doctor")
        .output()
        .expect("the sysknife binary runs");
    let frames = daemon.finish();

    let stderr = stderr_of(&out);
    assert_eq!(
        out.status.code(),
        Some(4),
        "a daemon/config mismatch exits 4, not 1. stderr: {stderr}"
    );
    assert!(
        stderr.contains(FINGERPRINT),
        "the error must name the pinned value:\n{stderr}"
    );
    assert!(
        stderr.contains(OTHER_FINGERPRINT),
        "the error must name the value the daemon reported:\n{stderr}"
    );
    assert_eq!(
        frames, 1,
        "the refusal must happen after exactly one probe and before doctor's own read"
    );
}

/// The trap the issue names: an old daemon sends no fingerprint at all. Absent is
/// never a match.
#[test]
fn a_pinned_run_refuses_a_daemon_that_reports_no_fingerprint() {
    let daemon = FakeDaemon::start(Reported::Nothing);
    let out = command(&daemon)
        .env("SYSKNIFE_DAEMON_KEY", FINGERPRINT)
        .arg("doctor")
        .output()
        .expect("the sysknife binary runs");
    let frames = daemon.finish();

    let stderr = stderr_of(&out);
    assert_eq!(
        out.status.code(),
        Some(4),
        "an unreported fingerprint must fail a pinned run. stderr: {stderr}"
    );
    assert!(
        stderr.contains("no audit-key fingerprint") || stderr.contains("reported no"),
        "the error must say the daemon reported nothing:\n{stderr}"
    );
    assert!(
        stderr.contains(FINGERPRINT),
        "the error must still name what was pinned:\n{stderr}"
    );
    assert_eq!(frames, 1, "one probe, then the refusal");
}

#[test]
fn a_malformed_pin_refuses_without_dialling_the_daemon_at_all() {
    let daemon = FakeDaemon::start(Reported::Fingerprint(FINGERPRINT));
    let out = command(&daemon)
        .env("SYSKNIFE_DAEMON_KEY", "abc")
        .arg("doctor")
        .output()
        .expect("the sysknife binary runs");
    let frames = daemon.finish();

    let stderr = stderr_of(&out);
    assert_eq!(
        out.status.code(),
        Some(4),
        "a typo in the pin must fail closed. stderr: {stderr}"
    );
    assert!(
        stderr.contains("SYSKNIFE_DAEMON_KEY"),
        "the error must name the variable:\n{stderr}"
    );
    assert_eq!(
        frames, 0,
        "a pin that cannot be compared must not open the socket at all"
    );
}

/// A daemon that is not there is an unreachable daemon, not an older one.
///
/// The probe used to flatten every failure into "reported nothing", so with the
/// daemon down a pinned run said "an older daemon … or unset the pin" — the wrong
/// diagnosis, and advice that switches the guard off. The transport error must keep
/// the socket in the message.
#[test]
fn a_pinned_run_against_a_missing_daemon_reports_it_as_unreachable() {
    // Nothing is listening on this path: bind a socket to get a directory, then
    // remove it, so the client gets ENOENT rather than a stale listener.
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("daemon.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    drop(listener);
    std::fs::remove_file(&socket).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_sysknife"))
        .env_clear()
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path())
        .env("XDG_DATA_HOME", dir.path())
        .env("SYSKNIFE_SOCKET", &socket)
        .env("SYSKNIFE_LLM_PROVIDER", "ollama")
        .env("SYSKNIFE_LLM_MODEL", "test")
        .env("SYSKNIFE_OLLAMA_URL", "http://127.0.0.1:1")
        .env("SYSKNIFE_DAEMON_KEY", FINGERPRINT)
        .arg("doctor")
        .output()
        .expect("the sysknife binary runs");

    let stderr = stderr_of(&out);
    assert_eq!(
        out.status.code(),
        Some(4),
        "a pinned run against a dead daemon still exits 4. stderr: {stderr}"
    );
    assert!(
        stderr.contains(&socket.display().to_string()),
        "the error must name the socket it could not reach:\n{stderr}"
    );
    assert!(
        !stderr.contains("older daemon") && !stderr.contains("no audit-key fingerprint"),
        "a stopped daemon must not be reported as an old one:\n{stderr}"
    );
    assert!(
        !stderr.contains("unset the pin"),
        "advice that disables the guard is wrong when the daemon is simply down:\n{stderr}"
    );
}

#[test]
fn an_unset_pin_costs_no_extra_round_trip() {
    let daemon = FakeDaemon::start(Reported::Fingerprint(FINGERPRINT));
    let out = command(&daemon)
        .env_remove("SYSKNIFE_DAEMON_KEY")
        .arg("doctor")
        .output()
        .expect("the sysknife binary runs");
    let frames = daemon.finish();

    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr_of(&out));
    assert_eq!(
        frames, 1,
        "with no pin there is no probe: only doctor's own query_state"
    );
}

#[test]
fn fleet_hosts_is_unaffected_by_a_pin() {
    let daemon = FakeDaemon::start(Reported::Fingerprint(OTHER_FINGERPRINT));
    let inventory = daemon.dir.path().join("inventory.toml");
    std::fs::write(
        &inventory,
        format!(
            "[[host]]\nname = \"alpha\"\nsocket = \"/run/sysknife/daemon.sock\"\nkey = \"{FINGERPRINT}\"\n"
        ),
    )
    .unwrap();

    let out = command(&daemon)
        .env("SYSKNIFE_DAEMON_KEY", FINGERPRINT)
        .args(["fleet", "hosts"])
        .arg(&inventory)
        .output()
        .expect("the sysknife binary runs");
    let frames = daemon.finish();

    assert_eq!(
        out.status.code(),
        Some(0),
        "fleet hosts opens no socket and trusts no key, so a pin cannot apply to it. stderr: {}",
        stderr_of(&out)
    );
    assert_eq!(frames, 0, "fleet hosts must not dial the daemon");
}
