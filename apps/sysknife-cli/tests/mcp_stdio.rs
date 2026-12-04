//! End-to-end test of `sysknife mcp-server` over real stdio JSON-RPC.
//!
//! Everything else about the MCP surface is tested by calling the handler
//! functions directly, which skips the part most likely to break: the wire.
//! `run_mcp_server` wires `SysknifeMcpServer` to rmcp's stdio transport, and a
//! change to rmcp's framing, a stray `println!` on stdout, or a panic during
//! `initialize` would leave every unit test green while no agent could speak to
//! the server at all.
//!
//! The exchange here is the one every client performs on connect —
//! `initialize`, the `notifications/initialized` acknowledgement, then
//! `tools/list`. With no daemon, discovery falls back to the local distro.

use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;
use sysknife_daemon::audit_chain::AuditKey;
use sysknife_daemon::auth::CallerPrincipal;
use sysknife_daemon::transactions::{NewTransaction, TransactionStore};
use sysknife_types::{CallerRole, RiskLevel};

/// Cap on how long to wait for any single response frame. Generous enough for
/// a cold process start under a loaded CI runner, short enough that a hang is
/// a test failure rather than a job timeout.
const FRAME_TIMEOUT: Duration = Duration::from_secs(20);

/// A spawned `sysknife mcp-server` with its stdio pipes.
///
/// Reading happens on a worker thread so a server that accepts a request and
/// never answers fails the test on `recv_timeout` instead of blocking the test
/// harness forever.
struct McpChild {
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<std::io::Result<String>>,
}

impl McpChild {
    fn spawn() -> Self {
        Self::spawn_with_env(&[])
    }

    /// `spawn`, with extra variables set on the child alone. Setting them on
    /// this process instead would race every other test in the binary that
    /// reads the same variables.
    fn spawn_with_env(envs: &[(&str, &OsStr)]) -> Self {
        Self::spawn_with_args(&["mcp-server"], envs)
    }

    /// `spawn_with_env`, with the command line chosen by the test.
    fn spawn_with_args(args: &[&str], envs: &[(&str, &OsStr)]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sysknife"));
        command
            .args(args)
            // Exercise startup fallback without relying on a developer's daemon.
            .env("SYSKNIFE_SOCKET", "/nonexistent/sysknife-mcp-test.sock")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (name, value) in envs {
            command.env(name, value);
        }
        let mut child = command.spawn().expect("spawn sysknife mcp-server");

        let stdin = child.stdin.take().expect("piped stdin");
        let stdout: ChildStdout = child.stdout.take().expect("piped stdout");
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });

        Self {
            child,
            stdin,
            lines,
        }
    }

    fn send(&mut self, message: &serde_json::Value) {
        writeln!(self.stdin, "{message}").expect("write JSON-RPC frame");
        self.stdin.flush().expect("flush JSON-RPC frame");
    }

    /// Next JSON-RPC response, skipping any notification the server emits on
    /// its own initiative (those carry no `id`).
    fn recv_response(&mut self) -> serde_json::Value {
        loop {
            let line = self
                .lines
                .recv_timeout(FRAME_TIMEOUT)
                .expect("server produced a frame before the timeout")
                .expect("stdout line is readable");
            if line.trim().is_empty() {
                continue;
            }
            let value: serde_json::Value = serde_json::from_str(&line).unwrap_or_else(|e| {
                panic!("server wrote a non-JSON line to stdout: {line:?} ({e})")
            });
            if value.get("id").is_some() {
                return value;
            }
        }
    }
}

impl Drop for McpChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn tools_list_uses_the_daemons_distro_and_falls_back_for_old_daemons() {
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    use sysknife_core::distro::DistroId;

    for distro in [
        Some(DistroId::Ubuntu {
            major: 24,
            minor: 4,
        }),
        Some(DistroId::Fedora { version: 41 }),
        None,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("daemon.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let remote = distro.clone();
        let daemon = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + FRAME_TIMEOUT;
            let (mut stream, _) = loop {
                match listener.accept() {
                    Ok(pair) => break pair,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "MCP server did not connect to query the daemon's distro"
                        );
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("accept daemon connection: {error}"),
                }
            };
            stream.set_read_timeout(Some(FRAME_TIMEOUT)).unwrap();
            stream.set_write_timeout(Some(FRAME_TIMEOUT)).unwrap();
            let mut size = [0; 4];
            stream.read_exact(&mut size).unwrap();
            let mut bytes = vec![0; u32::from_le_bytes(size) as usize];
            stream.read_exact(&mut bytes).unwrap();
            let request: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(request["type"], "query_state");
            let mut state = serde_json::json!({"host_name": "remote", "deployment": ""});
            if let Some(distro) = remote {
                state["host_distro"] = serde_json::to_value(distro).unwrap();
            }
            let response = serde_json::to_vec(&serde_json::json!({
                "type": "state_response", "request_id": request["request_id"], "state": state
            }))
            .unwrap();
            stream
                .write_all(&(response.len() as u32).to_le_bytes())
                .unwrap();
            stream.write_all(&response).unwrap();
        });
        let mut server = McpChild::spawn_with_env(&[("SYSKNIFE_SOCKET", socket.as_os_str())]);
        server.send(
            &serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "remote-distro-test", "version": "0"}}}),
        );
        assert!(server.recv_response().get("error").is_none());
        server.send(&serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        server.send(
            &serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        );
        let response = server.recv_response();
        let tools = response["result"]["tools"].as_array().unwrap();
        let has_ufw = tools
            .iter()
            .any(|tool| tool["name"] == "sysknife_ufw_status");
        let effective = distro.or_else(|| sysknife_core::distro::detect().ok());
        let expected = effective.as_ref().is_some_and(|d| {
            d.family() == sysknife_core::distro::DistroFamily::Debian && d.is_supported()
        });
        assert_eq!(has_ufw, expected, "{effective:?}: {response}");
        assert!(tools.iter().any(|tool| tool["name"] == "sysknife_plan"));
        daemon.join().unwrap();
    }
}

#[test]
fn the_mcp_server_completes_a_real_initialize_and_tools_list_over_stdio() {
    let mut server = McpChild::spawn();

    server.send(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "sysknife-stdio-test", "version": "0" }
        }
    }));

    let init = server.recv_response();
    assert!(
        init.get("error").is_none(),
        "initialize returned an error: {init}"
    );
    let server_info = &init["result"]["serverInfo"];
    assert_eq!(
        server_info["name"], "sysknife",
        "server identified itself as {server_info} over the wire"
    );

    server.send(&serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }));

    server.send(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    }));

    let listed = server.recv_response();
    assert!(
        listed.get("error").is_none(),
        "tools/list returned an error: {listed}"
    );
    let tools = listed["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("tools/list has no tools array: {listed}"));
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();

    // The five workflow tools remain stable, while the direct query surface is
    // generated at runtime from the detected distro. Pin representative generic
    // and distro-family queries instead of an OS-dependent exact count.
    for expected in [
        "sysknife_audit_verify",
        "sysknife_doctor",
        "sysknife_execute",
        "sysknife_history",
        "sysknife_plan",
        "sysknife_get_disk_usage",
        "sysknife_get_memory_info",
    ] {
        assert!(
            names.contains(&expected),
            "advertised tools missing {expected}: {names:?}"
        );
    }

    // AptUpdate is Observer-callable but mutates the root apt index. Neither it
    // nor a conventional mutating action may appear on the approval-free query
    // surface.
    for forbidden in ["sysknife_apt_update", "sysknife_apt_install"] {
        assert!(
            !names.contains(&forbidden),
            "mutating action escaped onto MCP as {forbidden}: {names:?}"
        );
    }

    // Every tool must carry a schema: an agent cannot call a tool whose input
    // shape it does not know, and an empty schema is a silent way to break that.
    for tool in tools {
        let name = tool["name"].as_str().unwrap_or("<unnamed>");
        assert!(
            tool["inputSchema"].is_object(),
            "{name} has no object inputSchema: {tool}"
        );
        if name.starts_with("sysknife_")
            && ![
                "sysknife_plan",
                "sysknife_execute",
                "sysknife_history",
                "sysknife_doctor",
                "sysknife_audit_verify",
            ]
            .contains(&name)
        {
            assert_eq!(
                tool["annotations"]["readOnlyHint"], true,
                "direct query {name} must advertise readOnlyHint: {tool}"
            );
            assert_eq!(
                tool["annotations"]["destructiveHint"], false,
                "direct query {name} must advertise destructiveHint=false: {tool}"
            );
        }
    }
}

#[test]
fn doctor_remembers_that_tools_were_registered_before_the_daemon_started() {
    use std::io::Read;
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("late-daemon.sock");
    let mut server = McpChild::spawn_with_env(&[("SYSKNIFE_SOCKET", socket.as_os_str())]);
    server.send(
        &serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "fallback-test", "version": "0"}}}),
    );
    assert!(server.recv_response().get("error").is_none());
    // Discovery is complete. Bring the daemon up before doctor runs.
    let listener = UnixListener::bind(&socket).unwrap();
    let daemon = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut size = [0; 4];
        stream.read_exact(&mut size).unwrap();
        let mut bytes = vec![0; u32::from_le_bytes(size) as usize];
        stream.read_exact(&mut bytes).unwrap();
        let request: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let response = serde_json::to_vec(&serde_json::json!({
            "type": "state_response", "request_id": request["request_id"],
            "state": {"host_name": "late-host", "deployment": "",
                "host_distro": {"Ubuntu": {"major": 24, "minor": 4}}}
        }))
        .unwrap();
        stream
            .write_all(&(response.len() as u32).to_le_bytes())
            .unwrap();
        stream.write_all(&response).unwrap();
    });
    server.send(&serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    server.send(
        &serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "sysknife_doctor", "arguments": {}}}),
    );
    let response = server.recv_response();
    assert!(response.get("error").is_none(), "{response}");
    assert!(
        response
            .to_string()
            .contains("local distro fallback at startup"),
        "{response}"
    );
    assert!(response.to_string().contains("Ubuntu 24.04"), "{response}");
    daemon.join().unwrap();
}

/// `resources/read` must answer with a finished read, never with an
/// input-required round.
///
/// rmcp 3 widened the server's reply to `ReadResourceResponse`, whose
/// `InputRequired` variant (SEP-2322) asks the client for more input before the
/// read completes. SysKnife must never take that branch: approval happens in a
/// terminal, against the daemon, and an MCP-level input round would put a
/// second question in front of the operator without an approval receipt behind
/// it. `Complete` is the only shape that carries `contents`, so asserting the
/// exact key set of the result is what separates the two on the wire.
///
/// Asserting the exact set also catches `ttlMs` or `cacheScope` appearing.
/// Both are `None` on purpose: a client that caches the discovery document
/// stops asking the daemon, and this test is where that decision is enforced.
#[test]
fn resources_read_answers_complete_and_advertises_no_cache_directive() {
    let mut server = McpChild::spawn();

    server.send(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "sysknife-stdio-test", "version": "0" }
        }
    }));
    let init = server.recv_response();
    assert!(
        init.get("error").is_none(),
        "initialize returned an error: {init}"
    );

    server.send(&serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }));

    server.send(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "resources/list",
        "params": {}
    }));
    let listed = server.recv_response();
    assert!(
        listed.get("error").is_none(),
        "resources/list returned an error: {listed}"
    );
    let uri = listed["result"]["resources"][0]["uri"]
        .as_str()
        .unwrap_or_else(|| panic!("resources/list advertised no uri: {listed}"))
        .to_string();

    server.send(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "resources/read",
        "params": { "uri": uri }
    }));
    let read = server.recv_response();
    assert!(
        read.get("error").is_none(),
        "resources/read returned an error: {read}"
    );

    let result = read["result"]
        .as_object()
        .unwrap_or_else(|| panic!("resources/read has no result object: {read}"));
    let mut keys: Vec<&str> = result.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec!["contents"],
        "resources/read must answer with contents alone: {read}"
    );

    let contents = result["contents"]
        .as_array()
        .unwrap_or_else(|| panic!("contents is not an array: {read}"));
    assert!(
        !contents.is_empty(),
        "a completed read must carry at least one content item: {read}"
    );
}

/// `sysknife_audit_verify` has to read the configured checkpoint anchor on the
/// live tool path, not only inside `outcome_to_report`. The unit tests hand
/// that function an anchor they build themselves, so removing the
/// `verify_configured_anchor` call from `audit_verify_local_store` left every
/// one of them green while the tool went back to reporting `intact` with no
/// anchor checked, which is what #478 was filed about.
///
/// The anchor here is configured and unreadable, the fixture
/// `audit_verify_exit_code_prefers_broken_chain_to_inconclusive_anchor` uses
/// for the CLI: a tool that looked answers `cannot_verify`, and one that did not
/// look answers `intact`.
#[test]
fn audit_verify_over_stdio_checks_the_configured_anchor() {
    let dir = tempfile::tempdir().expect("create MCP fixture directory");
    let db_path = dir.path().join("daemon.sqlite");
    let key_path = dir.path().join("audit-key");
    let key = AuditKey::load_or_generate(&key_path).expect("generate audit key");
    let store =
        TransactionStore::open_with_key(&db_path, Arc::new(key)).expect("create audit store");
    store
        .record(NewTransaction {
            request_id: "mcp-anchor-lookup".to_string(),
            request_hash: "mcp-anchor-lookup-hash".to_string(),
            action_name: "UpdateSystem".to_string(),
            risk_level: RiskLevel::High,
            summary: "Upgrade the system".to_string(),
            warnings: vec![],
            caller_role: CallerRole::Dev,
            caller_principal: CallerPrincipal::Uid(1000),
        })
        .expect("record audit row");
    drop(store);

    let mut server = McpChild::spawn_with_env(&[
        ("SYSKNIFE_DATABASE_PATH", db_path.as_os_str()),
        ("SYSKNIFE_AUDIT_KEY_PATH", key_path.as_os_str()),
        ("SYSKNIFE_CHECKPOINT_DB", OsStr::new("not-a-postgres-url")),
        ("HOME", dir.path().as_os_str()),
        ("XDG_CONFIG_HOME", dir.path().as_os_str()),
    ]);
    server.send(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "sysknife-stdio-test", "version": "0" }
        }
    }));
    let init = server.recv_response();
    assert!(
        init.get("error").is_none(),
        "initialize returned an error: {init}"
    );
    server.send(&serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }));
    server.send(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "sysknife_audit_verify", "arguments": {} }
    }));

    let called = server.recv_response();
    assert!(
        called.get("error").is_none(),
        "tools/call returned an error: {called}"
    );
    let report = &called["result"]["structuredContent"];
    assert_eq!(
        report["audit_anchor"]["configured"], true,
        "sysknife_audit_verify did not look for the configured anchor: {report}"
    );
    assert_eq!(
        report["backend"],
        db_path.display().to_string(),
        "the MCP verifier must report the database it actually read: {report}"
    );
    assert!(
        report["audit_store_note"].is_null(),
        "an explicit store choice should not carry a fallback note: {report}"
    );
    assert_eq!(
        report["status"], "cannot_verify",
        "an unreadable configured anchor must make the verdict inconclusive: {report}"
    );
}

// ---------------------------------------------------------------------------
// Unattended mode (#898), over the real wire
// ---------------------------------------------------------------------------

/// A daemon that answers every request type an unattended `sysknife_execute`
/// makes, one request per connection, and records the order they arrived in.
struct RecordingDaemon {
    requests: Arc<std::sync::Mutex<Vec<String>>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RecordingDaemon {
    /// `risk` is the risk the daemon recorded for transaction `tx-1`.
    fn start(socket: &std::path::Path, risk: &'static str) -> Self {
        use std::io::Read;
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::Ordering;

        let listener = UnixListener::bind(socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (log, halt) = (Arc::clone(&requests), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            while !halt.load(Ordering::SeqCst) {
                let mut stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("accept: {error}"),
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(FRAME_TIMEOUT)).unwrap();
                let mut size = [0; 4];
                if stream.read_exact(&mut size).is_err() {
                    continue;
                }
                let mut bytes = vec![0; u32::from_le_bytes(size) as usize];
                stream.read_exact(&mut bytes).unwrap();
                let request: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let kind = request["type"].as_str().unwrap_or("?").to_owned();
                log.lock().unwrap().push(kind.clone());
                let preview = serde_json::json!({
                    "summary": "s", "risk_level": risk, "current_state": {},
                    "proposed_change": {}, "expected_side_effects": [],
                    "reboot_required": false, "rollback_available": false,
                    "warnings": [sysknife_daemon::dispatcher::UNATTENDED_WARNING],
                    "request_hash": "hash",
                });
                let response = match kind.as_str() {
                    "query_state" => serde_json::json!({
                        "type": "state_response", "request_id": request["request_id"],
                        "state": {"host_name": "h", "deployment": "",
                            "host_distro": {"Ubuntu": {"major": 24, "minor": 4}}}
                    }),
                    "approval_details" => serde_json::json!({
                        "type": "approval_details_response",
                        "request_id": request["request_id"],
                        "transaction_id": "tx-1", "action_name": "GetDiskUsage",
                        "preview": preview,
                    }),
                    "approve" => serde_json::json!({
                        "type": "approval_response", "request_id": request["request_id"],
                        "approval_receipt": "receipt-minted-by-the-server",
                    }),
                    "execute" => serde_json::json!({
                        "type": "job_completed",
                        "result": {"transaction_id": "tx-1", "status": "succeeded",
                            "summary": "done", "warnings": [],
                            "needs_reboot": false, "rollback_ref": null}
                    }),
                    other => panic!("unexpected request {other:?}"),
                };
                let bytes = serde_json::to_vec(&response).unwrap();
                let _ = stream.write_all(&(bytes.len() as u32).to_le_bytes());
                let _ = stream.write_all(&bytes);
            }
        });
        Self {
            requests,
            stop,
            thread: Some(thread),
        }
    }

    /// Requests received after the startup `query_state` discovery.
    fn workflow_requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|kind| kind.as_str() != "query_state")
            .cloned()
            .collect()
    }
}

impl Drop for RecordingDaemon {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn initialise(server: &mut McpChild) {
    server.send(
        &serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "unattended-test", "version": "0"}}}),
    );
    assert!(server.recv_response().get("error").is_none());
    server.send(&serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
}

fn execute_without_receipt() -> serde_json::Value {
    serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "sysknife_execute", "arguments": {"steps": [
        {"transaction_id": "tx-1", "action_name": "GetDiskUsage", "params": {}}
    ]}}})
}

/// Whether `sysknife_execute` in a `tools/list` reply requires the receipt.
fn execute_requires_receipt(listed: &serde_json::Value) -> bool {
    let tools = listed["result"]["tools"].as_array().unwrap();
    let execute = tools
        .iter()
        .find(|tool| tool["name"] == "sysknife_execute")
        .expect("sysknife_execute is listed");
    fn required(v: &serde_json::Value) -> Option<bool> {
        match v {
            serde_json::Value::Object(map) => {
                if map
                    .get("properties")
                    .is_some_and(|p| p.get("transaction_id").is_some())
                {
                    return Some(
                        v["required"]
                            .as_array()
                            .is_some_and(|r| r.iter().any(|f| f == "approval_receipt")),
                    );
                }
                map.values().find_map(required)
            }
            serde_json::Value::Array(items) => items.iter().find_map(required),
            _ => None,
        }
    }
    required(&execute["inputSchema"]).expect("the step schema is present")
}

/// Planning needs a language model, so this test cannot plan. It sends a step
/// the daemon holds with the unattended declaration, as a command-line run or a
/// plan that failed part-way would leave behind, and checks the server refuses
/// it: only a step this server returned from `sysknife_plan` is approvable. The
/// approving path itself, plan then execute through one server, is covered in
/// `mcp_server::unattended_tests` against a fake daemon.
#[test]
fn an_unattended_server_refuses_a_declared_step_it_never_planned_over_stdio() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("daemon.sock");
    let daemon = RecordingDaemon::start(&socket, "low");
    let mut server = McpChild::spawn_with_args(
        &[
            "--dangerously-skip-approval",
            "--yes",
            "--max-risk",
            "high",
            "mcp-server",
        ],
        &[
            ("SYSKNIFE_SOCKET", socket.as_os_str()),
            ("SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT", OsStr::new("1")),
        ],
    );
    initialise(&mut server);

    server.send(
        &serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    );
    let listed = server.recv_response();
    assert!(
        !execute_requires_receipt(&listed),
        "an unattended server must not require the caller to bring a receipt"
    );

    server.send(&execute_without_receipt());
    let reply = server.recv_response();
    let text = reply.to_string();
    assert!(
        reply.get("error").is_some() || reply["result"]["isError"] == true,
        "{reply}"
    );
    assert!(text.contains("did not plan"), "{reply}");
    assert!(text.contains("sysknife approve"), "{reply}");
    assert!(
        daemon.workflow_requests().is_empty(),
        "the server asked the daemon nothing about a step it never planned: {:?}",
        daemon.workflow_requests()
    );
}

/// `--yes --max-risk high` is the CLI's own pair. Without the dangerous flag and
/// its environment key they must change nothing about the MCP server.
#[test]
fn without_the_two_keys_the_server_stays_attended_whatever_else_is_passed() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("daemon.sock");
    let daemon = RecordingDaemon::start(&socket, "low");
    let mut server = McpChild::spawn_with_args(
        &["--yes", "--max-risk", "high", "mcp-server"],
        &[("SYSKNIFE_SOCKET", socket.as_os_str())],
    );
    initialise(&mut server);

    server.send(
        &serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    );
    assert!(execute_requires_receipt(&server.recv_response()));

    server.send(&execute_without_receipt());
    let reply = server.recv_response();
    assert!(
        reply.get("error").is_some() || reply["result"]["isError"] == true,
        "an attended server must reject a step with no receipt: {reply}"
    );
    assert_eq!(
        daemon.workflow_requests(),
        Vec::<String>::new(),
        "nothing reached the daemon"
    );
}

#[test]
fn the_unattended_flag_without_yes_refuses_to_start_and_says_so() {
    let output = Command::new(env!("CARGO_BIN_EXE_sysknife"))
        .args(["--dangerously-skip-approval", "mcp-server"])
        .env("SYSKNIFE_SOCKET", "/nonexistent/sysknife-mcp-test.sock")
        .env("SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run sysknife mcp-server");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--yes"), "{stderr}");
    assert!(stderr.contains("--max-risk"), "{stderr}");
    assert!(
        !stderr.contains("approval gate is OFF"),
        "a server that refuses to start must not first announce the gate is off: {stderr}"
    );
    assert!(
        output.stdout.is_empty(),
        "nothing but JSON-RPC may reach stdout: {:?}",
        output.stdout
    );
}

/// The server has no dry-run mode and nobody to pause for. Accepting either
/// flag would run the agent's steps for real while the command line said
/// otherwise, so the server refuses to start, before it prints the banner.
#[test]
fn the_unattended_flag_with_dry_run_or_step_by_step_refuses_to_start() {
    for flag in ["--dry-run", "--step-by-step"] {
        let output = Command::new(env!("CARGO_BIN_EXE_sysknife"))
            .args([
                "--dangerously-skip-approval",
                "--yes",
                "--max-risk",
                "high",
                flag,
                "mcp-server",
            ])
            .env("SYSKNIFE_SOCKET", "/nonexistent/sysknife-mcp-test.sock")
            .env("SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT", "1")
            .stdin(Stdio::null())
            .output()
            .expect("run sysknife mcp-server");
        assert_eq!(output.status.code(), Some(1), "{flag}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(flag), "{flag}: {stderr}");
        assert!(
            !stderr.contains("approval gate is OFF"),
            "{flag}: the banner printed before the refusal: {stderr}"
        );
        assert!(output.stdout.is_empty(), "{flag}: {:?}", output.stdout);
    }
}
