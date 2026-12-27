//! Async daemon client over the sysknife-daemon Unix socket.
//!
//! Protocol: JSON messages with a 4-byte little-endian length prefix (max 4 MiB).
//!
//! ## Connection model
//!
//! Each operation opens a fresh connection, exchanges its messages, then closes.
//! This mirrors `tests/e2e/bin/TestDaemonClient` and keeps the client stateless.
//!
//! ## Sync vs async
//!
//! `DaemonClient` implements [`StateClient`] with blocking `std::os::unix::net`
//! IO so `sysknife-brain`'s planner can call it directly from a sync closure.
//! When calling `plan_intent` from an async runtime, wrap the call in
//! `tokio::task::spawn_blocking` so the blocking socket IO does not stall the
//! executor.
//!
//! `preview` and `execute` are `async` and use `tokio::net::UnixStream`.
//!
//! ## ANSI stripping
//!
//! Captured and streamed *command output* passes through [`strip_ansi_escapes`]
//! before being returned to callers.
//!
//! That is not the whole story, and used to be documented as if it were: the
//! `PreviewEnvelope` / `ResultEnvelope` fields are deserialized straight from
//! the response and reach callers exactly as the daemon sent them. Their
//! summaries and warnings are neutralised where they are displayed, by
//! [`crate::operator_text::operator_safe`], which also covers the model-written
//! plan summaries this module never sees.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;
use sysknife_brain::planner::PlanningError;
use sysknife_brain::state_client::{CuratedState, StateClient};
use sysknife_core::distro::DistroId;
use sysknife_types::MAX_MESSAGE_BYTES;
use sysknife_types::{ApprovalReceipt, PreviewEnvelope, ResultEnvelope, TransactionId};

/// Which daemon answered, for MCP result attribution (#621).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct HostIdentity {
    /// The daemon's `host_name` from `QueryState`.
    pub name: String,
    /// The daemon's `machine_id_hash` (#146), when it reports one — the
    /// stable identity across hostname changes and duplicates.
    pub machine_id_hash: Option<String>,
}

pub use sysknife_cli::fleet_previews::PreparedPreview;

#[derive(Clone, Debug, PartialEq)]
pub struct ApprovalDetails {
    pub transaction_id: TransactionId,
    pub action_name: String,
    pub preview: PreviewEnvelope,
}

use crate::error::CliError;

/// Execution can lose its final reply after the daemon has accepted the action.
/// Keep that uncertainty separate from the CLI's unchanged error/exit contract.
pub(crate) struct ExecuteFailure {
    pub error: CliError,
    pub outcome_unknown: bool,
}

impl ExecuteFailure {
    fn failed(error: CliError) -> Self {
        Self {
            error,
            outcome_unknown: false,
        }
    }

    fn unknown(error: CliError) -> Self {
        Self {
            error,
            outcome_unknown: true,
        }
    }
}

const SOCKET_TIMEOUT: Duration = Duration::from_secs(10);

/// One `query_state` reply, with every field a caller might need (#619).
///
/// `doctor` needs the fingerprint from the same round trip it already makes for
/// connectivity, so the fingerprint costs it nothing extra. Keeping the three
/// fields together is what lets `state_with_distro` stay a thin wrapper and its
/// callers — `mcp_server.rs` and the existing tests — remain untouched.
pub(crate) struct StateSnapshot {
    pub state: CuratedState,
    pub distro: Option<DistroId>,
    pub audit_key_fingerprint: Option<String>,
}

/// Read `audit_key_fingerprint` out of a `state` object, tolerating everything an
/// older or partial daemon can do.
///
/// Absence, `null`, a non-string and the empty string all yield `None`. The empty
/// string is folded in on purpose: the daemon never emits `Some("")`, so a stray
/// one is a bug on the other side, and treating it as "reported, blank" would be
/// indistinguishable from "reported nothing" to a pinned caller anyway.
fn fingerprint_field(state: &Value) -> Option<String> {
    state
        .get("audit_key_fingerprint")?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// Distribution used for planning and tool discovery, with diagnostic provenance.
pub(crate) struct TargetDistro {
    pub distro: Option<DistroId>,
    pub source: &'static str,
}

impl TargetDistro {
    pub(crate) fn resolve(remote: Option<DistroId>) -> Self {
        Self::resolve_with(remote, || sysknife_core::distro::detect().ok())
    }

    fn resolve_with(remote: Option<DistroId>, local: impl FnOnce() -> Option<DistroId>) -> Self {
        match remote {
            Some(distro) => Self {
                distro: Some(distro),
                source: "daemon",
            },
            None => Self {
                distro: local(),
                source: "local fallback",
            },
        }
    }

    pub(crate) fn label(&self) -> String {
        self.distro
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "unknown".into())
    }

    pub(crate) fn warning(&self) -> Option<&'static str> {
        (self.source != "daemon").then_some(
            "daemon distro unavailable; using local fallback. The daemon may be unreachable or too old to report its distro. Restart the MCP server after the daemon is ready to refresh its tool list."
        )
    }
}

/// Longest gap tolerated between frames while an action streams.
///
/// The short `SOCKET_TIMEOUT` is wrong here: a legitimate action can run
/// for tens of minutes and say nothing while it works. This only has to be
/// longer than the daemon's own action ceiling, so that a daemon that is
/// alive but permanently silent eventually surfaces as an error instead of
/// freezing the CLI — and, through it, an entire MCP session.
const EXECUTE_FRAME_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60 + 300);

// ---------------------------------------------------------------------------
// SocketTarget — Unix socket path or vsock CID:PORT
// ---------------------------------------------------------------------------

/// Where the daemon listens.  Constructed from `SYSKNIFE_SOCKET` env var via
/// [`SocketTarget::try_from_str`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SocketTarget {
    Unix(PathBuf),
    /// Connect to a VM daemon over virtio-vsock.
    #[cfg(target_os = "linux")]
    Vsock {
        cid: u32,
        port: u32,
    },
}

impl SocketTarget {
    /// Parse a socket target from a string.
    ///
    /// Accepted forms:
    /// - `vsock://CID:PORT`  — virtio-vsock (Linux only)
    /// - `unix:///path`      — Unix domain socket
    /// - `/absolute/path`    — bare path → Unix socket
    pub fn try_from_str(s: &str) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        if let Some(rest) = s.strip_prefix("vsock://") {
            let (cid_str, port_str) = rest
                .split_once(':')
                .ok_or_else(|| format!("vsock URI must be vsock://CID:PORT, got: {s}"))?;
            let cid = cid_str
                .parse::<u32>()
                .map_err(|_| format!("invalid CID in vsock URI: {s}"))?;
            let port = port_str
                .parse::<u32>()
                .map_err(|_| format!("invalid port in vsock URI: {s}"))?;
            return Ok(Self::Vsock { cid, port });
        }
        if let Some(path) = s.strip_prefix("unix://") {
            return Ok(Self::Unix(PathBuf::from(path)));
        }
        Ok(Self::Unix(PathBuf::from(s)))
    }

    /// The target as a user-facing URI, in the same form [`Self::try_from_str`]
    /// accepts.
    ///
    /// Every message that mentions the socket uses this. `{:?}` would print
    /// `Unix("/run/sysknife/daemon.sock")`, which is Rust's internals rather
    /// than something a reader can paste back into `SYSKNIFE_SOCKET`.
    pub fn label(&self) -> String {
        match self {
            Self::Unix(path) => format!("unix://{}", path.display()),
            #[cfg(target_os = "linux")]
            Self::Vsock { cid, port } => format!("vsock://{cid}:{port}"),
        }
    }
}

impl From<PathBuf> for SocketTarget {
    fn from(p: PathBuf) -> Self {
        Self::Unix(p)
    }
}

/// Read the pre-shared token for vsock connections from `SYSKNIFE_TOKEN`.
fn vsock_token() -> Option<String> {
    let t = std::env::var("SYSKNIFE_TOKEN").ok()?;
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

// ---------------------------------------------------------------------------
// Framing — sync (used by StateClient impl)
// ---------------------------------------------------------------------------

fn write_framed(stream: &mut impl Write, msg: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(msg.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "message too large"))?;
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(msg)
}

fn read_framed(stream: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_MESSAGE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame too large: {len} bytes"),
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Framing — async (used by preview / execute)
// ---------------------------------------------------------------------------

async fn write_framed_async<W>(stream: &mut W, msg: &[u8]) -> std::io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    let len = u32::try_from(msg.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "message too large"))?;
    stream.write_all(&len.to_le_bytes()).await?;
    stream.write_all(msg).await?;
    Ok(())
}

async fn read_framed_async<R>(stream: &mut R) -> std::io::Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_MESSAGE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame too large: {len} bytes"),
        ));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Transport enums — unify sync and async streams without trait objects
// ---------------------------------------------------------------------------

/// Sync connection wrapper: either a Unix socket or a vsock socket.
enum SyncStream {
    Unix(UnixStream),
    #[cfg(target_os = "linux")]
    Vsock(vsock::VsockStream),
}

impl SyncStream {
    fn write_frame(&mut self, msg: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Unix(s) => write_framed(s, msg),
            #[cfg(target_os = "linux")]
            Self::Vsock(s) => write_framed(s, msg),
        }
    }

    fn read_frame(&mut self) -> std::io::Result<Vec<u8>> {
        match self {
            Self::Unix(s) => read_framed(s),
            #[cfg(target_os = "linux")]
            Self::Vsock(s) => read_framed(s),
        }
    }
}

/// Async connection wrapper: either a Unix socket or a vsock socket.
enum AsyncStream {
    Unix(tokio::net::UnixStream),
    #[cfg(target_os = "linux")]
    Vsock(tokio_vsock::VsockStream),
}

impl AsyncStream {
    async fn write_frame(&mut self, msg: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Unix(s) => write_framed_async(s, msg).await,
            #[cfg(target_os = "linux")]
            Self::Vsock(s) => write_framed_async(s, msg).await,
        }
    }

    async fn read_frame(&mut self) -> std::io::Result<Vec<u8>> {
        match self {
            Self::Unix(s) => read_framed_async(s).await,
            #[cfg(target_os = "linux")]
            Self::Vsock(s) => read_framed_async(s).await,
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn strip_ansi(s: &str) -> String {
    strip_ansi_escapes::strip_str(s)
}

/// Parse a JSON value as an array of strings.
///
/// `null` / missing fields are treated as empty lists — the daemon returns
/// `null` for array fields that do not apply to the current host type
/// (e.g. `layered_packages` on a non-ostree system).
///
/// Returns `Err` if the value is a non-null, non-array type or if any array
/// element is not a JSON string, so that actual protocol violations still
/// surface rather than being silently truncated.
fn string_array(field: &str, v: &Value) -> Result<Vec<String>, PlanningError> {
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v.as_array().ok_or_else(|| {
        PlanningError::StateUnavailable(format!("field '{field}' is not an array"))
    })?;
    arr.iter()
        .enumerate()
        .map(|(i, x)| {
            x.as_str().map(String::from).ok_or_else(|| {
                PlanningError::StateUnavailable(format!("field '{field}[{i}]' is not a string"))
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// DaemonClient
// ---------------------------------------------------------------------------

/// Information returned by [`DaemonClient::describe`].
pub struct DescribeInfo {
    /// Formatted command string, e.g. `"timedatectl"` or `"sudo hostnamectl set-hostname myhost"`.
    pub command: String,
}

/// Client for the sysknife-daemon socket (Unix or vsock).
#[derive(Clone)]
pub struct DaemonClient {
    target: SocketTarget,
}

impl DaemonClient {
    /// Construct with the resolved socket target (caller handles config/env lookup).
    pub fn new(target: impl Into<SocketTarget>) -> Self {
        Self {
            target: target.into(),
        }
    }

    // ------------------------------------------------------------------
    // Sync connect
    // ------------------------------------------------------------------

    fn connect_sync(&self) -> Result<SyncStream, PlanningError> {
        match &self.target {
            SocketTarget::Unix(path) => {
                let stream = UnixStream::connect(path).map_err(|e| {
                    PlanningError::StateUnavailable(format!(
                        "cannot reach the SysKnife daemon at unix://{}: {e}",
                        path.display()
                    ))
                })?;
                stream
                    .set_read_timeout(Some(SOCKET_TIMEOUT))
                    .map_err(|e| PlanningError::StateUnavailable(format!("set timeout: {e}")))?;
                stream
                    .set_write_timeout(Some(SOCKET_TIMEOUT))
                    .map_err(|e| PlanningError::StateUnavailable(format!("set timeout: {e}")))?;
                Ok(SyncStream::Unix(stream))
            }
            #[cfg(target_os = "linux")]
            SocketTarget::Vsock { cid, port } => {
                let mut stream =
                    vsock::VsockStream::connect_with_cid_port(*cid, *port).map_err(|e| {
                        PlanningError::StateUnavailable(format!(
                            "cannot reach the SysKnife daemon at vsock://{cid}:{port}: {e}"
                        ))
                    })?;
                stream
                    .set_read_timeout(Some(SOCKET_TIMEOUT))
                    .map_err(|e| PlanningError::StateUnavailable(format!("set timeout: {e}")))?;
                stream
                    .set_write_timeout(Some(SOCKET_TIMEOUT))
                    .map_err(|e| PlanningError::StateUnavailable(format!("set timeout: {e}")))?;
                let token = vsock_token().ok_or_else(|| {
                    PlanningError::StateUnavailable(
                        "SYSKNIFE_TOKEN is not set; vsock connections require a pre-shared token"
                            .into(),
                    )
                })?;
                let auth_bytes =
                    serde_json::to_vec(&serde_json::json!({"type": "auth", "token": token}))
                        .map_err(|e| {
                            PlanningError::StateUnavailable(format!("serialize auth: {e}"))
                        })?;
                write_framed(&mut stream, &auth_bytes)
                    .map_err(|e| PlanningError::StateUnavailable(format!("send auth: {e}")))?;
                Ok(SyncStream::Vsock(stream))
            }
        }
    }

    // ------------------------------------------------------------------
    // Async connect
    // ------------------------------------------------------------------

    async fn connect_async(&self) -> Result<AsyncStream, CliError> {
        match &self.target {
            SocketTarget::Unix(path) => {
                let stream =
                    tokio::time::timeout(SOCKET_TIMEOUT, tokio::net::UnixStream::connect(path))
                        .await
                        .map_err(|_| {
                            CliError::ConfigOrDaemon(format!(
                                "timed out connecting to {}",
                                path.display()
                            ))
                        })?
                        .map_err(|e| {
                            CliError::ConfigOrDaemon(format!(
                                "cannot connect to {}: {e}",
                                path.display()
                            ))
                        })?;
                Ok(AsyncStream::Unix(stream))
            }
            #[cfg(target_os = "linux")]
            SocketTarget::Vsock { cid, port } => {
                use tokio_vsock::{VsockAddr, VsockStream};
                let addr = VsockAddr::new(*cid, *port);
                let mut stream = VsockStream::connect(addr).await.map_err(|e| {
                    CliError::ConfigOrDaemon(format!("cannot connect to vsock {cid}:{port}: {e}"))
                })?;
                let token = vsock_token().ok_or_else(|| {
                    CliError::ConfigOrDaemon(
                        "SYSKNIFE_TOKEN is not set; vsock connections require a pre-shared token"
                            .into(),
                    )
                })?;
                let auth_bytes =
                    serde_json::to_vec(&serde_json::json!({"type": "auth", "token": token}))
                        .map_err(|e| CliError::ConfigOrDaemon(format!("serialize auth: {e}")))?;
                tokio::time::timeout(SOCKET_TIMEOUT, write_framed_async(&mut stream, &auth_bytes))
                    .await
                    .map_err(|_| CliError::ConfigOrDaemon("auth frame send timed out".into()))?
                    .map_err(|e| CliError::ConfigOrDaemon(format!("send auth: {e}")))?;
                Ok(AsyncStream::Vsock(stream))
            }
        }
    }

    // ------------------------------------------------------------------
    // Sync internals (called by StateClient impl)
    // ------------------------------------------------------------------

    fn curated_state_inner(&self) -> Result<CuratedState, PlanningError> {
        self.state_with_distro().map(|(state, _)| state)
    }

    pub(crate) fn target_distro(&self) -> TargetDistro {
        self.target_distro_with(|| sysknife_core::distro::detect().ok())
    }

    fn target_distro_with(&self, local: impl FnOnce() -> Option<DistroId>) -> TargetDistro {
        TargetDistro::resolve_with(self.state_with_distro().ok().and_then(|(_, d)| d), local)
    }

    /// One QueryState exchange supplies both connectivity and target identity.
    ///
    /// Thin wrapper over [`Self::state_snapshot`] for the callers that want only
    /// the state and the distro; the signature predates the fingerprint and is
    /// kept so `mcp_server.rs` and the existing tests are untouched.
    pub(crate) fn state_with_distro(
        &self,
    ) -> Result<(CuratedState, Option<DistroId>), PlanningError> {
        self.state_snapshot().map(|s| (s.state, s.distro))
    }

    /// One QueryState exchange, keeping every field of the reply that a caller
    /// might need.
    pub(crate) fn state_snapshot(&self) -> Result<StateSnapshot, PlanningError> {
        let mut stream = self.connect_sync()?;

        let req = serde_json::to_vec(&serde_json::json!({
            "type": "query_state",
            "request_id": "cli-state"
        }))
        .map_err(|e| PlanningError::StateUnavailable(format!("serialize: {e}")))?;

        stream
            .write_frame(&req)
            .map_err(|e| PlanningError::StateUnavailable(format!("send: {e}")))?;

        let raw = stream
            .read_frame()
            .map_err(|e| PlanningError::StateUnavailable(format!("recv: {e}")))?;

        let resp: Value = serde_json::from_slice(&raw)
            .map_err(|e| PlanningError::StateUnavailable(format!("parse: {e}")))?;

        match resp["type"].as_str() {
            Some("state_response") => {
                let s = resp
                    .get("state")
                    .ok_or_else(|| PlanningError::StateUnavailable("missing state field".into()))?;
                let host = s["host_name"]
                    .as_str()
                    .ok_or_else(|| PlanningError::StateUnavailable("missing host_name".into()))?;
                let deployment = s["deployment"].as_str().unwrap_or("");
                let state = CuratedState::new(
                    host,
                    deployment,
                    string_array("services", &s["services"])?,
                    string_array("flatpaks", &s["flatpaks"])?,
                    string_array("toolboxes", &s["toolboxes"])?,
                    string_array("layered_packages", &s["layered_packages"])?,
                    string_array("containers", &s["containers"])?,
                    string_array("users", &s["users"])?,
                )
                .map_err(PlanningError::StateUnavailable)?;
                // Missing/null fields are normal for old daemons. Unknown future
                // variants also use the compatibility fallback.
                let distro = s
                    .get("host_distro")
                    .and_then(|d| serde_json::from_value(d.clone()).ok());
                let audit_key_fingerprint = fingerprint_field(s);
                Ok(StateSnapshot {
                    state,
                    distro,
                    audit_key_fingerprint,
                })
            }
            Some("error_response") => Err(PlanningError::StateUnavailable(format!(
                "daemon error: {}",
                resp["message"].as_str().unwrap_or("unknown")
            ))),
            _ => Err(PlanningError::StateUnavailable(
                "unexpected response type".into(),
            )),
        }
    }

    /// Best-effort query of the daemon's machine-id hash (#146), used only to
    /// decide the `audit verify` wrong-machine caveat. Any failure — no daemon
    /// reachable, a timeout, or an older daemon that does not report the field —
    /// yields `None`, and the caller falls back to the env-based heuristic.
    pub fn machine_id_hash(&self) -> Option<String> {
        let mut stream = self.connect_sync().ok()?;
        let req = serde_json::to_vec(&serde_json::json!({
            "type": "query_state",
            "request_id": "cli-machine-id"
        }))
        .ok()?;
        stream.write_frame(&req).ok()?;
        let raw = stream.read_frame().ok()?;
        let resp: Value = serde_json::from_slice(&raw).ok()?;
        resp.get("state")?
            .get("machine_id_hash")?
            .as_str()
            // Treat an empty string the same as absent, symmetric with the daemon
            // side (which never emits Some("")), so a stray "" can never be read
            // as a machine-id that matches anything.
            .filter(|s| !s.is_empty())
            .map(String::from)
    }

    /// Read the daemon's audit-key fingerprint for the pin (#619).
    ///
    /// The two outcomes are deliberately different, because they send an operator
    /// to different fixes:
    ///
    /// * `Err` — the exchange itself failed (connect, write, read, or a reply that
    ///   is not a `state_response`). The caller reports the daemon as unreachable.
    /// * `Ok(None)` — the daemon answered and did not report a fingerprint: an
    ///   older build, or an empty field. This is the trap `check_pin` fails on.
    ///
    /// Collapsing both into `None`, as this first did, made `doctor` diagnose a
    /// stopped daemon as "an older daemon … or unset the pin" — the wrong message,
    /// with advice that switches the guard off.
    pub fn audit_key_fingerprint(&self) -> Result<Option<String>, PlanningError> {
        let mut stream = self.connect_sync()?;
        let req = serde_json::to_vec(&serde_json::json!({
            "type": "query_state",
            "request_id": "cli-audit-key-fingerprint"
        }))
        .map_err(|e| PlanningError::StateUnavailable(format!("serialize: {e}")))?;
        stream
            .write_frame(&req)
            .map_err(|e| PlanningError::StateUnavailable(format!("send: {e}")))?;
        let raw = stream
            .read_frame()
            .map_err(|e| PlanningError::StateUnavailable(format!("recv: {e}")))?;
        let resp: Value = serde_json::from_slice(&raw)
            .map_err(|e| PlanningError::StateUnavailable(format!("parse: {e}")))?;
        // A daemon that answered with an error, or with no state object at all,
        // did not decline to report a fingerprint — the probe never got that far.
        match resp["type"].as_str() {
            Some("state_response") => {}
            Some("error_response") => {
                return Err(PlanningError::StateUnavailable(format!(
                    "daemon error: {}",
                    resp["message"].as_str().unwrap_or("no message")
                )))
            }
            other => {
                return Err(PlanningError::StateUnavailable(format!(
                    "unexpected response type: {}",
                    other.unwrap_or("none")
                )))
            }
        }
        let state = resp.get("state").ok_or_else(|| {
            PlanningError::StateUnavailable("missing state in query_state reply".into())
        })?;
        Ok(fingerprint_field(state))
    }

    /// Best-effort host identity for MCP result attribution (#621): which host
    /// answered, so an agent with two daemons wired up can tell their results
    /// apart. Any failure — no daemon reachable, a timeout, a missing
    /// `host_name` — yields `None`, and the caller reports `host: null` rather
    /// than inventing a name.
    pub fn host_identity(&self) -> Option<HostIdentity> {
        let mut stream = self.connect_sync().ok()?;
        let req = serde_json::to_vec(&serde_json::json!({
            "type": "query_state",
            "request_id": "mcp-host-identity"
        }))
        .ok()?;
        stream.write_frame(&req).ok()?;
        let raw = stream.read_frame().ok()?;
        let resp: Value = serde_json::from_slice(&raw).ok()?;
        let state = resp.get("state")?;
        let name = match state.get("host_name").and_then(|h| h.as_str()) {
            // Symmetric with CuratedState: a daemon that reports an empty
            // host_name is broken, not nameless.
            Some(s) if !s.is_empty() => s.to_string(),
            _ => return None,
        };
        let machine_id_hash = state
            .get("machine_id_hash")
            .and_then(|h| h.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from);
        Some(HostIdentity {
            name,
            machine_id_hash,
        })
    }

    fn query_action_inner(
        &self,
        action_name: &str,
        params: &Value,
    ) -> Result<String, PlanningError> {
        let mut stream = self.connect_sync()?;

        let req = serde_json::to_vec(&serde_json::json!({
            "type": "query_action",
            "request_id": format!("cli-query-{action_name}"),
            "action_name": action_name,
            "params": params,
        }))
        .map_err(|e| PlanningError::StateUnavailable(format!("serialize: {e}")))?;

        stream
            .write_frame(&req)
            .map_err(|e| PlanningError::StateUnavailable(format!("send: {e}")))?;

        let raw = stream
            .read_frame()
            .map_err(|e| PlanningError::StateUnavailable(format!("recv: {e}")))?;

        let resp: Value = serde_json::from_slice(&raw)
            .map_err(|e| PlanningError::StateUnavailable(format!("parse: {e}")))?;

        match resp["type"].as_str() {
            Some("query_action_response") => {
                let output = resp["output"].as_str().ok_or_else(|| {
                    PlanningError::StateUnavailable(
                        "query_action_response missing 'output' string field".into(),
                    )
                })?;
                Ok(strip_ansi(output))
            }
            Some("error_response") => Err(PlanningError::StateUnavailable(format!(
                "daemon error: {}",
                resp["message"].as_str().unwrap_or("unknown")
            ))),
            _ => Err(PlanningError::StateUnavailable(
                "unexpected response type".into(),
            )),
        }
    }

    /// Structured audit-log history for the MCP `sysknife_history` tool and
    /// `sysknife --json history`.
    ///
    /// Sends a `query_history` request and returns typed rows (with
    /// `created_at` and `risk_level`) instead of the human-formatted
    /// `ListJobHistory` text the CLI display path uses.
    pub fn query_history(
        &self,
        limit: Option<u32>,
        status_filter: Option<&str>,
        action_filter: Option<&str>,
        since: Option<&str>,
    ) -> Result<Vec<sysknife_daemon::transactions::JobHistoryEntry>, PlanningError> {
        let mut stream = self.connect_sync()?;

        let req = serde_json::to_vec(&serde_json::json!({
            "type": "query_history",
            "request_id": "cli-query-history",
            "limit": limit,
            "status_filter": status_filter,
            "action_filter": action_filter,
            "since": since,
        }))
        .map_err(|e| PlanningError::StateUnavailable(format!("serialize: {e}")))?;

        stream
            .write_frame(&req)
            .map_err(|e| PlanningError::StateUnavailable(format!("send: {e}")))?;

        let raw = stream
            .read_frame()
            .map_err(|e| PlanningError::StateUnavailable(format!("recv: {e}")))?;

        let resp: Value = serde_json::from_slice(&raw)
            .map_err(|e| PlanningError::StateUnavailable(format!("parse: {e}")))?;

        match resp["type"].as_str() {
            Some("history_response") => serde_json::from_value(resp["entries"].clone())
                .map_err(|e| PlanningError::StateUnavailable(format!("parse entries: {e}"))),
            Some("error_response") => Err(PlanningError::StateUnavailable(format!(
                "daemon error: {}",
                resp["message"].as_str().unwrap_or("unknown")
            ))),
            _ => Err(PlanningError::StateUnavailable(
                "unexpected response type".into(),
            )),
        }
    }

    // ------------------------------------------------------------------
    // Async operations
    // ------------------------------------------------------------------

    /// Preview a plan step and return its persisted transaction identity,
    /// declaring whether this client's approval gate is lifted.
    ///
    /// The daemon records the declaration in the signed transaction row. It
    /// grants nothing, so a client that omits it gains no permission; what it
    /// loses is the audit trail saying no human approved. That is why
    /// `run_intent` refuses when it declared unattended and the marker does
    /// not come back: an unrecorded unattended run is the one outcome worth
    /// failing over.
    pub async fn preview_declaring(
        &self,
        action_name: &str,
        params: &Value,
        unattended: bool,
    ) -> Result<PreparedPreview, CliError> {
        let mut stream = self.connect_async().await?;

        let req = serde_json::to_vec(&serde_json::json!({
            "type": "preview",
            "request_id": format!("cli-preview-{action_name}"),
            "action_name": action_name,
            "params": params,
            "unattended": unattended,
        }))
        .map_err(|e| CliError::ConfigOrDaemon(format!("serialize: {e}")))?;

        tokio::time::timeout(SOCKET_TIMEOUT, stream.write_frame(&req))
            .await
            .map_err(|_| {
                CliError::ConfigOrDaemon(format!(
                    "timed out after {}s sending the request to the daemon",
                    SOCKET_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|e| CliError::ConfigOrDaemon(format!("send: {e}")))?;

        let raw = tokio::time::timeout(SOCKET_TIMEOUT, stream.read_frame())
            .await
            .map_err(|_| CliError::ConfigOrDaemon(format!(
                "timed out after {}s waiting for the next frame from the daemon; the job may still be running server-side",
                SOCKET_TIMEOUT.as_secs()
            )))?
            .map_err(|e| CliError::ConfigOrDaemon(format!("recv: {e}")))?;

        let resp: Value = serde_json::from_slice(&raw)
            .map_err(|e| CliError::ConfigOrDaemon(format!("parse response: {e}")))?;

        match resp["type"].as_str() {
            Some("preview_response") => {
                let envelope: PreviewEnvelope = serde_json::from_value(resp["preview"].clone())
                    .map_err(|e| {
                        CliError::ConfigOrDaemon(format!("parse preview envelope: {e}"))
                    })?;
                let transaction_id = resp["transaction_id"]
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .ok_or_else(|| {
                        CliError::ConfigOrDaemon(
                            "preview_response missing transaction_id".to_string(),
                        )
                    })?;
                Ok(PreparedPreview {
                    transaction_id: TransactionId::new(transaction_id),
                    preview: envelope,
                })
            }
            Some("error_response") => Err(CliError::PlanningFailed(format!(
                "{}: {}",
                resp["category"].as_str().unwrap_or("error"),
                resp["message"].as_str().unwrap_or("unknown")
            ))),
            _ => Err(CliError::ConfigOrDaemon(format!(
                "unexpected response type: {:?}",
                resp["type"]
            ))),
        }
    }

    /// Fetch the daemon-authoritative preview before asking for approval.
    pub async fn approval_details(
        &self,
        transaction_id: &TransactionId,
    ) -> Result<ApprovalDetails, CliError> {
        let mut stream = self.connect_async().await?;
        let req = serde_json::to_vec(&serde_json::json!({
            "type": "approval_details",
            "request_id": format!("cli-approval-details-{transaction_id}"),
            "transaction_id": transaction_id,
        }))
        .map_err(|e| CliError::ConfigOrDaemon(format!("serialize: {e}")))?;
        tokio::time::timeout(SOCKET_TIMEOUT, stream.write_frame(&req))
            .await
            .map_err(|_| {
                CliError::ConfigOrDaemon(format!(
                    "timed out after {}s sending the request to the daemon",
                    SOCKET_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|e| CliError::ConfigOrDaemon(format!("send: {e}")))?;
        let raw = tokio::time::timeout(SOCKET_TIMEOUT, stream.read_frame())
            .await
            .map_err(|_| CliError::ConfigOrDaemon(format!(
                "timed out after {}s waiting for the next frame from the daemon; the job may still be running server-side",
                SOCKET_TIMEOUT.as_secs()
            )))?
            .map_err(|e| CliError::ConfigOrDaemon(format!("recv: {e}")))?;
        let resp: Value = serde_json::from_slice(&raw)
            .map_err(|e| CliError::ConfigOrDaemon(format!("parse response: {e}")))?;
        match resp["type"].as_str() {
            Some("approval_details_response") => {
                let required = |field: &str| {
                    resp[field]
                        .as_str()
                        .filter(|value| !value.is_empty())
                        .map(str::to_string)
                        .ok_or_else(|| {
                            CliError::ConfigOrDaemon(format!(
                                "approval_details_response missing {field}"
                            ))
                        })
                };
                Ok(ApprovalDetails {
                    transaction_id: TransactionId::new(required("transaction_id")?),
                    action_name: required("action_name")?,
                    preview: serde_json::from_value(resp["preview"].clone()).map_err(|e| {
                        CliError::ConfigOrDaemon(format!("parse approval preview: {e}"))
                    })?,
                })
            }
            Some("error_response") => Err(CliError::ConfigOrDaemon(format!(
                "approval lookup failed ({}): {}",
                resp["category"].as_str().unwrap_or("error"),
                resp["message"].as_str().unwrap_or("unknown")
            ))),
            _ => Err(CliError::ConfigOrDaemon(format!(
                "unexpected response type: {:?}",
                resp["type"]
            ))),
        }
    }

    /// Approve one exact preview and receive its one-time execution receipt.
    pub async fn approve(
        &self,
        transaction_id: &TransactionId,
    ) -> Result<ApprovalReceipt, CliError> {
        let mut stream = self.connect_async().await?;
        let req = serde_json::to_vec(&serde_json::json!({
            "type": "approve",
            "request_id": format!("cli-approve-{transaction_id}"),
            "transaction_id": transaction_id,
        }))
        .map_err(|e| CliError::ConfigOrDaemon(format!("serialize: {e}")))?;
        tokio::time::timeout(SOCKET_TIMEOUT, stream.write_frame(&req))
            .await
            .map_err(|_| {
                CliError::ConfigOrDaemon(format!(
                    "timed out after {}s sending the request to the daemon",
                    SOCKET_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|e| CliError::ConfigOrDaemon(format!("send: {e}")))?;
        let raw = tokio::time::timeout(SOCKET_TIMEOUT, stream.read_frame())
            .await
            .map_err(|_| CliError::ConfigOrDaemon(format!(
                "timed out after {}s waiting for the next frame from the daemon; the job may still be running server-side",
                SOCKET_TIMEOUT.as_secs()
            )))?
            .map_err(|e| CliError::ConfigOrDaemon(format!("recv: {e}")))?;
        let resp: Value = serde_json::from_slice(&raw)
            .map_err(|e| CliError::ConfigOrDaemon(format!("parse response: {e}")))?;
        match resp["type"].as_str() {
            Some("approval_response") => resp["approval_receipt"]
                .as_str()
                .filter(|receipt| !receipt.is_empty())
                .map(ApprovalReceipt::new)
                .ok_or_else(|| {
                    CliError::ConfigOrDaemon(
                        "approval_response missing approval_receipt".to_string(),
                    )
                }),
            Some("error_response") => Err(CliError::ConfigOrDaemon(format!(
                "approval rejected ({}): {}",
                resp["category"].as_str().unwrap_or("error"),
                resp["message"].as_str().unwrap_or("unknown")
            ))),
            _ => Err(CliError::ConfigOrDaemon(format!(
                "unexpected response type: {:?}",
                resp["type"]
            ))),
        }
    }

    /// Describe an action: returns command, risk level, reboot requirement.
    pub async fn describe(
        &self,
        action_name: &str,
        params: &Value,
    ) -> Result<DescribeInfo, CliError> {
        let mut stream = self.connect_async().await?;

        let req = serde_json::to_vec(&serde_json::json!({
            "type": "describe",
            "request_id": format!("cli-describe-{action_name}"),
            "action_name": action_name,
            "params": params,
        }))
        .map_err(|e| CliError::ConfigOrDaemon(format!("serialize: {e}")))?;

        tokio::time::timeout(SOCKET_TIMEOUT, stream.write_frame(&req))
            .await
            .map_err(|_| {
                CliError::ConfigOrDaemon(format!(
                    "timed out after {}s sending the request to the daemon",
                    SOCKET_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|e| CliError::ConfigOrDaemon(format!("send: {e}")))?;

        let raw = tokio::time::timeout(SOCKET_TIMEOUT, stream.read_frame())
            .await
            .map_err(|_| CliError::ConfigOrDaemon(format!(
                "timed out after {}s waiting for the next frame from the daemon; the job may still be running server-side",
                SOCKET_TIMEOUT.as_secs()
            )))?
            .map_err(|e| CliError::ConfigOrDaemon(format!("recv: {e}")))?;

        let resp: Value = serde_json::from_slice(&raw)
            .map_err(|e| CliError::ConfigOrDaemon(format!("parse response: {e}")))?;

        match resp["type"].as_str() {
            Some("describe_response") => Ok(DescribeInfo {
                command: resp["command"].as_str().unwrap_or("").to_string(),
            }),
            Some("error_response") => Err(CliError::PlanningFailed(format!(
                "{}: {}",
                resp["category"].as_str().unwrap_or("error"),
                resp["message"].as_str().unwrap_or("unknown")
            ))),
            _ => Err(CliError::ConfigOrDaemon(format!(
                "unexpected response type: {}",
                resp["type"]
            ))),
        }
    }

    /// Execute a previously previewed step.  `on_line` is called for each
    /// progress line with ANSI escapes already stripped.
    pub async fn execute(
        &self,
        transaction_id: &TransactionId,
        action_name: &str,
        params: &Value,
        approval_receipt: &ApprovalReceipt,
        mut on_line: impl FnMut(&str),
    ) -> Result<ResultEnvelope, CliError> {
        self.execute_with_outcome(
            transaction_id,
            action_name,
            params,
            approval_receipt,
            &mut on_line,
        )
        .await
        .map_err(|failure| failure.error)
    }

    pub(crate) async fn execute_with_outcome(
        &self,
        transaction_id: &TransactionId,
        action_name: &str,
        params: &Value,
        approval_receipt: &ApprovalReceipt,
        mut on_line: impl FnMut(&str),
    ) -> Result<ResultEnvelope, ExecuteFailure> {
        let mut stream = self.connect_async().await.map_err(ExecuteFailure::failed)?;

        let req = serde_json::to_vec(&serde_json::json!({
            "type": "execute",
            "request_id": format!("cli-exec-{action_name}"),
            "transaction_id": transaction_id,
            "action_name": action_name,
            "params": params,
            "approval_receipt": approval_receipt.as_str(),
        }))
        .map_err(|e| ExecuteFailure::failed(CliError::ConfigOrDaemon(format!("serialize: {e}"))))?;

        tokio::time::timeout(SOCKET_TIMEOUT, stream.write_frame(&req))
            .await
            .map_err(|_| {
                ExecuteFailure::unknown(CliError::ConfigOrDaemon(format!(
                    "timed out after {}s sending the request to the daemon",
                    SOCKET_TIMEOUT.as_secs()
                )))
            })?
            .map_err(|e| ExecuteFailure::unknown(CliError::ConfigOrDaemon(format!("send: {e}"))))?;

        loop {
            let raw = tokio::time::timeout(EXECUTE_FRAME_TIMEOUT, stream.read_frame())
                .await
                .map_err(|_| ExecuteFailure::unknown(CliError::ExecutionFailed(format!(
                    "timed out after {}s waiting for the next frame from the daemon; the job may still be running server-side",
                    EXECUTE_FRAME_TIMEOUT.as_secs()
                ))))?
                .map_err(|e| ExecuteFailure::unknown(CliError::ExecutionFailed(format!("recv: {e}"))))?;

            let resp: Value = serde_json::from_slice(&raw).map_err(|e| {
                ExecuteFailure::unknown(CliError::ExecutionFailed(format!("parse: {e}")))
            })?;

            match resp["type"].as_str() {
                Some("job_started") => {}
                Some("job_progress") => {
                    let line = resp["line"].as_str().ok_or_else(|| {
                        ExecuteFailure::unknown(CliError::ExecutionFailed(
                            "job_progress message missing 'line' string field".into(),
                        ))
                    })?;
                    on_line(&strip_ansi(line));
                }
                Some("job_completed") => {
                    let envelope: ResultEnvelope = serde_json::from_value(resp["result"].clone())
                        .map_err(|e| {
                        ExecuteFailure::unknown(CliError::ExecutionFailed(format!(
                            "parse result: {e}"
                        )))
                    })?;
                    return Ok(envelope);
                }
                Some("error_response") => {
                    return Err(ExecuteFailure::failed(CliError::ExecutionFailed(format!(
                        "{}: {}",
                        resp["category"].as_str().unwrap_or("error"),
                        resp["message"].as_str().unwrap_or("unknown")
                    ))));
                }
                Some("conflict_response") => {
                    // The daemon refuses resource conflicts before claiming
                    // the receipt or starting the action. This is a known
                    // rejection, rather than a lost completion reply.
                    let message = resp["message"].as_str().ok_or_else(|| {
                        ExecuteFailure::unknown(CliError::ExecutionFailed(
                            "conflict_response message missing 'message' string field".into(),
                        ))
                    })?;
                    return Err(ExecuteFailure::failed(CliError::ExecutionFailed(format!(
                        "conflict: {message}"
                    ))));
                }
                _ => {
                    return Err(ExecuteFailure::unknown(CliError::ExecutionFailed(format!(
                        "unexpected response type: {:?}",
                        resp["type"]
                    ))));
                }
            }
        }
    }
}

impl StateClient for DaemonClient {
    fn curated_state(&self) -> Result<CuratedState, PlanningError> {
        self.curated_state_inner()
    }

    fn query_action(&self, action_name: &str, params: &Value) -> Result<String, PlanningError> {
        self.query_action_inner(action_name, params)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use sysknife_types::{JobState, RiskLevel};

    static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Returns a unique temp socket path per test invocation.
    fn temp_socket_path() -> std::path::PathBuf {
        let n = SOCKET_COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!("sysknife-cli-test-{}-{n}.sock", std::process::id()))
    }

    /// Spawn a background thread that accepts one sync connection and runs
    /// `handler` on the accepted stream.
    fn serve_sync<F>(path: &std::path::Path, handler: F) -> std::thread::JoinHandle<()>
    where
        F: FnOnce(UnixStream) + Send + 'static,
    {
        use std::os::unix::net::UnixListener;
        let listener = UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handler(stream);
        })
    }

    // -----------------------------------------------------------------------
    // Test 1: curated_state sends query_state and parses the state_response
    // -----------------------------------------------------------------------
    #[test]
    fn curated_state_sends_query_state_and_parses_response() {
        let socket_path = temp_socket_path();
        let handle = serve_sync(&socket_path, |mut stream| {
            let raw = read_framed(&mut stream).unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(
                req["type"].as_str(),
                Some("query_state"),
                "wrong request type"
            );

            let resp = serde_json::json!({
                "type": "state_response",
                "request_id": req["request_id"],
                "state": {
                    "host_name": "testhost",
                    "deployment": "ostree-commit-abc",
                    "services": ["sshd.service", "nginx.service"],
                    "flatpaks": [],
                    "toolboxes": [],
                    "layered_packages": ["vim"],
                    "containers": [],
                    "users": ["alice", "bob"]
                }
            });
            write_framed(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();
        });

        let client = DaemonClient::new(socket_path.clone());
        let state = client.curated_state().unwrap();
        handle.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);

        assert_eq!(state.host_name(), "testhost");
        assert_eq!(state.deployment(), "ostree-commit-abc");
        assert_eq!(state.services(), &["sshd.service", "nginx.service"]);
        assert_eq!(state.layered_packages(), &["vim"]);
        assert_eq!(state.users(), &["alice", "bob"]);
    }

    fn state_response_with(machine_id_hash: Option<&str>, request_id: &Value) -> Value {
        let mut state = serde_json::json!({
            "host_name": "h", "deployment": "", "services": [], "flatpaks": [],
            "toolboxes": [], "layered_packages": [], "containers": [], "users": []
        });
        if let Some(h) = machine_id_hash {
            state["machine_id_hash"] = serde_json::json!(h);
        }
        serde_json::json!({
            "type": "state_response",
            "request_id": request_id,
            "state": state
        })
    }

    #[test]
    fn remote_distro_overrides_local_and_old_daemons_fall_back() {
        use sysknife_core::distro::DistroId;
        for remote in [
            Some(DistroId::Ubuntu {
                major: 24,
                minor: 4,
            }),
            None,
        ] {
            let socket_path = temp_socket_path();
            let reported = remote.clone();
            let handle = serve_sync(&socket_path, move |mut stream| {
                let req: Value =
                    serde_json::from_slice(&read_framed(&mut stream).unwrap()).unwrap();
                assert_eq!(req["type"], "query_state");
                let mut resp = state_response_with(None, &req["request_id"]);
                if let Some(distro) = reported {
                    resp["state"]["host_distro"] = serde_json::to_value(distro).unwrap();
                }
                write_framed(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();
            });
            let local = DistroId::FedoraSilverblue { version: 41 };
            let resolved =
                DaemonClient::new(socket_path.clone()).target_distro_with(|| Some(local.clone()));
            assert_eq!(resolved.distro, remote.clone().or(Some(local)));
            assert_eq!(
                resolved.source,
                if remote.is_some() {
                    "daemon"
                } else {
                    "local fallback"
                }
            );
            let hint = resolved
                .distro
                .as_ref()
                .map(crate::runner::distro_id_to_hint);
            let prompt = sysknife_brain::prompt::build_system_prompt(None, hint.as_ref());
            assert_eq!(
                prompt.contains("AptInstall"),
                remote.is_some(),
                "an Ubuntu daemon must produce the Debian prompt even with a Fedora local detector"
            );
            handle.join().unwrap();
            std::fs::remove_file(socket_path).unwrap();
        }
        let resolved = DaemonClient::new(temp_socket_path())
            .target_distro_with(|| Some(DistroId::FedoraSilverblue { version: 41 }));
        assert_eq!(resolved.source, "local fallback");
        assert_eq!(
            resolved.distro,
            Some(DistroId::FedoraSilverblue { version: 41 })
        );
    }

    #[test]
    fn machine_id_hash_queries_state_and_extracts_the_hash() {
        let socket_path = temp_socket_path();
        let handle = serve_sync(&socket_path, |mut stream| {
            let raw = read_framed(&mut stream).unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(req["type"].as_str(), Some("query_state"));
            let resp = state_response_with(Some("abc123"), &req["request_id"]);
            write_framed(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();
        });
        let got = DaemonClient::new(socket_path.clone()).machine_id_hash();
        handle.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);
        assert_eq!(got.as_deref(), Some("abc123"));
    }

    // ── host_identity (#621) ─────────────────────────────────────────────

    #[test]
    fn host_identity_reports_the_daemons_name_and_hash() {
        let socket_path = temp_socket_path();
        let handle = serve_sync(&socket_path, |mut stream| {
            let raw = read_framed(&mut stream).unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(req["type"].as_str(), Some("query_state"));
            let resp = state_response_with(Some("abc123"), &req["request_id"]);
            write_framed(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();
        });
        let got = DaemonClient::new(socket_path.clone()).host_identity();
        handle.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);
        let got = got.expect("a healthy mock daemon answers the host probe");
        assert_eq!(got.name, "h");
        assert_eq!(got.machine_id_hash.as_deref(), Some("abc123"));
    }

    #[test]
    fn host_identity_is_none_when_the_daemon_omits_host_name() {
        let socket_path = temp_socket_path();
        let handle = serve_sync(&socket_path, |mut stream| {
            let raw = read_framed(&mut stream).unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            // Strip host_name: an older/broken daemon that cannot say who it is.
            let resp = serde_json::json!({
                "type": "state_response",
                "request_id": req["request_id"],
                "state": {
                    "deployment": "", "services": [], "flatpaks": [],
                    "toolboxes": [], "layered_packages": [], "containers": [],
                    "users": []
                }
            });
            write_framed(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();
        });
        let got = DaemonClient::new(socket_path.clone()).host_identity();
        handle.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);
        assert_eq!(got, None, "no name means no attribution — never invent one");
    }

    #[test]
    fn machine_id_hash_is_none_when_the_daemon_omits_the_field() {
        // An older daemon that does not report machine_id_hash -> None, so the
        // caller falls back to the env heuristic rather than misreading absence.
        let socket_path = temp_socket_path();
        let handle = serve_sync(&socket_path, |mut stream| {
            let raw = read_framed(&mut stream).unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            let resp = state_response_with(None, &req["request_id"]);
            write_framed(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();
        });
        let got = DaemonClient::new(socket_path.clone()).machine_id_hash();
        handle.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);
        assert_eq!(got, None);
    }

    #[test]
    fn machine_id_hash_is_none_when_the_daemon_is_unreachable() {
        let client = DaemonClient::new(PathBuf::from("/tmp/sysknife-no-such-socket-mid146.sock"));
        assert_eq!(client.machine_id_hash(), None);
    }

    #[test]
    fn machine_id_hash_treats_an_empty_string_as_absent() {
        // A stray "" must never be read as a machine-id that could match anything.
        let socket_path = temp_socket_path();
        let handle = serve_sync(&socket_path, |mut stream| {
            let raw = read_framed(&mut stream).unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            let resp = state_response_with(Some(""), &req["request_id"]);
            write_framed(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();
        });
        let got = DaemonClient::new(socket_path.clone()).machine_id_hash();
        handle.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);
        assert_eq!(got, None);
    }

    // -----------------------------------------------------------------------
    // Test 1b: curated_state accepts null for optional array fields
    //   (daemon returns null for fields not applicable on non-ostree hosts)
    // -----------------------------------------------------------------------
    #[test]
    fn curated_state_null_array_fields_treated_as_empty() {
        let socket_path = temp_socket_path();
        let handle = serve_sync(&socket_path, |mut stream| {
            let raw = read_framed(&mut stream).unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            let resp = serde_json::json!({
                "type": "state_response",
                "request_id": req["request_id"],
                "state": {
                    "host_name": "devhost",
                    "deployment": null,
                    "services": ["sshd.service"],
                    "flatpaks": null,
                    "toolboxes": null,
                    "layered_packages": null,
                    "containers": null,
                    "users": ["alice"]
                }
            });
            write_framed(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();
        });

        let client = DaemonClient::new(socket_path.clone());
        let state = client.curated_state().unwrap();
        handle.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);

        assert_eq!(state.host_name(), "devhost");
        assert_eq!(state.deployment(), ""); // null → empty string
        assert!(state.flatpaks().is_empty(), "null flatpaks → empty");
        assert!(state.toolboxes().is_empty(), "null toolboxes → empty");
        assert!(
            state.layered_packages().is_empty(),
            "null layered_packages → empty"
        );
        assert!(state.containers().is_empty(), "null containers → empty");
    }

    // -----------------------------------------------------------------------
    // Test 2: query_action sends query_action request and strips ANSI escapes
    // -----------------------------------------------------------------------
    #[test]
    fn query_action_strips_ansi_from_output() {
        let socket_path = temp_socket_path();
        let handle = serve_sync(&socket_path, |mut stream| {
            let raw = read_framed(&mut stream).unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(req["type"].as_str(), Some("query_action"));
            assert_eq!(req["action_name"].as_str(), Some("GetDiskUsage"));

            let resp = serde_json::json!({
                "type": "query_action_response",
                "request_id": req["request_id"],
                "action_name": "GetDiskUsage",
                // ANSI green around "50G", reset, then plain text
                "output": "\x1b[32m50G\x1b[0m free on /"
            });
            write_framed(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();
        });

        let client = DaemonClient::new(socket_path.clone());
        let output = client
            .query_action("GetDiskUsage", &serde_json::json!({}))
            .unwrap();
        handle.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);

        assert_eq!(output, "50G free on /", "ANSI escapes must be stripped");
    }

    // -----------------------------------------------------------------------
    // Test 3: preview sends a preview request and returns the envelope
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn preview_sends_request_and_returns_envelope() {
        let socket_path = temp_socket_path();
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();

        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let raw = read_framed_async(&mut stream).await.unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(req["type"].as_str(), Some("preview"), "wrong request type");
            assert_eq!(req["action_name"].as_str(), Some("GetDiskUsage"));

            let resp = serde_json::json!({
                "type": "preview_response",
                "request_id": req["request_id"],
                "transaction_id": "tx-abc123",
                "preview": {
                    "summary": "Collect disk usage statistics",
                    "risk_level": "low",
                    "current_state": {},
                    "proposed_change": {},
                    "expected_side_effects": [],
                    "reboot_required": false,
                    "rollback_available": false,
                    "warnings": [],
                    "request_hash": "abcdef1234"
                }
            });
            write_framed_async(&mut stream, &serde_json::to_vec(&resp).unwrap())
                .await
                .unwrap();
        });

        let client = DaemonClient::new(socket_path.clone());
        let envelope = client
            .preview_declaring("GetDiskUsage", &serde_json::json!({}), false)
            .await
            .unwrap();

        mock.await.unwrap();
        let _ = tokio::fs::remove_file(&socket_path).await;

        assert_eq!(envelope.transaction_id.as_str(), "tx-abc123");
        assert_eq!(envelope.preview.request_hash.as_str(), "abcdef1234");
        assert_eq!(envelope.preview.summary, "Collect disk usage statistics");
        assert_eq!(envelope.preview.risk_level, RiskLevel::Low);
        assert!(!envelope.preview.reboot_required);
    }

    #[tokio::test]
    async fn approve_sends_transaction_and_returns_receipt() {
        let socket_path = temp_socket_path();
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();

        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let raw = read_framed_async(&mut stream).await.unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(req["type"], "approve");
            assert_eq!(req["transaction_id"], "tx-abc123");

            let resp = serde_json::json!({
                "type": "approval_response",
                "request_id": req["request_id"],
                "transaction_id": "tx-abc123",
                "approval_receipt": "receipt-abc"
            });
            write_framed_async(&mut stream, &serde_json::to_vec(&resp).unwrap())
                .await
                .unwrap();
        });

        let receipt = DaemonClient::new(socket_path.clone())
            .approve(&TransactionId::new("tx-abc123"))
            .await
            .unwrap();

        mock.await.unwrap();
        let _ = tokio::fs::remove_file(&socket_path).await;
        assert_eq!(receipt.as_str(), "receipt-abc");
    }

    #[tokio::test]
    async fn approval_details_returns_authoritative_preview() {
        let socket_path = temp_socket_path();
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();

        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let raw = read_framed_async(&mut stream).await.unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(req["type"], "approval_details");
            assert_eq!(req["transaction_id"], "tx-abc123");
            let resp = serde_json::json!({
                "type": "approval_details_response",
                "request_id": req["request_id"],
                "transaction_id": "tx-abc123",
                "action_name": "AptInstall",
                "preview": {
                    "summary": "Install vim",
                    "risk_level": "medium",
                    "current_state": {},
                    "proposed_change": {"package": "vim"},
                    "expected_side_effects": [],
                    "reboot_required": false,
                    "rollback_available": true,
                    "warnings": [],
                    "request_hash": "abcdef1234"
                }
            });
            write_framed_async(&mut stream, &serde_json::to_vec(&resp).unwrap())
                .await
                .unwrap();
        });

        let details = DaemonClient::new(socket_path.clone())
            .approval_details(&TransactionId::new("tx-abc123"))
            .await
            .unwrap();
        mock.await.unwrap();
        let _ = tokio::fs::remove_file(&socket_path).await;

        assert_eq!(details.transaction_id.as_str(), "tx-abc123");
        assert_eq!(details.action_name, "AptInstall");
        assert_eq!(details.preview.summary, "Install vim");
        assert_eq!(details.preview.proposed_change["package"], "vim");
    }

    // -----------------------------------------------------------------------
    // Test 4: execute streams progress lines (ANSI stripped) and returns result
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn execute_streams_progress_and_returns_result() {
        let socket_path = temp_socket_path();
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();

        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let raw = read_framed_async(&mut stream).await.unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(req["type"].as_str(), Some("execute"), "wrong request type");
            assert_eq!(req["transaction_id"].as_str(), Some("tx-abc123"));
            assert_eq!(req["approval_receipt"].as_str(), Some("receipt-abc"));

            for msg in [
                serde_json::json!({
                    "type": "job_started",
                    "request_id": req["request_id"],
                    "job_id": "job-42",
                    "transaction_id": "tx-abc123"
                }),
                serde_json::json!({
                    "type": "job_progress",
                    "job_id": "job-42",
                    // ANSI bold markers around "Collecting"
                    "line": "\x1b[1mCollecting\x1b[0m disk stats…"
                }),
                serde_json::json!({
                    "type": "job_progress",
                    "job_id": "job-42",
                    "line": "Done."
                }),
                serde_json::json!({
                    "type": "job_completed",
                    "job_id": "job-42",
                    "result": {
                        "status": "succeeded",
                        "summary": "Disk stats collected",
                        "warnings": [],
                        "job_id": "job-42",
                        "needs_reboot": false,
                        "rollback_ref": null,
                        "transaction_id": "tx-abc123"
                    }
                }),
            ] {
                write_framed_async(&mut stream, &serde_json::to_vec(&msg).unwrap())
                    .await
                    .unwrap();
            }
        });

        let client = DaemonClient::new(socket_path.clone());
        let mut lines: Vec<String> = Vec::new();
        let result = client
            .execute(
                &TransactionId::new("tx-abc123"),
                "GetDiskUsage",
                &serde_json::json!({}),
                &ApprovalReceipt::new("receipt-abc"),
                |line| lines.push(line.to_owned()),
            )
            .await
            .unwrap();

        mock.await.unwrap();
        let _ = tokio::fs::remove_file(&socket_path).await;

        // ANSI must be stripped from progress lines
        assert_eq!(lines, vec!["Collecting disk stats…", "Done."]);
        assert_eq!(result.status, JobState::Succeeded);
        assert_eq!(result.summary, "Disk stats collected");
        assert!(!result.needs_reboot);
        assert_eq!(result.transaction_id, "tx-abc123");
    }

    // The real CLI's checked execution boundary, not a status-only simulation:
    // two framed execute RPCs are served by a daemon double, the second job
    // completes unsuccessfully, and the third planned action is never sent.
    #[tokio::test]
    async fn checked_execution_stops_after_failed_or_rebooting_daemon_result() {
        use crate::runner::execute_step_checked;
        use std::time::Duration;

        for (terminal_status, expected_exit) in [("failed", 2), ("needs_reboot", 5)] {
            let socket_path = temp_socket_path();
            let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
            let mock = tokio::spawn(async move {
                let mut actions = Vec::new();
                for index in 0..2 {
                    let (mut stream, _) =
                        tokio::time::timeout(Duration::from_secs(3), listener.accept())
                            .await
                            .expect("step request never arrived")
                            .unwrap();
                    let raw = read_framed_async(&mut stream).await.unwrap();
                    let req: Value = serde_json::from_slice(&raw).unwrap();
                    assert_eq!(req["type"], "execute");
                    assert_eq!(req["approval_receipt"], "test-receipt");
                    actions.push(req["action_name"].as_str().unwrap().to_owned());
                    let status = if index == 0 {
                        "succeeded"
                    } else {
                        terminal_status
                    };
                    for msg in [
                        serde_json::json!({
                            "type":"job_started",
                            "request_id":req["request_id"],
                            "job_id":format!("job-{index}"),
                            "transaction_id":req["transaction_id"]
                        }),
                        serde_json::json!({
                            "type":"job_completed",
                            "job_id":format!("job-{index}"),
                            "result":{
                                "status":status,
                                "summary":if index == 0 { "first succeeded" } else { "second stopped" },
                                "warnings":[],
                                "job_id":format!("job-{index}"),
                                "needs_reboot":terminal_status == "needs_reboot" && index == 1,
                                "rollback_ref":null,
                                "transaction_id":req["transaction_id"]
                            }
                        }),
                    ] {
                        write_framed_async(&mut stream, &serde_json::to_vec(&msg).unwrap())
                            .await
                            .unwrap();
                    }
                }
                // A faulty loop would send a third execute request to the mock.
                if let Ok(Ok((_stream, _))) =
                    tokio::time::timeout(Duration::from_millis(150), listener.accept()).await
                {
                    panic!("third planned action was executed after {terminal_status}");
                }
                actions
            });

            let client = DaemonClient::new(socket_path.clone());
            let mut completed = Vec::new();
            let mut attempted = 0usize;
            let mut failure = None;
            for name in ["GetDiskUsage", "GetMemoryInfo", "GetCpuInfo"] {
                attempted += 1;
                let result = execute_step_checked(
                    &client,
                    &TransactionId::new(format!("test-tx-{attempted}")),
                    name,
                    &serde_json::json!({}),
                    &ApprovalReceipt::new("test-receipt"),
                    |_line| {},
                    |result| completed.push((result.status, result.summary.clone())),
                )
                .await;
                if let Err(err) = result {
                    failure = Some(err);
                    break;
                }
            }
            let actions = mock.await.unwrap();
            tokio::fs::remove_file(&socket_path).await.unwrap();
            assert_eq!(attempted, 2, "third action must not be attempted");
            assert_eq!(actions, ["GetDiskUsage", "GetMemoryInfo"]);
            assert_eq!(completed.len(), 2);
            assert_eq!(completed[0].0, JobState::Succeeded);
            assert_eq!(completed[1].1, "second stopped");
            let err = failure.expect("terminal daemon result must stop execution");
            assert_eq!(err.exit_code(), expected_exit);
            assert!(err.to_string().contains("GetMemoryInfo"), "{err}");
            assert!(err.to_string().contains("second stopped"), "{err}");
        }
    }

    // -----------------------------------------------------------------------
    // Test 5: connection failures map to the right error types
    // -----------------------------------------------------------------------
    #[test]
    fn curated_state_connection_failure_maps_to_state_unavailable() {
        let client = DaemonClient::new(PathBuf::from("/tmp/sysknife-no-such-socket-xyzzy.sock"));
        let err = client.curated_state().unwrap_err();
        match err {
            PlanningError::StateUnavailable(msg) => {
                // Names the target and keeps the OS cause. Asserting on the
                // socket path rather than the word "connect" is the stronger
                // contract: a message without the path is useless to a reader.
                assert!(
                    msg.contains("/tmp/sysknife-no-such-socket-xyzzy.sock"),
                    "error should name the socket, got: {msg}"
                );
                assert!(
                    msg.contains("No such file or directory"),
                    "error should keep the OS cause, got: {msg}"
                );
            }
            other => panic!("expected StateUnavailable, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn preview_connection_failure_maps_to_config_or_daemon() {
        let client = DaemonClient::new(PathBuf::from("/tmp/sysknife-no-such-socket-xyzzy.sock"));
        let err = client
            .preview_declaring("GetDiskUsage", &serde_json::json!({}), false)
            .await
            .unwrap_err();
        assert!(
            matches!(err, CliError::ConfigOrDaemon(_)),
            "expected ConfigOrDaemon, got {err:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Test 6: curated_state error_response maps to StateUnavailable
    // -----------------------------------------------------------------------
    #[test]
    fn curated_state_error_response_maps_to_state_unavailable() {
        let socket_path = temp_socket_path();
        let handle = serve_sync(&socket_path, |mut stream| {
            let raw = read_framed(&mut stream).unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            let resp = serde_json::json!({
                "type": "error_response",
                "request_id": req["request_id"],
                "message": "permission denied"
            });
            write_framed(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();
        });

        let client = DaemonClient::new(socket_path.clone());
        let err = client.curated_state().unwrap_err();
        handle.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);

        match err {
            PlanningError::StateUnavailable(msg) => {
                assert!(msg.contains("permission denied"), "got: {msg}");
            }
            other => panic!("expected StateUnavailable, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Test 7: curated_state unexpected response type maps to StateUnavailable
    // -----------------------------------------------------------------------
    #[test]
    fn curated_state_unexpected_response_type_maps_to_state_unavailable() {
        let socket_path = temp_socket_path();
        let handle = serve_sync(&socket_path, |mut stream| {
            let raw = read_framed(&mut stream).unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            let resp = serde_json::json!({
                "type": "totally_unknown",
                "request_id": req["request_id"]
            });
            write_framed(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();
        });

        let client = DaemonClient::new(socket_path.clone());
        let err = client.curated_state().unwrap_err();
        handle.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);

        match err {
            PlanningError::StateUnavailable(msg) => {
                assert!(msg.contains("unexpected response type"), "got: {msg}");
            }
            other => panic!("expected StateUnavailable, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Test 8: query_action error_response maps to StateUnavailable
    // -----------------------------------------------------------------------
    #[test]
    fn query_action_error_response_maps_to_state_unavailable() {
        let socket_path = temp_socket_path();
        let handle = serve_sync(&socket_path, |mut stream| {
            let raw = read_framed(&mut stream).unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            let resp = serde_json::json!({
                "type": "error_response",
                "request_id": req["request_id"],
                "message": "action failed: no such command"
            });
            write_framed(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();
        });

        let client = DaemonClient::new(socket_path.clone());
        let err = client
            .query_action("GetDiskUsage", &serde_json::json!({}))
            .unwrap_err();
        handle.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);

        match err {
            PlanningError::StateUnavailable(msg) => {
                assert!(msg.contains("action failed"), "got: {msg}");
            }
            other => panic!("expected StateUnavailable, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Test 9: query_action unexpected response type maps to StateUnavailable
    // -----------------------------------------------------------------------
    #[test]
    fn query_action_unexpected_response_type_maps_to_state_unavailable() {
        let socket_path = temp_socket_path();
        let handle = serve_sync(&socket_path, |mut stream| {
            let raw = read_framed(&mut stream).unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            let resp = serde_json::json!({
                "type": "bogus_type",
                "request_id": req["request_id"]
            });
            write_framed(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();
        });

        let client = DaemonClient::new(socket_path.clone());
        let err = client
            .query_action("GetDiskUsage", &serde_json::json!({}))
            .unwrap_err();
        handle.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);

        match err {
            PlanningError::StateUnavailable(msg) => {
                assert!(msg.contains("unexpected response type"), "got: {msg}");
            }
            other => panic!("expected StateUnavailable, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Test 10: execute error_response mid-stream maps to ExecutionFailed
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn execute_error_response_mid_stream_maps_to_execution_failed() {
        let socket_path = temp_socket_path();
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();

        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let raw = read_framed_async(&mut stream).await.unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();

            for msg in [
                serde_json::json!({
                    "type": "job_started",
                    "request_id": req["request_id"],
                    "job_id": "job-99",
                    "transaction_id": "tx-xyz"
                }),
                serde_json::json!({
                    "type": "job_progress",
                    "job_id": "job-99",
                    "line": "Starting\u{2026}"
                }),
                serde_json::json!({
                    "type": "error_response",
                    "category": "execution_error",
                    "message": "transaction failed"
                }),
            ] {
                write_framed_async(&mut stream, &serde_json::to_vec(&msg).unwrap())
                    .await
                    .unwrap();
            }
        });

        let client = DaemonClient::new(socket_path.clone());
        let mut lines: Vec<String> = Vec::new();
        let err = client
            .execute(
                &TransactionId::new("tx-xyz"),
                "InstallPackage",
                &serde_json::json!({"name": "vim"}),
                &ApprovalReceipt::new("receipt-abc"),
                |line| lines.push(line.to_owned()),
            )
            .await
            .unwrap_err();

        mock.await.unwrap();
        let _ = tokio::fs::remove_file(&socket_path).await;

        assert_eq!(lines, vec!["Starting\u{2026}"]);
        match err {
            CliError::ExecutionFailed(msg) => {
                assert!(msg.contains("transaction failed"), "got: {msg}");
            }
            other => panic!("expected ExecutionFailed, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Test 11: execute unexpected response type maps to ExecutionFailed
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn execute_unexpected_response_type_maps_to_execution_failed() {
        let socket_path = temp_socket_path();
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();

        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let raw = read_framed_async(&mut stream).await.unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();

            for msg in [
                serde_json::json!({
                    "type": "job_started",
                    "request_id": req["request_id"],
                    "job_id": "job-99",
                    "transaction_id": "tx-xyz"
                }),
                serde_json::json!({
                    "type": "job_queued",
                    "job_id": "job-99"
                }),
            ] {
                write_framed_async(&mut stream, &serde_json::to_vec(&msg).unwrap())
                    .await
                    .unwrap();
            }
        });

        let client = DaemonClient::new(socket_path.clone());
        let err = client
            .execute(
                &TransactionId::new("tx-xyz"),
                "InstallPackage",
                &serde_json::json!({"name": "vim"}),
                &ApprovalReceipt::new("receipt-abc"),
                |_line| {},
            )
            .await
            .unwrap_err();

        mock.await.unwrap();
        let _ = tokio::fs::remove_file(&socket_path).await;

        match err {
            CliError::ExecutionFailed(msg) => {
                assert!(msg.contains("unexpected response type"), "got: {msg}");
            }
            other => panic!("expected ExecutionFailed, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Test 12: read_framed rejects a frame exceeding MAX_MESSAGE_BYTES (sync)
    // -----------------------------------------------------------------------
    #[test]
    fn read_framed_rejects_frame_above_4mib() {
        let socket_path = temp_socket_path();
        let handle = serve_sync(&socket_path, |mut stream| {
            // Consume the client's request
            let _ = read_framed(&mut stream).unwrap();
            // Send an oversized length prefix — no body needed; the check fires first
            let oversized = (MAX_MESSAGE_BYTES as u32) + 1;
            stream.write_all(&oversized.to_le_bytes()).unwrap();
        });

        let client = DaemonClient::new(socket_path.clone());
        let err = client.curated_state().unwrap_err();
        handle.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);

        match err {
            PlanningError::StateUnavailable(msg) => {
                assert!(msg.contains("frame too large"), "got: {msg}");
            }
            other => panic!("expected StateUnavailable, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Test 13: read_framed_async rejects a frame exceeding MAX_MESSAGE_BYTES
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn read_framed_async_rejects_frame_above_4mib() {
        let socket_path = temp_socket_path();
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();

        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            use tokio::io::AsyncWriteExt;
            // Consume the client's request
            read_framed_async(&mut stream).await.unwrap();
            // Send an oversized length prefix
            let oversized = (MAX_MESSAGE_BYTES as u32) + 1;
            stream.write_all(&oversized.to_le_bytes()).await.unwrap();
        });

        let client = DaemonClient::new(socket_path.clone());
        let err = client
            .preview_declaring("GetDiskUsage", &serde_json::json!({}), false)
            .await
            .unwrap_err();

        mock.await.unwrap();
        let _ = tokio::fs::remove_file(&socket_path).await;

        match err {
            CliError::ConfigOrDaemon(msg) => {
                assert!(msg.contains("frame too large"), "got: {msg}");
            }
            other => panic!("expected ConfigOrDaemon, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Test 14: preview error_response maps to PlanningFailed
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn preview_error_response_maps_to_planning_failed() {
        let socket_path = temp_socket_path();
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();

        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let raw = read_framed_async(&mut stream).await.unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            let resp = serde_json::json!({
                "type": "error_response",
                "request_id": req["request_id"],
                "category": "action_not_found",
                "message": "GetFoo is not registered"
            });
            write_framed_async(&mut stream, &serde_json::to_vec(&resp).unwrap())
                .await
                .unwrap();
        });

        let client = DaemonClient::new(socket_path.clone());
        let err = client
            .preview_declaring("GetFoo", &serde_json::json!({}), false)
            .await
            .unwrap_err();

        mock.await.unwrap();
        let _ = tokio::fs::remove_file(&socket_path).await;

        match err {
            CliError::PlanningFailed(msg) => {
                assert!(msg.contains("action_not_found"), "got: {msg}");
                assert!(msg.contains("GetFoo is not registered"), "got: {msg}");
            }
            other => panic!("expected PlanningFailed, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Test 15: preview unexpected response type maps to ConfigOrDaemon
    // -----------------------------------------------------------------------
    #[tokio::test]
    async fn preview_unexpected_response_type_maps_to_config_or_daemon() {
        let socket_path = temp_socket_path();
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();

        let mock = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let raw = read_framed_async(&mut stream).await.unwrap();
            let req: Value = serde_json::from_slice(&raw).unwrap();
            let resp = serde_json::json!({
                "type": "something_new",
                "request_id": req["request_id"]
            });
            write_framed_async(&mut stream, &serde_json::to_vec(&resp).unwrap())
                .await
                .unwrap();
        });

        let client = DaemonClient::new(socket_path.clone());
        let err = client
            .preview_declaring("GetDiskUsage", &serde_json::json!({}), false)
            .await
            .unwrap_err();

        mock.await.unwrap();
        let _ = tokio::fs::remove_file(&socket_path).await;

        match err {
            CliError::ConfigOrDaemon(msg) => {
                assert!(msg.contains("unexpected response type"), "got: {msg}");
            }
            other => panic!("expected ConfigOrDaemon, got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // SocketTarget parsing
    // -----------------------------------------------------------------------

    #[test]
    fn socket_target_bare_path_is_unix() {
        let t = SocketTarget::try_from_str("/run/sysknife/daemon.sock").unwrap();
        assert_eq!(
            t,
            SocketTarget::Unix(PathBuf::from("/run/sysknife/daemon.sock"))
        );
    }

    #[test]
    fn socket_target_unix_uri_parses() {
        let t = SocketTarget::try_from_str("unix:///tmp/sysknife.sock").unwrap();
        assert_eq!(t, SocketTarget::Unix(PathBuf::from("/tmp/sysknife.sock")));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn socket_target_vsock_uri_parses() {
        let t = SocketTarget::try_from_str("vsock://3:7777").unwrap();
        assert_eq!(t, SocketTarget::Vsock { cid: 3, port: 7777 });
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn socket_target_vsock_invalid_cid_fails() {
        assert!(SocketTarget::try_from_str("vsock://notanumber:7777").is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn socket_target_vsock_missing_colon_fails() {
        assert!(SocketTarget::try_from_str("vsock://7777").is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn socket_target_vsock_invalid_port_fails() {
        assert!(SocketTarget::try_from_str("vsock://3:notaport").is_err());
    }

    // -----------------------------------------------------------------
    // Naming the target in connect failures
    //
    // "connect: No such file or directory (os error 2)" was the entire
    // message a user got when the daemon was not running — it never said
    // which socket was dialled, so there was nothing to check, fix, or
    // even paste into a bug report. `label()` also exists because the
    // socket was previously rendered with `{:?}`, printing
    // `Unix("/run/…")` at users.
    // -----------------------------------------------------------------

    #[test]
    fn socket_label_is_a_uri_a_user_can_act_on_not_a_debug_dump() {
        let unix = SocketTarget::Unix(PathBuf::from("/run/sysknife/daemon.sock"));
        assert_eq!(unix.label(), "unix:///run/sysknife/daemon.sock");
        assert!(!unix.label().contains("Unix("), "no Rust Debug formatting");
        // Round-trips through the parser it is meant to mirror.
        assert_eq!(SocketTarget::try_from_str(&unix.label()).unwrap(), unix);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn vsock_label_is_the_uri_form_the_parser_accepts() {
        let target = SocketTarget::Vsock { cid: 3, port: 7777 };
        assert_eq!(target.label(), "vsock://3:7777");
        assert_eq!(SocketTarget::try_from_str(&target.label()).unwrap(), target);
    }

    #[test]
    fn a_failed_unix_connect_names_the_socket_it_tried() {
        let missing = std::env::temp_dir().join("sysknife-does-not-exist-4f2a.sock");
        let client = DaemonClient::new(SocketTarget::Unix(missing.clone()));
        let err = client.curated_state().unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(missing.to_str().unwrap()),
            "the socket path must appear in the error, got: {msg}"
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_failed_vsock_connect_names_the_cid_and_port() {
        let client = DaemonClient::new(SocketTarget::Vsock {
            cid: 99,
            port: 7777,
        });
        let msg = client.curated_state().unwrap_err().to_string();
        assert!(msg.contains("99"), "cid must appear in: {msg}");
        assert!(msg.contains("7777"), "port must appear in: {msg}");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn vsock_connection_failure_maps_to_state_unavailable() {
        // CID 99 does not exist in CI — the connect must fail gracefully.
        let client = DaemonClient::new(SocketTarget::Vsock {
            cid: 99,
            port: 7777,
        });
        let err = client.curated_state().unwrap_err();
        match err {
            PlanningError::StateUnavailable(msg) => {
                assert!(
                    msg.contains("vsock://99:7777"),
                    "error should name the vsock target, got: {msg}"
                );
            }
            other => panic!("expected StateUnavailable, got {other:?}"),
        }
    }
}
