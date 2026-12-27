use std::collections::HashMap;
use std::sync::Arc;

use sysknife_core::{config::LacsConfig, default_database_path, default_listen_uri};
use sysknife_daemon::audit_forward::{self, AuditForwarder, AuditSinkSpec};
use sysknife_daemon::dispatcher::{resolve_caller, unix_connection_handler};
use sysknife_daemon::policy::PolicyTable;
use sysknife_daemon::state::{DaemonConfig, DaemonState};
use sysknife_daemon::state_collector::RealCommandRunner;
use sysknife_daemon::transport::listen::{bind_unix_listener, ListenTarget, ListenTargetError};
use tokio::net::UnixListener;
use tokio::sync::Semaphore;

/// How often the daemon sweeps `Queued` transactions that outlived the approval
/// TTL and cancels them. A third of the 15-minute TTL, so an abandoned preview
/// clears within ~5 min of expiry without hammering the store.
const STALE_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);

/// Maximum number of concurrent IPC connections the daemon accepts.
///
/// Each shell instance opens one connection per plan step. 16 slots allow
/// 16 concurrent shell sessions before excess connections are dropped.
/// Raising this too high risks file descriptor exhaustion (EMFILE) under load.
const MAX_CONNECTIONS: usize = 16;

#[tokio::main]
async fn main() {
    // Report through Display and exit. Returning `Result` from `main` makes Rust
    // print `Error: Io("Permission denied (os error 13)")` — Debug formatting,
    // no context — which was the worst message the daemon could produce, and it
    // appeared underneath the hand-written FATAL lines below as a duplicate.
    if let Err(e) = run().await {
        eprintln!("[sysknife-daemon] FATAL: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Apply config-file values as env var defaults before reading any config.
    // Must run before the tokio runtime starts worker threads.
    let lacs_config = LacsConfig::load();
    lacs_config.apply_defaults_to_env();

    let listen_uri = default_listen_uri();
    let database_path = default_database_path();

    // Build the policy table from `[policy.risk_overrides]` (if any). A
    // typo, an unknown action, or a downgrade attempt is a fatal startup
    // error — operators must see misconfiguration loudly, not silently.
    let raw_overrides: HashMap<String, String> = lacs_config
        .policy
        .as_ref()
        .and_then(|p| p.risk_overrides.clone())
        .unwrap_or_default();
    let policy = PolicyTable::from_overrides(&raw_overrides).inspect_err(|_| {
        // `main` prints the error itself; this adds the context it lacks.
        eprintln!("[sysknife-daemon] policy validation failed");
    })?;

    if policy.override_count() > 0 {
        eprintln!(
            "[sysknife-daemon] applying {} risk override(s) from [policy.risk_overrides]:",
            policy.override_count()
        );
        for (action, role) in policy.active_overrides() {
            eprintln!("[sysknife-daemon]   {action:30} → {role:?}");
        }
    }

    // Optional external audit log forwarding (UDP/TCP syslog). Spawned before
    // DaemonState is constructed so the state can hold the handle.
    let forwarder: Option<AuditForwarder> = match build_forwarder(lacs_config.audit.as_ref()) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[sysknife-daemon] audit forwarder config invalid");
            return Err(e.into());
        }
    };
    if forwarder.is_some() {
        eprintln!("[sysknife-daemon] audit-forward: external sink active");
    }

    let listen_target = ListenTarget::try_from_uri(&listen_uri)?;
    let config = DaemonConfig::new(listen_target.clone(), &database_path);

    // Storage backend selection. Default: SQLite at the database path.
    // `[storage] backend = "postgres"` connects to a managed Postgres (RDS,
    // Cloud SQL, Azure Flexible, Supabase, Neon, or self-hosted) — strongly
    // recommended when audit history must survive host loss.
    let state = match build_postgres_audit(lacs_config.storage.as_ref()).await {
        Ok(Some((audit, audit_key))) => {
            eprintln!("[sysknife-daemon] storage: using Postgres backend (URL hidden)");
            DaemonState::open_with_audit(config, policy, forwarder, audit, &audit_key)
        }
        Ok(None) => {
            eprintln!(
                "[sysknife-daemon] storage: using SQLite at {} \
                 (production deployments should switch to [storage] backend = \"postgres\")",
                database_path.display()
            );
            DaemonState::open_full(config, policy, forwarder)?
        }
        Err(e) => {
            eprintln!("[sysknife-daemon] postgres backend init failed");
            return Err(e.into());
        }
    };

    let runner = Arc::new(RealCommandRunner);
    let semaphore = Arc::new(Semaphore::new(MAX_CONNECTIONS));

    // Reconcile transactions orphaned by a previous crash/restart before we
    // accept any connection: a row still marked Running belonged to an execution
    // that died with the old process, so it is marked Failed rather than left as
    // a phantom in-flight row forever. Failure here is non-fatal — log and serve.
    match state.audit.reconcile_interrupted_running().await {
        Ok(0) => {}
        Ok(n) => eprintln!(
            "[sysknife-daemon] reconciled {n} interrupted (Running) transaction(s) as failed after restart"
        ),
        Err(e) => eprintln!(
            "[sysknife-daemon] WARNING: could not reconcile interrupted transactions: {e}"
        ),
    }

    // Periodically cancel Queued transactions that outlived the approval TTL, so
    // an abandoned preview does not linger forever as a phantom "queued" row in
    // `sysknife history`. cleanup_stale_queued only touches expired Queued rows
    // (never Running/Approved) — see the transactions.rs regression tests.
    {
        let sweep = state.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(STALE_SWEEP_INTERVAL);
            loop {
                ticker.tick().await;
                match sweep.audit.cleanup_stale_queued().await {
                    Ok(n) if n > 0 => {
                        eprintln!(
                            "[sysknife-daemon] swept {n} stale queued transaction(s) past TTL"
                        );
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("[sysknife-daemon] stale-queued sweep failed: {e}"),
                }
            }
        });
    }

    // Anchor signed checkpoints to an external append-only sink.
    //
    // The chain walk alone cannot detect tail truncation, and an attacker who
    // holds the signing key can re-sign a rewritten history so it verifies
    // perfectly. A previously anchored `(seq, tip)` is what exposes both. That
    // machinery existed and was tested but nothing ever called it, so the
    // defence was dormant unless an operator ran `sysknife audit checkpoint`
    // on a timer of their own.
    start_checkpoint_anchoring(&state, &database_path);

    match listen_target {
        ListenTarget::Unix(path) => {
            // The most likely first-run mistake is installing the system unit
            // and starting it without root. The error alone says only
            // "Permission denied", so add which directory and which uid, and
            // the two ways out.
            // Reported here rather than by `main` so the remediation follows the
            // error instead of preceding it.
            let std_listener = match bind_unix_listener(&ListenTarget::Unix(path.clone())) {
                Ok(listener) => listener,
                Err(e) => {
                    eprintln!("[sysknife-daemon] FATAL: {e}");
                    if matches!(e, ListenTargetError::Io(ref m) if m.contains("Permission denied"))
                    {
                        eprintln!(
                            "[sysknife-daemon] {} is not writable by uid {}. Either run the \
                             system service as root (sudo systemctl start sysknife-daemon), or \
                             point this daemon at a socket you own with \
                             SYSKNIFE_LISTEN_URI=unix://$XDG_RUNTIME_DIR/sysknife/daemon.sock",
                            path.parent().unwrap_or(&path).display(),
                            unsafe { libc::geteuid() },
                        );
                    }
                    std::process::exit(1);
                }
            };
            std_listener.set_nonblocking(true)?;
            let listener = UnixListener::from_std(std_listener)?;
            // Only true once the bind has actually succeeded.
            eprintln!("[sysknife-daemon] listening on {listen_uri}");
            unix_accept_loop(listener, state, runner, semaphore).await;
        }
        #[cfg(target_os = "linux")]
        ListenTarget::Vsock { port } => {
            use sysknife_daemon::transport::listen::bind_vsock_listener;
            let listener = bind_vsock_listener(port).inspect_err(|_| {
                eprintln!("[sysknife-daemon] cannot bind vsock port {port}");
            })?;
            eprintln!("[sysknife-daemon] listening on {listen_uri}");
            vsock_accept_loop(listener, state, runner, semaphore).await;
        }
    }

    Ok(())
}

/// Resolve when the process receives a shutdown signal — either SIGINT
/// (Ctrl-C, interactive use) or SIGTERM (what `systemctl stop` and most
/// service supervisors send). Without the SIGTERM arm the daemon has no
/// handler for it and the service manager hard-kills the process instead of
/// letting the accept loop break and unwind cleanly.
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut sigterm) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
        }
        Err(e) => {
            // Extremely unlikely (would require signal-handler exhaustion).
            // Degrade to SIGINT-only rather than failing to shut down at all.
            eprintln!(
                "[sysknife-daemon] WARNING: cannot install SIGTERM handler ({e}); \
                 responding to Ctrl-C (SIGINT) only"
            );
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

async fn unix_accept_loop(
    listener: UnixListener,
    state: sysknife_daemon::state::DaemonState,
    runner: Arc<RealCommandRunner>,
    semaphore: Arc<Semaphore>,
) {
    loop {
        tokio::select! {
            accept = listener.accept() => {
                match accept {
                    Ok((stream, _addr)) => {
                        match Arc::clone(&semaphore).try_acquire_owned() {
                            Ok(permit) => {
                                let caller = resolve_caller(&stream);
                                let state = state.clone();
                                let runner = Arc::clone(&runner);
                                tokio::spawn(async move {
                                    unix_connection_handler(stream, state, runner, caller).await;
                                    drop(permit);
                                });
                            }
                            Err(_) => {
                                eprintln!(
                                    "[sysknife-daemon] connection limit ({MAX_CONNECTIONS}) reached; \
                                     dropping new connection"
                                );
                            }
                        }
                    }
                    Err(e) => match classify_accept_error(&e) {
                        AcceptErrorAction::LogTransient => {
                            eprintln!("[sysknife-daemon] transient accept error: {e}");
                        }
                        AcceptErrorAction::BreakFatal => {
                            eprintln!("[sysknife-daemon] fatal accept error, shutting down: {e}");
                            break;
                        }
                    },
                }
            }
            _ = shutdown_signal() => {
                eprintln!("[sysknife-daemon] shutting down");
                break;
            }
        }
    }
}

/// Decision returned by [`classify_accept_error`] for the accept-loop's
/// `Err` arm.  `LogTransient` keeps the loop alive; `BreakFatal` exits
/// the loop and (eventually) the daemon process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptErrorAction {
    LogTransient,
    BreakFatal,
}

/// Classify an `io::Error` from `listener.accept()`.
///
/// `ConnectionAborted` and `ConnectionReset` happen routinely when a peer
/// closes the connection between the kernel signalling readiness and
/// `accept()` returning the fd — the loop must not treat these as fatal.
/// Anything else (`PermissionDenied`, `OutOfMemory`, `BadFileDescriptor`)
/// indicates the listener has lost its ability to serve connections; bail
/// out of the loop so the daemon can be restarted by its supervisor.
fn classify_accept_error(e: &std::io::Error) -> AcceptErrorAction {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset => {
            AcceptErrorAction::LogTransient
        }
        _ => AcceptErrorAction::BreakFatal,
    }
}

#[cfg(target_os = "linux")]
async fn vsock_accept_loop(
    listener: tokio_vsock::VsockListener,
    state: sysknife_daemon::state::DaemonState,
    runner: Arc<RealCommandRunner>,
    semaphore: Arc<Semaphore>,
) {
    use sysknife_daemon::dispatcher::vsock_connection_handler;

    loop {
        tokio::select! {
            accept = listener.accept() => {
                match accept {
                    Ok((stream, addr)) => {
                        eprintln!("[sysknife-daemon] vsock connection from cid={}", addr.cid());
                        match Arc::clone(&semaphore).try_acquire_owned() {
                            Ok(permit) => {
                                let state = state.clone();
                                let runner = Arc::clone(&runner);
                                tokio::spawn(async move {
                                    vsock_connection_handler(stream, state, runner).await;
                                    drop(permit);
                                });
                            }
                            Err(_) => {
                                eprintln!(
                                    "[sysknife-daemon] connection limit ({MAX_CONNECTIONS}) reached; \
                                     dropping vsock connection"
                                );
                            }
                        }
                    }
                    Err(e) => match classify_accept_error(&e) {
                        AcceptErrorAction::LogTransient => {
                            eprintln!("[sysknife-daemon] transient vsock accept error: {e}");
                        }
                        AcceptErrorAction::BreakFatal => {
                            eprintln!(
                                "[sysknife-daemon] fatal vsock accept error, shutting down: {e}"
                            );
                            break;
                        }
                    },
                }
            }
            _ = shutdown_signal() => {
                eprintln!("[sysknife-daemon] shutting down");
                break;
            }
        }
    }
}

/// Start periodic checkpoint anchoring, or say clearly that it is off.
///
/// Anchoring needs an *independent* append-only store — anchoring into the
/// same database an attacker already controls proves nothing — so it is opt-in
/// via `SYSKNIFE_CHECKPOINT_DB`. When unset the daemon still runs, but the
/// operator is told the truth at startup instead of being left to assume a
/// documented guarantee is active.
fn start_checkpoint_anchoring(state: &DaemonState, database_path: &std::path::Path) {
    use sysknife_daemon::checkpoint_sink::{
        spawn_periodic_anchor, PostgresCheckpointSink, DEFAULT_ANCHOR_INTERVAL,
    };

    let Ok(db_url) = std::env::var("SYSKNIFE_CHECKPOINT_DB") else {
        eprintln!(
            "[sysknife-daemon] checkpoint anchoring is OFF (SYSKNIFE_CHECKPOINT_DB unset). \
             The audit chain is still signed, but tail truncation and a rewrite by someone \
             holding the signing key are NOT detectable without an external anchor."
        );
        return;
    };

    let key_path = sysknife_daemon::audit_chain::resolve_audit_key_path(database_path);
    let key = match sysknife_daemon::audit_chain::AuditKey::load_or_generate(&key_path) {
        Ok(key) => Arc::new(key),
        Err(e) => {
            eprintln!(
                "[sysknife-daemon] checkpoint anchoring DISABLED: loading the audit key \
                 from {} failed: {e}",
                key_path.display()
            );
            return;
        }
    };

    let audit = Arc::clone(&state.audit);
    tokio::spawn(async move {
        // Connecting is done inside the task so a checkpoint database that is
        // slow or briefly down cannot delay the daemon accepting connections.
        match PostgresCheckpointSink::connect(&db_url).await {
            Ok(sink) => {
                eprintln!(
                    "[sysknife-daemon] checkpoint anchoring ON (every {}s)",
                    DEFAULT_ANCHOR_INTERVAL.as_secs()
                );
                spawn_periodic_anchor(audit, key, Arc::new(sink), DEFAULT_ANCHOR_INTERVAL);
            }
            Err(e) => {
                // Deliberately not fatal: losing the anchor must not take the
                // control plane down, but it must be loud.
                eprintln!(
                    "[sysknife-daemon] checkpoint anchoring DISABLED: connecting to the \
                     checkpoint database failed: {e}"
                );
            }
        }
    });
}

/// Build the audit forwarder from `[audit.forward]` config. Returns `None` if
/// no sinks are configured. Returns `Err` if a sink is enabled but its
/// configuration is invalid (e.g. unparseable host, or a UDP sink that is not
/// on loopback).
fn build_forwarder(
    audit: Option<&sysknife_core::config::AuditSection>,
) -> Result<Option<AuditForwarder>, std::io::Error> {
    let Some(audit) = audit else {
        return Ok(None);
    };
    let Some(forward) = audit.forward.as_ref() else {
        return Ok(None);
    };
    let Some(syslog) = forward.syslog.as_ref() else {
        return Ok(None);
    };
    syslog
        .validate()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let host: std::net::SocketAddr = syslog.host.parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "[audit.forward.syslog] host {:?} is not a valid host:port: {e}",
                syslog.host
            ),
        )
    })?;
    // The datagrams are clear text and unauthenticated, so they must not leave
    // the host. A local relay is what speaks TLS to a remote collector.
    if !host.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "[audit.forward.syslog] refusing UDP sink {host}: it is not a loopback \
                 address, and audit events would cross the network in clear text. Set \
                 host = \"127.0.0.1:514\" and have a local relay such as rsyslog forward \
                 over TLS; see docs/configuration.md, \"Forwarding audit events to a \
                 remote collector\"."
            ),
        ));
    }
    Ok(Some(audit_forward::spawn(AuditSinkSpec::SyslogUdp {
        host,
        facility: syslog.facility,
        enterprise_number: syslog.enterprise_number,
    })))
}

/// Construct the Postgres audit backend if `[storage] backend = "postgres"`.
/// Returns `Ok(None)` if Postgres is not configured (caller falls back to SQLite).
///
/// Supported Postgres providers use the same code path; the only knobs are
/// URL, pool size, acquire timeout, and statement-cache capacity. See
/// `docs/storage-cloud.md` for provider guidance and compatibility limits.
async fn build_postgres_audit(
    storage: Option<&sysknife_core::config::StorageSection>,
) -> Result<
    Option<(
        std::sync::Arc<dyn sysknife_daemon::store::AuditStore>,
        sysknife_daemon::audit_chain::AuditKey,
    )>,
    std::io::Error,
> {
    use sysknife_daemon::audit_chain;
    use sysknife_daemon::store::postgres::PostgresConfig;
    use sysknife_daemon::store::PostgresStore;

    use sysknife_core::config::StorageBackend;

    let Some(storage) = storage else {
        return Ok(None);
    };

    // Project the relaxed `StorageSection` into the type-state-checked
    // `StorageBackend` enum. The match below is exhaustive: a future
    // backend added to the enum will fail to compile here, forcing a
    // conscious update rather than silently falling through to "unsupported".
    let parsed = storage
        .parsed()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    let (url, pool) = match parsed {
        StorageBackend::Sqlite => return Ok(None),
        StorageBackend::Postgres { url, pool } => (url, pool),
    };

    let mut cfg = PostgresConfig {
        url,
        ..PostgresConfig::default()
    };
    if let Some(n) = pool.max_connections {
        cfg.max_connections = n;
    }
    if let Some(s) = pool.acquire_timeout_secs {
        cfg.acquire_timeout = std::time::Duration::from_secs(s);
    }
    if let Some(c) = pool.statement_cache_capacity {
        cfg.statement_cache_capacity = c;
    }

    // The Postgres backend uses the same on-disk audit key as SQLite for
    // chain signature computation. An explicit env var wins; otherwise the key
    // stays beside the default SQLite path because Postgres has no local database file.
    let key_path = audit_chain::resolve_audit_key_path(&sysknife_core::default_database_path());
    let key = audit_chain::AuditKey::load_or_generate(&key_path)
        .map_err(|e| std::io::Error::other(format!("audit key load failed: {e}")))?;

    let store = PostgresStore::connect(&cfg, std::sync::Arc::new(key.clone()))
        .await
        .map_err(|e| std::io::Error::other(format!("postgres connect failed: {e}")))?;
    // The key comes back so `DaemonState` can derive the `request_hash` HMAC
    // key from the same material the chain signatures use (#268).
    Ok(Some((std::sync::Arc::new(store), key)))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::Semaphore;

    #[test]
    #[allow(clippy::assertions_on_constants)]
    fn max_connections_is_reasonable() {
        // The bounds are constants so clippy flags the assert as constant-valued —
        // suppress because the *intent* is a regression guard against a future
        // edit that pushes MAX_CONNECTIONS out of the safe range.
        assert!(
            super::MAX_CONNECTIONS >= 4,
            "MAX_CONNECTIONS {} too low; need at least one connection per shell + headroom",
            super::MAX_CONNECTIONS
        );
        assert!(
            super::MAX_CONNECTIONS <= 64,
            "MAX_CONNECTIONS {} too high; each connection holds DB state",
            super::MAX_CONNECTIONS
        );
    }

    /// T13 — accept-loop fatal-vs-transient classification.
    ///
    /// `unix_accept_loop` and `vsock_accept_loop` both fork on the
    /// `io::Error` returned by `listener.accept()`: a peer-side reset is
    /// expected and recoverable (log + continue), but anything else means
    /// the listener has lost its ability to serve connections (process
    /// exhausted fds, kernel revoked the socket, …) and the daemon must
    /// restart.  Pin every concrete `ErrorKind` used in the match so a
    /// regression that swaps the alternation or forgets a kind is caught
    /// here, not by an oncall page after the daemon hangs in production.
    #[test]
    fn classify_accept_error_treats_peer_resets_as_transient() {
        use std::io::{Error, ErrorKind};
        for kind in [ErrorKind::ConnectionAborted, ErrorKind::ConnectionReset] {
            let err = Error::new(kind, "peer hung up");
            assert_eq!(
                super::classify_accept_error(&err),
                super::AcceptErrorAction::LogTransient,
                "{kind:?} must keep the loop alive"
            );
        }
    }

    #[test]
    fn classify_accept_error_treats_other_kinds_as_fatal() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::OutOfMemory,
            ErrorKind::AddrNotAvailable,
            ErrorKind::Other,
            ErrorKind::Interrupted,
            ErrorKind::WouldBlock,
        ] {
            let err = Error::new(kind, "fatal");
            assert_eq!(
                super::classify_accept_error(&err),
                super::AcceptErrorAction::BreakFatal,
                "{kind:?} must break the accept loop so the supervisor restarts the daemon"
            );
        }
    }

    /// T14 — the accept loop's runtime backpressure contract.
    ///
    /// `unix_accept_loop` and `vsock_accept_loop` use
    /// `Arc::clone(&semaphore).try_acquire_owned()` to gate every accepted
    /// connection: success → spawn a handler that holds the permit, failure
    /// → drop the connection with a warning.  This pattern is what bounds
    /// the daemon's open-fd footprint under load.
    ///
    /// Pin the contract directly on the `Semaphore`: with N permits, the
    /// first N `try_acquire_owned` calls succeed, the (N+1)th returns an
    /// error, and dropping any held permit unblocks one further acquire.
    /// A regression that swaps the semaphore for an unbounded queue (or
    /// flips `try_acquire_owned` to `acquire_owned().await`, which would
    /// block the accept loop instead of dropping) fails this test.
    #[test]
    fn semaphore_backpressure_drops_excess_acquires_and_recovers_on_release() {
        const SLOTS: usize = 2;
        let sem = Arc::new(Semaphore::new(SLOTS));

        let p1 = Arc::clone(&sem)
            .try_acquire_owned()
            .expect("first slot must acquire");
        let p2 = Arc::clone(&sem)
            .try_acquire_owned()
            .expect("second slot must acquire");

        // Third acquire must fail without blocking.
        assert!(
            Arc::clone(&sem).try_acquire_owned().is_err(),
            "{}+1 acquires must be refused while all permits are held",
            SLOTS
        );

        // Releasing one permit unblocks exactly one further acquire.
        drop(p1);
        let p3 = Arc::clone(&sem)
            .try_acquire_owned()
            .expect("released permit must allow one more acquire");
        assert!(
            Arc::clone(&sem).try_acquire_owned().is_err(),
            "with the recovered slot also held, further acquires must be refused"
        );

        drop(p2);
        drop(p3);
        // Both released: the pool is fully drained again. Stash the permits so
        // they are not dropped immediately by the for-loop expression — that
        // would let the same slot be reacquired on each iteration and the
        // assertion would pass even if the semaphore had only one slot.
        let mut reclaimed = Vec::with_capacity(SLOTS);
        for _ in 0..SLOTS {
            reclaimed.push(
                Arc::clone(&sem)
                    .try_acquire_owned()
                    .expect("after releasing both, all permits are reclaimable"),
            );
        }
        // The (SLOTS+1)th must still fail — proves all slots were genuinely
        // reclaimed up to the cap, not the same slot N times.
        assert!(
            Arc::clone(&sem).try_acquire_owned().is_err(),
            "with all reclaimed permits held, further acquires must be refused"
        );
        drop(reclaimed);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn build_forwarder_refuses_a_zero_enterprise_number() {
        use sysknife_core::config::{AuditForwardSection, AuditSection, SyslogForwardSection};
        let audit = AuditSection {
            checkpoint_db: None,
            forward: Some(AuditForwardSection {
                syslog: Some(SyslogForwardSection {
                    host: "127.0.0.1:65000".to_string(),
                    facility: 1,
                    enterprise_number: 0,
                }),
            }),
        };
        let err = super::build_forwarder(Some(&audit))
            .expect_err("a zero PEN must stop the daemon building a forwarder");
        assert!(err.to_string().contains("enterprise_number"), "got: {err}");
    }

    fn syslog_config(host: &str) -> sysknife_core::config::AuditSection {
        sysknife_core::config::AuditSection {
            forward: Some(sysknife_core::config::AuditForwardSection {
                syslog: Some(sysknife_core::config::SyslogForwardSection {
                    host: host.to_string(),
                    facility: 1,
                    enterprise_number: sysknife_core::config::DOCUMENTATION_PEN,
                }),
            }),
            ..Default::default()
        }
    }

    /// The datagrams are clear text and unauthenticated, so a sink that would
    /// put them on the network is a startup error (#728).
    #[tokio::test]
    async fn a_non_loopback_udp_sink_is_refused_and_named() {
        for host in [
            "192.0.2.10:514",
            "10.0.0.5:514",
            "0.0.0.0:514",
            "[2001:db8::5]:514",
            "[::]:514",
        ] {
            let err = super::build_forwarder(Some(&syslog_config(host)))
                .expect_err(&format!("{host} must be refused"));
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(err.to_string().contains(host), "names the sink: {err}");
            assert!(err.to_string().contains("loopback"), "says why: {err}");
        }
    }

    #[tokio::test]
    async fn a_loopback_udp_sink_is_accepted() {
        for host in ["127.0.0.1:514", "127.8.9.10:514", "[::1]:514"] {
            let forwarder = super::build_forwarder(Some(&syslog_config(host)))
                .unwrap_or_else(|e| panic!("{host} must be accepted: {e}"));
            assert!(forwarder.is_some(), "{host} must start a forwarder");
        }
    }
}
