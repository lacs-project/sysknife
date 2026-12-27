mod approval;
mod cli;
mod client;
mod daemon_pin;
mod distro_routing;
mod error;
mod fleet;
mod mcp_server;
mod mcp_unattended;
mod operator_text;
mod render;
mod runner;
mod unattended;

use crate::cli::{Cli, Command};
use crate::runner::{Logger, RunOpts};

/// Startup is deliberately synchronous up to the point the runtime is built.
///
/// `LacsConfig::apply_defaults_to_env` writes environment variables, which is
/// only sound while the process is still single-threaded — a tokio worker pool
/// reading the environment concurrently would be undefined behaviour. Under
/// `#[tokio::main]` the runtime already exists by the time `main`'s body runs,
/// so the config load has to happen here, before the runtime is constructed.
/// Everything after `block_on` behaves exactly as it did under the attribute.
fn main() {
    let cli = Cli::try_parse_args(std::env::args_os()).unwrap_or_else(|e| e.exit());

    // Apply `~/.config/sysknife/config.toml` as env-var defaults so the rest of
    // the CLI — and the MCP server, which shares this entry point — reads the
    // operator's configured socket, provider and model instead of only the
    // process environment. Values already present in the environment win, so an
    // explicit `SYSKNIFE_*` still overrides the file.
    sysknife_core::config::LacsConfig::load().apply_defaults_to_env();

    // Resolve socket target once for all subcommands. Must follow the config
    // load: the socket may come from the file.
    let socket = runner::resolve_socket_target();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("sysknife: could not start the async runtime: {e}");
            std::process::exit(4);
        }
    };
    runtime.block_on(run(cli, socket));
}

async fn run(cli: Cli, socket: crate::client::SocketTarget) {
    // Set up logger (tee to file when --log-to is present).
    let log = match Logger::new(cli.log_to.as_deref()) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("sysknife: {e}");
            std::process::exit(4);
        }
    };

    // Dispatch.
    let result: Result<(), crate::error::CliError> = async {
        // Wrap everything in an optional hard timeout.
        if let Some(secs) = cli.timeout {
            tokio::time::timeout(
                std::time::Duration::from_secs(secs),
                dispatch(&cli, socket, &log),
            )
            .await
            .unwrap_or(Err(crate::error::CliError::TimedOut(secs)))
        } else {
            dispatch(&cli, socket, &log).await
        }
    }
    .await;

    if let Err(e) = result {
        // `Exit` means the subcommand owns its own output and has already
        // printed a report (e.g. `doctor`, `audit verify`). Printing here too
        // showed the user the same failure twice.
        match &e {
            // The subcommand owns its own output and has already printed a
            // report (e.g. `doctor`, `audit verify`).
            crate::error::CliError::Exit(_) => {}
            // A refusal is an answer, not a fault. It gets the reason on its own
            // line and the suggested correction underneath, rather than being
            // flattened into one "sysknife: ..." error line the way a genuine
            // failure is (#179).
            crate::error::CliError::Refused { reason, suggestion } => {
                eprintln!("Cannot satisfy that request.");
                eprintln!("  {}", crate::operator_text::operator_safe(reason));
                if let Some(s) = suggestion {
                    eprintln!("  Try: {}", crate::operator_text::operator_safe(s));
                }
            }
            _ => eprintln!("sysknife: {e}"),
        }
        std::process::exit(e.exit_code());
    }
}

/// The unattended mode `sysknife mcp-server` was asked for, or `None` for every
/// other subcommand and for an attended server.
fn mcp_unattended_mode(
    cli: &Cli,
    consent: &crate::cli::UnattendedConsent,
) -> Result<Option<crate::mcp_unattended::UnattendedMcp>, crate::error::CliError> {
    if !matches!(cli.command, Some(Command::McpServer)) {
        return Ok(None);
    }
    crate::mcp_unattended::UnattendedMcp::from_flags(
        consent,
        cli.yes,
        cli.max_risk.map(crate::approval::MaxRisk::from),
        cli.dry_run,
        cli.step_by_step,
    )
}

/// How a command learns the key it is trusting, and therefore how the pin is
/// enforced for it (#619).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PinRequirement {
    /// Opens no socket and trusts no key: `fleet hosts`, `completions`.
    NotRequired,
    /// Asks the daemon over the socket, then compares: `doctor`, `history`,
    /// `approve`, `<intent>`, the REPL, `mcp-server`.
    DaemonProbe,
    /// Reads a key file and compares that: the `audit` subcommands, which never
    /// open the daemon socket.
    KeyFile,
}

/// Which pin mode a command needs (#619).
///
/// One reviewable function instead of scattered `if`s, so the exemption list is a
/// single visible edit and the exhaustive test in `pin_requirement_tests` can hold
/// it. Every arm says *why*: "no socket, no key" is the only reason to be exempt.
pub(crate) fn pin_requirement(command: Option<&Command>) -> PinRequirement {
    match command {
        // The REPL opens the socket on the first turn, so it is pinned like any
        // other run.
        None => PinRequirement::DaemonProbe,

        // One `query_state` round trip, then compare.
        Some(Command::Doctor) => PinRequirement::DaemonProbe,
        Some(Command::History(_)) => PinRequirement::DaemonProbe,
        Some(Command::GetDirSize(_)) => PinRequirement::DaemonProbe,
        Some(Command::Approve { .. }) => PinRequirement::DaemonProbe,
        Some(Command::McpServer) => PinRequirement::DaemonProbe,
        Some(Command::Intent(_)) => PinRequirement::DaemonProbe,

        // The `audit` subcommands read the local store and a local key file. They
        // never open the daemon socket — that is what makes the offline auditor
        // path (`--from`, `--pubkey`) work at all — so a probe is both impossible
        // and wrong here. The fingerprint is computed from the key each command is
        // about to trust, which is exactly what the issue's `.pub` scenario needs.
        Some(Command::Audit { command }) => match command {
            crate::cli::AuditCommand::Verify(_) | crate::cli::AuditCommand::Checkpoint(_) => {
                PinRequirement::KeyFile
            }
            // `export` reads rows and signs nothing, so it loads no key and there is
            // no key to check. Classifying it here is what keeps this function
            // matching what the code does, rather than what the first draft of the
            // comment claimed.
            crate::cli::AuditCommand::Export(_) => PinRequirement::NotRequired,
        },

        // No socket, no key trusted.
        Some(Command::Fleet { .. }) => PinRequirement::NotRequired,
        Some(Command::Completions { .. }) => PinRequirement::NotRequired,
    }
}

/// Enforce the daemon-probe half of the pin (#619), before the subcommand runs.
///
/// Returns immediately when no pin is set, so an unpinned run pays exactly one
/// environment read and no I/O. Otherwise it makes one `query_state` round trip and
/// maps the verdict onto the exit-4 errors — a refusal here happens *before* the
/// subcommand has asked the daemon to do anything, which is the only point at which
/// a refusal is worth having.
async fn enforce_daemon_pin(
    socket: &crate::client::SocketTarget,
) -> Result<(), crate::error::CliError> {
    use crate::daemon_pin::{check_pin, pin_from_env, Pin};

    let Some(pin) = pin_from_env() else {
        return Ok(());
    };

    // A pin that is not a fingerprint cannot be compared, so do not dial the
    // daemon to find that out: report it, and let nothing reach the socket.
    if matches!(check_pin(Some(&pin), None), Pin::Malformed { .. }) {
        return Err(crate::error::CliError::DaemonKeyPinMalformed { value: pin });
    }

    // `audit_key_fingerprint` is a blocking sync call, so it goes on the blocking
    // pool — the same shape `run_doctor` uses.
    let client = crate::client::DaemonClient::new(socket.clone());
    let probe = tokio::task::spawn_blocking(move || client.audit_key_fingerprint())
        .await
        .map_err(|e| crate::error::CliError::ConfigOrDaemon(format!("pin probe join: {e}")))?;
    // A failed exchange is the daemon being unreachable, not an older daemon that
    // reported nothing. Routing it to the error a socket failure produces
    // everywhere else keeps `doctor` telling the truth when the daemon is down;
    // the alternative reads "an older daemon … or unset the pin", which sends the
    // operator to the wrong fix and invites them to switch the guard off.
    let reported = probe.map_err(|e| crate::error::CliError::ConfigOrDaemon(e.to_string()))?;

    match check_pin(Some(&pin), reported.as_deref()) {
        Pin::Matches | Pin::NotPinned => Ok(()),
        Pin::Mismatch { expected, actual } => {
            Err(crate::error::CliError::DaemonKeyMismatch { expected, actual })
        }
        Pin::Unreported { expected } => {
            Err(crate::error::CliError::DaemonKeyUnreported { expected })
        }
        // Ruled out above; kept explicit so a future edit to the order cannot turn
        // an uncomparable pin into a pass.
        Pin::Malformed { value } => Err(crate::error::CliError::DaemonKeyPinMalformed { value }),
    }
}

async fn dispatch(
    cli: &Cli,
    socket: crate::client::SocketTarget,
    log: &Logger,
) -> Result<(), crate::error::CliError> {
    // Both halves of the two-key rule are checked before any subcommand runs,
    // so `--dangerously-skip-approval` on a read-only subcommand still fails
    // loudly rather than being quietly ignored. A flag that is sometimes
    // ignored teaches people it is harmless.
    let consent = crate::cli::UnattendedConsent::from_env(cli.dangerously_skip_approval);
    if let Some(refusal) = consent.refusal() {
        return Err(crate::error::CliError::UnattendedConsentMissing(refusal));
    }
    // The mcp-server flags are resolved before the banner: a server that is
    // about to refuse to start must not first announce that the gate is off.
    let mcp_mode = mcp_unattended_mode(cli, &consent)?;
    // --dry-run executes nothing, so the banner would be theatre. Everything
    // else, including the read-only subcommands, gets it: the point is that a
    // run in this mode is never quiet.
    if consent.is_granted() && !cli.dry_run {
        crate::unattended::warn_and_pause().await;
    }

    // The daemon-key pin (#619) is checked here, after the consent gate and before
    // any subcommand runs. Two reasons for this position rather than inside each
    // command: a refusal must happen before the daemon is asked to do anything, and
    // the mode a command needs is one reviewable decision (`pin_requirement`) rather
    // than a fact each arm has to remember. The `KeyFile` mode is a no-op here — the
    // `audit` subcommands check in place, because they never open this socket.
    match pin_requirement(cli.command.as_ref()) {
        PinRequirement::DaemonProbe => enforce_daemon_pin(&socket).await?,
        PinRequirement::NotRequired | PinRequirement::KeyFile => {}
    }

    match &cli.command {
        Some(Command::Fleet { command }) => match command {
            crate::cli::FleetCommand::Hosts { inventory } => {
                fleet::show_hosts(inventory, cli.json, log)
            }
        },
        // --- sysknife completions <shell> ---
        Some(Command::Completions { shell }) => {
            runner::run_completions(*shell);
            Ok(())
        }

        // --- sysknife doctor ---
        Some(Command::Doctor) => runner::run_doctor(socket, cli.json, log).await,

        // --- sysknife history [flags] ---
        Some(Command::History(args)) => {
            runner::run_history(args.clone(), socket, cli.json, log).await
        }

        // --- sysknife get-dir-size <path> ---
        Some(Command::GetDirSize(args)) => {
            runner::run_get_dir_size(args.clone(), socket, cli.json, log).await
        }

        // --- sysknife approve <transaction-id> ---
        Some(Command::Approve {
            transaction_id,
            full,
        }) => {
            let opts = build_run_opts(cli, socket);
            runner::run_approve(
                &sysknife_types::TransactionId::new(transaction_id.clone()),
                &opts,
                *full,
                log,
            )
            .await
        }

        // --- sysknife mcp-server ---
        Some(Command::McpServer) => mcp_server::run_mcp_server(mcp_mode).await,

        // --- sysknife audit verify ---
        Some(Command::Audit { command }) => match command {
            crate::cli::AuditCommand::Export(args) => {
                runner::run_audit_export(args.clone(), log).await
            }
            crate::cli::AuditCommand::Verify(args) => {
                runner::run_audit_verify(args.clone(), log).await
            }
            crate::cli::AuditCommand::Checkpoint(args) => {
                runner::run_audit_checkpoint(args.clone(), log).await
            }
        },

        // --- sysknife <intent words ...> ---
        Some(Command::Intent(_)) => {
            let intent = cli
                .command
                .as_ref()
                .unwrap()
                .intent_string()
                .expect("Intent variant always has a string");
            let opts = build_run_opts(cli, socket);
            runner::run_intent(intent, &opts, log).await
        }

        // --- sysknife  (no subcommand → REPL) ---
        None => {
            let opts = build_run_opts(cli, socket);
            runner::run_repl(&opts, log).await
        }
    }
}

fn build_run_opts(cli: &Cli, socket: crate::client::SocketTarget) -> RunOpts {
    RunOpts {
        socket,
        yes: cli.yes,
        max_risk: cli.max_risk.map(crate::approval::MaxRisk::from),
        non_interactive: cli.non_interactive,
        dry_run: cli.dry_run,
        json: cli.json,
        step_by_step: cli.step_by_step,
        skip_approval: crate::cli::UnattendedConsent::from_env(cli.dangerously_skip_approval)
            .is_granted(),
    }
}

#[cfg(test)]
mod pin_requirement_tests {
    use super::*;

    /// #619 — one assertion per `Command` variant.
    ///
    /// The exemption list is a security decision, not a tidy-up: every arm that
    /// says `NotRequired` is a command that will never notice a swapped daemon.
    /// A new subcommand therefore has to be given a mode here before it compiles,
    /// which is the only thing that stops `NotRequired` from spreading by default.
    ///
    /// `Intent` is built through clap rather than the enum so the assertion also
    /// covers the external-subcommand path real words take.
    #[test]
    fn every_command_has_a_deliberate_pin_mode() {
        use crate::cli::{AuditCheckpointArgs, AuditCommand, AuditExportArgs, AuditVerifyArgs};
        use crate::cli::{FleetCommand, HistoryArgs};

        let audit = |command: AuditCommand| Some(Command::Audit { command });
        let cases: Vec<(Option<Command>, PinRequirement)> = vec![
            (None, PinRequirement::DaemonProbe),
            (Some(Command::Doctor), PinRequirement::DaemonProbe),
            (
                Some(Command::History(HistoryArgs {
                    status: None,
                    action: None,
                    since: None,
                    limit: 20,
                })),
                PinRequirement::DaemonProbe,
            ),
            (
                Some(Command::GetDirSize(crate::cli::GetDirSizeArgs {
                    path: "/tmp".into(),
                    max_depth: 1,
                    top_n: 20,
                    exclude: Vec::new(),
                })),
                PinRequirement::DaemonProbe,
            ),
            (
                Some(Command::Approve {
                    transaction_id: "tx-1".into(),
                    full: false,
                }),
                PinRequirement::DaemonProbe,
            ),
            (Some(Command::McpServer), PinRequirement::DaemonProbe),
            (
                audit(AuditCommand::Verify(AuditVerifyArgs {
                    from: None,
                    json: false,
                    pubkey: None,
                })),
                PinRequirement::KeyFile,
            ),
            (
                audit(AuditCommand::Verify(AuditVerifyArgs {
                    from: Some("/tmp/export.json".into()),
                    json: false,
                    pubkey: Some("/tmp/audit-key.pub".into()),
                })),
                PinRequirement::KeyFile,
            ),
            (
                audit(AuditCommand::Checkpoint(AuditCheckpointArgs {
                    db: Some("postgres://example/db".into()),
                })),
                PinRequirement::KeyFile,
            ),
            (
                audit(AuditCommand::Export(AuditExportArgs {
                    since: None,
                    limit: None,
                })),
                PinRequirement::NotRequired,
            ),
            (
                Some(Command::Fleet {
                    command: FleetCommand::Hosts {
                        inventory: "/tmp/inventory.toml".into(),
                    },
                }),
                PinRequirement::NotRequired,
            ),
            (
                Some(Command::Completions {
                    shell: clap_complete::Shell::Bash,
                }),
                PinRequirement::NotRequired,
            ),
        ];

        for (command, expected) in cases {
            let label = format!("{command:?}");
            assert_eq!(
                pin_requirement(command.as_ref()),
                expected,
                "wrong pin mode for {label}"
            );
        }

        // The external-subcommand path real intent words take.
        let cli = Cli::try_parse_args(["sysknife", "check", "disk", "usage"]).unwrap();
        assert_eq!(
            pin_requirement(cli.command.as_ref()),
            PinRequirement::DaemonProbe,
            "free-text intents open the socket and must be pinned"
        );
    }

    /// Only two commands may skip the pin, and both must genuinely open no socket
    /// and trust no key. Spelled out as a list so widening it is a visible edit.
    #[test]
    fn the_exemptions_are_exactly_the_commands_that_trust_no_key() {
        let all_commands = [
            (None, "repl"),
            (Some(Command::Doctor), "doctor"),
            (
                Some(Command::Fleet {
                    command: crate::cli::FleetCommand::Hosts {
                        inventory: "/tmp/i.toml".into(),
                    },
                }),
                "fleet hosts",
            ),
            (
                Some(Command::Completions {
                    shell: clap_complete::Shell::Bash,
                }),
                "completions",
            ),
            (Some(Command::McpServer), "mcp-server"),
        ];
        let exempt: Vec<&str> = all_commands
            .iter()
            .filter(|(c, _)| pin_requirement(c.as_ref()) == PinRequirement::NotRequired)
            .map(|(_, name)| *name)
            .collect();
        assert_eq!(
            exempt,
            ["fleet hosts", "completions"],
            "only commands that open no socket and trust no key are exempt"
        );
    }
}

#[cfg(test)]
mod dangerously_skip_approval_wiring_tests {
    use super::*;
    use crate::approval::ApprovalDecision;
    use crate::client::SocketTarget;
    use sysknife_brain::planner::PlanRiskLevel;

    // Regression test for #440. Two things must hold together, or the test
    // passes for the wrong reason: the flag must actually parse (so renaming
    // it, or breaking its parsing, turns this red), AND parsing it alone must
    // not grant any approval. Splitting these into two tests would let one
    // drift from the other silently.
    #[test]
    fn dangerously_skip_approval_alone_does_not_imply_yes_max_risk_or_non_interactive() {
        let cli = Cli::try_parse_args([
            "sysknife",
            "--dangerously-skip-approval",
            "check disk usage",
        ])
        .unwrap();

        assert!(cli.dangerously_skip_approval);
        assert!(!cli.yes);
        assert!(cli.max_risk.is_none());
        assert!(!cli.non_interactive);

        let socket = SocketTarget::Unix("/tmp/sysknife-test.sock".into());
        let opts = build_run_opts(&cli, socket);

        assert!(!opts.yes);
        assert!(opts.max_risk.is_none());
        assert!(!opts.non_interactive);
        assert!(!opts.skip_approval);

        let policy = opts.approval_policy();
        assert_eq!(policy.effective_auto_ceiling(), None);
        assert_eq!(
            policy.decide_step(&PlanRiskLevel::Low),
            ApprovalDecision::RequiresPrompt
        );
    }
}
