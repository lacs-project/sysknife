mod approval;
mod cli;
mod client;
mod distro_routing;
mod error;
mod fleet;
mod mcp_server;
mod mcp_unattended;
mod operator_text;
mod render;
mod runner;
mod unattended;

use clap::Parser;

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
    let cli = Cli::parse();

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
        Some(Command::History(args)) => runner::run_history(args.clone(), socket, log).await,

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
        let cli = Cli::try_parse_from([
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
