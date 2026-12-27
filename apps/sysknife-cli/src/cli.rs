//! CLI argument parser for the `sysknife` binary.
//!
//! Structure:
//! - [`Cli`] — top-level struct carrying all global flags
//! - [`Command`] — named subcommands; [`Command::Intent`] catches free-form words
//! - [`HistoryArgs`] — arguments specific to `sysknife history`
//! - [`JobStatusArg`] — `history --status` value-enum mirroring `JobState`
//! - [`MaxRiskArg`] — `--max-risk` value-enum bridging to `approval::MaxRisk`
//!
//! Free-form intents work because `Command::Intent` uses `external_subcommand`:
//! any first argument that does not match a named subcommand is captured there.
//! `sysknife "check disk usage"` and `sysknife check disk usage` both produce an
//! `Intent` variant; the words are joined with spaces to form the intent string.
//!
//! clap does not look for flags in those words, so [`Cli::try_parse_args`]
//! refuses an intent that has one of the CLI's own flags as a separate word.

use std::ffi::OsString;

use clap::error::ErrorKind;
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};

use sysknife_types::JobState;

use crate::approval::MaxRisk;

/// Linux System Management CLI.
///
/// With no arguments, starts an interactive REPL.
/// Pass a natural-language intent to plan and execute in one shot.
#[derive(Parser, Debug)]
#[command(name = "sysknife", version, about = "Linux System Management CLI")]
pub struct Cli {
    /// Auto-approve steps up to the effective risk ceiling.
    ///
    /// Alone, approves LOW only. With `--max-risk medium`, approves up to
    /// MEDIUM. HIGH steps always require explicit human confirmation —
    /// `--yes` cannot auto-approve them regardless of `--max-risk`.
    #[arg(long, global = true)]
    pub yes: bool,

    /// Maximum risk level to allow; abort if the plan exceeds this ceiling.
    #[arg(long, value_name = "LEVEL", global = true)]
    pub max_risk: Option<MaxRiskArg>,

    /// Fail immediately if any step would require interactive approval.
    #[arg(long, global = true)]
    pub non_interactive: bool,

    /// Display the plan without executing anything.
    #[arg(long, global = true)]
    pub dry_run: bool,

    /// Emit NDJSON instead of human-readable output.
    #[arg(long, global = true)]
    pub json: bool,

    /// Stop waiting in the CLI after this many seconds; daemon work may continue.
    #[arg(long, value_name = "SECS", global = true)]
    pub timeout: Option<u64>,

    /// Append all output to FILE in addition to stdout.
    #[arg(long, value_name = "FILE", global = true)]
    pub log_to: Option<std::path::PathBuf>,

    /// Confirm each step individually instead of the whole plan at once.
    #[arg(long, global = true)]
    pub step_by_step: bool,

    /// Execute HIGH-risk steps with no human confirmation.
    ///
    /// Requires `SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT=1` in the environment as
    /// well; the flag on its own refuses to run. It raises the ceiling that
    /// `--yes` is clamped to and implies nothing else, so an unattended run
    /// passes `--yes --max-risk high` explicitly. Without `--yes` nothing is
    /// auto-approved and the run stops at the first prompt.
    ///
    /// This lifts the approval gate and nothing else. Typed actions,
    /// parameter validation, the polkit allowlist, the CLI/daemon risk-skew
    /// abort and the signed audit chain all still apply, and every step run
    /// this way is recorded as unattended inside the signed audit row.
    #[arg(long, global = true)]
    pub dangerously_skip_approval: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

impl Cli {
    /// Parse the process arguments, first one included.
    ///
    /// Use this instead of [`Parser::try_parse_from`], which accepts
    /// `sysknife --yes "check disk usage" --dry-run` and makes `--dry-run` a
    /// word of the intent, so the plan runs instead of being previewed.
    pub fn try_parse_args<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<OsString> + Clone,
    {
        let cli = Self::try_parse_from(args)?;
        if let Some(Command::Intent(words)) = &cli.command {
            if let Some(flag) = own_flag_in(words) {
                return Err(Self::command().error(
                    ErrorKind::ArgumentConflict,
                    format!(
                        "'{flag}' is a flag of sysknife, but here it would be read as part of the intent\n\n\
                         Put flags first:         sysknife {flag} ... \"your intent\"\n\
                         Or quote it as text:     sysknife \"your intent {flag} ...\""
                    ),
                ));
            }
        }
        Ok(cli)
    }
}

/// The first word that is a long flag of `sysknife` itself, as `--flag` or
/// `--flag=value`. A flag name inside a quoted argument is not a word of its
/// own, so it stays text.
fn own_flag_in(words: &[OsString]) -> Option<String> {
    let mut command = Cli::command();
    // Adds `--help` and `--version`.
    command.build();
    let flags: Vec<&str> = command
        .get_arguments()
        .filter_map(|arg| arg.get_long())
        .collect();
    words.iter().find_map(|word| {
        // The value after `=` can be a path that is not UTF-8.
        let word = word.to_string_lossy();
        let name = word.strip_prefix("--")?;
        let name = name.split_once('=').map_or(name, |(name, _)| name);
        flags.contains(&name).then(|| format!("--{name}"))
    })
}

/// Named subcommands for `sysknife`.
///
/// Any first argument that does not match a named subcommand is collected
/// by `Command::Intent` via clap's `external_subcommand` mechanism.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Inspect an explicit inventory of pinned hosts.
    Fleet {
        #[command(subcommand)]
        command: FleetCommand,
    },
    /// Check daemon connectivity and print configuration.
    Doctor,

    /// Query past SysKnife execution history.
    History(HistoryArgs),

    /// Size a directory tree: per-subdirectory bytes + entry count, largest
    /// first, plus the total. Direct read-only query — no planner, no approval.
    GetDirSize(GetDirSizeArgs),

    /// Approve one daemon-persisted preview and print its one-time receipt.
    Approve {
        /// Transaction ID returned by `sysknife_plan`.
        transaction_id: String,

        /// Print the complete proposed change, with no line or length caps.
        ///
        /// The default view is capped so a long change cannot scroll the action
        /// name and risk level off the screen before you answer. When the cap
        /// hides anything, approval is refused and points you here rather than
        /// accepting consent to text you were not shown. With this flag the
        /// change is printed in full and the decision context is printed
        /// *after* it, so the cap has nothing left to protect.
        #[arg(long)]
        full: bool,
    },

    /// Print shell completion script to stdout.
    Completions {
        /// Target shell.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },

    /// Start an MCP server over stdio.
    ///
    /// Exposes the five planning/audit tools plus catalogue-backed direct
    /// read-only queries for the detected distro. Mutating actions, including
    /// the Low-risk `AptUpdate`, stay behind plan/approve/execute. The stdio
    /// contract test pins this boundary.
    ///
    /// Add to `claude_desktop_config.json`:
    ///   { "mcpServers": { "sysknife": { "command": "sysknife", "args": ["mcp-server"] } } }
    #[command(name = "mcp-server")]
    McpServer,

    /// Audit log integrity tools.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },

    /// Execute a natural-language intent.
    ///
    /// Words not matching any named subcommand are captured here.
    /// `sysknife "check disk usage"` and `sysknife check disk usage` both work.
    #[command(external_subcommand)]
    Intent(Vec<OsString>),
}

impl Command {
    /// If this command is `Intent`, join the captured words into a single
    /// intent string. Returns `None` for any other variant.
    pub fn intent_string(&self) -> Option<String> {
        match self {
            Command::Intent(words) => Some(
                words
                    .iter()
                    .map(|w| w.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            _ => None,
        }
    }
}

/// Read-only fleet inventory commands.
#[derive(Subcommand, Debug)]
pub enum FleetCommand {
    /// Validate and list every host without connecting to a daemon.
    Hosts {
        /// TOML inventory containing `[[host]]` entries.
        inventory: std::path::PathBuf,
    },
}

/// `sysknife audit <subcommand>` subcommands.
#[derive(Subcommand, Debug, Clone)]
pub enum AuditCommand {
    /// Export both signed audit chains as a versioned JSON document.
    Export(AuditExportArgs),

    /// Verify the tamper-evident Ed25519-signed hash chain over the audit log.
    ///
    /// Exits 0 if the chain is intact, 1 if any row is broken, and 2 if the
    /// chain cannot be verified (missing key file, retired key not on disk,
    /// unreadable database, empty unanchored log, etc.). The 1/2 split matters:
    /// a CI pipeline expecting 0 or 1 must not silently pass on a missing key file.
    Verify(AuditVerifyArgs),

    /// Anchor the current chain tip as a signed checkpoint into an external
    /// append-only database, then verify all anchored checkpoints against the
    /// local chain (detects tail-truncation and rewrite).
    Checkpoint(AuditCheckpointArgs),
}

/// Arguments for `sysknife audit export`.
#[derive(Args, Debug, Clone)]
pub struct AuditExportArgs {
    /// Export rows recorded at or after this RFC 3339 datetime.
    #[arg(long, value_name = "DATETIME")]
    pub since: Option<String>,

    /// Maximum number of rows to export. By default every matching row is emitted.
    #[arg(long, value_name = "N")]
    pub limit: Option<u32>,
}

/// Arguments for `sysknife audit verify`.
#[derive(Args, Debug, Clone)]
pub struct AuditVerifyArgs {
    /// Verify an exported JSON file offline; requires --pubkey.
    #[arg(long, value_name = "FILE", requires = "pubkey")]
    pub from: Option<std::path::PathBuf>,

    /// Emit a machine-readable JSON report instead of human-friendly text.
    #[arg(long)]
    pub json: bool,

    /// Verify using only the exported public key file (`<audit-key>.pub`),
    /// without the private key. This is the third-party / auditor path: it
    /// proves the chain is intact and unforged without trusting the verifier
    /// with the ability to sign. Without this flag, verification loads the
    /// private key. Supported for both SQLite and PostgreSQL backends.
    #[arg(long, value_name = "FILE")]
    pub pubkey: Option<std::path::PathBuf>,
}

/// Arguments for `sysknife audit checkpoint`.
#[derive(Args, Debug, Clone)]
pub struct AuditCheckpointArgs {
    /// Postgres URL of the external append-only checkpoint database, e.g.
    /// `postgres://user@host/dbname`. Prefer the `SYSKNIFE_CHECKPOINT_DB`
    /// environment variable over this flag so credentials are not exposed on
    /// the command line (visible via `ps` and shell history). Anchoring the
    /// tip off-box is what makes truncation/rewrite of the local chain
    /// detectable.
    #[arg(long, value_name = "URL")]
    pub db: Option<String>,
}

/// Arguments for `sysknife history`.
#[derive(Args, Debug, Clone)]
pub struct HistoryArgs {
    /// Filter by job status.
    #[arg(long, value_name = "STATUS")]
    pub status: Option<JobStatusArg>,

    /// Filter by action name.
    #[arg(long, value_name = "ACTION")]
    pub action: Option<String>,

    /// Show only entries after this ISO-8601 date or UTC-qualified datetime.
    #[arg(long, value_name = "DATETIME")]
    pub since: Option<String>,

    /// Maximum number of entries to return.
    #[arg(long, default_value = "20", value_name = "N")]
    pub limit: u32,
}

/// Arguments for `sysknife get-dir-size`.
#[derive(Args, Debug, Clone)]
pub struct GetDirSizeArgs {
    /// Directory tree to size. The daemon resolves it once and never leaves it;
    /// symlinks inside are counted, never followed.
    pub path: std::path::PathBuf,

    /// List subdirectories down to this depth (1 = immediate children only);
    /// sizes always cover each listed directory's full subtree.
    #[arg(long, default_value = "1", value_name = "N")]
    pub max_depth: u32,

    /// List at most this many of the largest subdirectories.
    #[arg(long, default_value = "20", value_name = "N")]
    pub top_n: u32,

    /// Glob pattern to exclude (repeatable). Matches an entry's file name or
    /// its path relative to the target; a matching directory is pruned whole.
    #[arg(long, value_name = "GLOB")]
    pub exclude: Vec<String>,
}

/// Clap value-enum for `history --status`.
///
/// Mirrors [`JobState`] and uses its wire names, so a bad value stops at the
/// parser instead of coming back as a daemon error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
#[value(rename_all = "snake_case")]
pub enum JobStatusArg {
    Queued,
    Running,
    Succeeded,
    Failed,
    Canceled,
    RolledBack,
    NeedsReboot,
}

impl From<JobStatusArg> for JobState {
    fn from(arg: JobStatusArg) -> JobState {
        match arg {
            JobStatusArg::Queued => JobState::Queued,
            JobStatusArg::Running => JobState::Running,
            JobStatusArg::Succeeded => JobState::Succeeded,
            JobStatusArg::Failed => JobState::Failed,
            JobStatusArg::Canceled => JobState::Canceled,
            JobStatusArg::RolledBack => JobState::RolledBack,
            JobStatusArg::NeedsReboot => JobState::NeedsReboot,
        }
    }
}

/// Clap value-enum for `--max-risk`.
///
/// Converts to [`MaxRisk`] via [`From`] so the rest of the codebase
/// uses the domain type directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum MaxRiskArg {
    Low,
    Medium,
    High,
}

impl From<MaxRiskArg> for MaxRisk {
    fn from(arg: MaxRiskArg) -> MaxRisk {
        match arg {
            MaxRiskArg::Low => MaxRisk::Low,
            MaxRiskArg::Medium => MaxRisk::Medium,
            MaxRiskArg::High => MaxRisk::High,
        }
    }
}

// ---------------------------------------------------------------------------
// UnattendedConsent
// ---------------------------------------------------------------------------

/// The environment variable that must accompany `--dangerously-skip-approval`.
pub const UNATTENDED_CONSENT_VAR: &str = "SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT";

/// The value that variable must hold. Anything else is treated as unset, so a
/// stray `=0` or `=false` left in a profile cannot arm the override.
pub const UNATTENDED_CONSENT_VALUE: &str = "1";

/// Proof that both halves of the two-key rule were supplied.
///
/// The type exists so `skip_approval` cannot be set from a bare boolean at a
/// call site. `ApprovalPolicy::new` takes the boolean, but every `true` in the
/// binary derives from [`UnattendedConsent::resolve`]: the CLI through
/// `build_run_opts`, the MCP server through `UnattendedMcp::from_flags`.
#[derive(Debug, PartialEq, Eq)]
pub enum UnattendedConsent {
    /// Neither half supplied. Normal operation.
    NotRequested,
    /// Both halves supplied. The approval gate is lifted for this run.
    Granted,
    /// The flag without the variable.
    FlagWithoutEnv,
    /// The variable without the flag. Not an error, but worth saying: an
    /// environment left armed is exactly what the two-key rule guards against.
    EnvWithoutFlag,
}

impl UnattendedConsent {
    /// Resolve the two keys. `env_value` is the raw `SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT`
    /// reading, passed in rather than read here so this stays a pure function.
    pub fn resolve(flag: bool, env_value: Option<&str>) -> Self {
        let env_ok = env_value == Some(UNATTENDED_CONSENT_VALUE);
        match (flag, env_ok) {
            (true, true) => Self::Granted,
            (true, false) => Self::FlagWithoutEnv,
            (false, true) => Self::EnvWithoutFlag,
            (false, false) => Self::NotRequested,
        }
    }

    /// Read the environment and resolve.
    pub fn from_env(flag: bool) -> Self {
        let raw = std::env::var(UNATTENDED_CONSENT_VAR).ok();
        Self::resolve(flag, raw.as_deref())
    }

    /// Whether the approval gate is lifted. The only place that answers `true`.
    pub fn is_granted(&self) -> bool {
        matches!(self, Self::Granted)
    }

    /// The message to print when the run cannot proceed, or `None` when it can.
    pub fn refusal(&self) -> Option<String> {
        match self {
            Self::FlagWithoutEnv => Some(format!(
                "--dangerously-skip-approval was passed but {UNATTENDED_CONSENT_VAR} is not set to \
                 {UNATTENDED_CONSENT_VALUE}.\n\nThis flag lets an LLM's plan execute HIGH-risk \
                 actions as root with nobody watching. It needs two keys on purpose, so that \
                 neither a flag left in a script nor a variable left in a profile is enough on its \
                 own.\n\nIf you meant it:  {UNATTENDED_CONSENT_VAR}={UNATTENDED_CONSENT_VALUE} \
                 sysknife --dangerously-skip-approval ..."
            )),
            _ => None,
        }
    }
}

#[cfg(test)]
mod unattended_consent_tests {
    use super::*;

    #[test]
    fn both_keys_grant() {
        assert_eq!(
            UnattendedConsent::resolve(true, Some("1")),
            UnattendedConsent::Granted
        );
        assert!(UnattendedConsent::resolve(true, Some("1")).is_granted());
    }

    #[test]
    fn the_flag_alone_refuses_and_says_why() {
        let c = UnattendedConsent::resolve(true, None);
        assert_eq!(c, UnattendedConsent::FlagWithoutEnv);
        assert!(!c.is_granted());
        let msg = c.refusal().expect("a refusal must carry a message");
        assert!(
            msg.contains(UNATTENDED_CONSENT_VAR),
            "names the variable: {msg}"
        );
        assert!(msg.contains("as root"), "says what is at stake: {msg}");
    }

    #[test]
    fn the_variable_alone_does_not_arm_anything() {
        let c = UnattendedConsent::resolve(false, Some("1"));
        assert_eq!(c, UnattendedConsent::EnvWithoutFlag);
        assert!(
            !c.is_granted(),
            "an armed profile must not skip approval on its own"
        );
        assert!(c.refusal().is_none(), "it is not an error, only inert");
    }

    #[test]
    fn neither_key_is_ordinary_operation() {
        let c = UnattendedConsent::resolve(false, None);
        assert_eq!(c, UnattendedConsent::NotRequested);
        assert!(!c.is_granted());
        assert!(c.refusal().is_none());
    }

    // A profile carrying `=0`, `=false`, `=yes` or an empty value is the shape
    // that would otherwise arm this by accident. Only the exact string counts.
    #[test]
    fn only_the_exact_value_counts() {
        for v in ["0", "false", "true", "yes", "", " 1", "1 ", "01", "TRUE"] {
            assert_eq!(
                UnattendedConsent::resolve(true, Some(v)),
                UnattendedConsent::FlagWithoutEnv,
                "{v:?} must not satisfy the environment half"
            );
        }
    }

    #[test]
    fn the_flag_parses_and_defaults_off() {
        let cli = Cli::parse_from(["sysknife", "check disk"]);
        assert!(!cli.dangerously_skip_approval);
        let cli = Cli::parse_from(["sysknife", "--dangerously-skip-approval", "check disk"]);
        assert!(cli.dangerously_skip_approval);
    }

    // There is deliberately no short form and no abbreviation. Typing it has to
    // be a decision, which is the whole safeguard.
    #[test]
    fn the_flag_has_no_short_form() {
        assert!(Cli::try_parse_from(["sysknife", "-d", "check disk"]).is_err());
        assert!(Cli::try_parse_from(["sysknife", "--skip-approval", "check disk"]).is_err());
        assert!(Cli::try_parse_from(["sysknife", "--dangerously-skip", "check disk"]).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn no_args_parses_with_no_command_and_no_flags() {
        let cli = Cli::try_parse_from(["sysknife"]).unwrap();
        assert!(cli.command.is_none());
        assert!(!cli.yes);
        assert!(!cli.dry_run);
        assert!(!cli.non_interactive);
        assert!(!cli.json);
        assert!(!cli.step_by_step);
        assert!(cli.timeout.is_none());
        assert!(cli.max_risk.is_none());
        assert!(cli.log_to.is_none());
    }

    #[test]
    fn multi_word_intent_captured_as_intent_variant() {
        let cli = Cli::try_parse_from(["sysknife", "check", "disk", "usage"]).unwrap();
        let intent = cli.command.as_ref().unwrap().intent_string().unwrap();
        assert_eq!(intent, "check disk usage");
    }

    /// `get-dir-size` is a named subcommand, so it wins over the intent
    /// catch-all and carries its typed flags.
    #[test]
    fn get_dir_size_parses_path_flags_and_defaults() {
        let cli = Cli::try_parse_from(["sysknife", "get-dir-size", "/var/lib"]).unwrap();
        match cli.command.unwrap() {
            Command::GetDirSize(args) => {
                assert_eq!(args.path, std::path::PathBuf::from("/var/lib"));
                assert_eq!(args.max_depth, 1);
                assert_eq!(args.top_n, 20);
                assert!(args.exclude.is_empty());
            }
            other => panic!("expected GetDirSize, got {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "sysknife",
            "get-dir-size",
            "/var/lib",
            "--max-depth",
            "3",
            "--top-n",
            "10",
            "--exclude",
            "target",
            "--exclude=*.log",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Command::GetDirSize(args) => {
                assert_eq!(args.max_depth, 3);
                assert_eq!(args.top_n, 10);
                assert_eq!(
                    args.exclude,
                    vec!["target".to_string(), "*.log".to_string()]
                );
            }
            other => panic!("expected GetDirSize, got {other:?}"),
        }
    }

    #[test]
    fn quoted_single_arg_intent_captured_verbatim() {
        let cli = Cli::try_parse_from(["sysknife", "check disk usage"]).unwrap();
        let intent = cli.command.as_ref().unwrap().intent_string().unwrap();
        assert_eq!(intent, "check disk usage");
    }

    #[test]
    fn a_flag_after_the_intent_is_refused() {
        for (args, flag) in [
            (&["check disk usage", "--dry-run"][..], "--dry-run"),
            (&["check", "disk", "--dry-run", "usage"][..], "--dry-run"),
            (&["check disk usage", "--max-risk", "low"][..], "--max-risk"),
            (&["check disk usage", "--max-risk=low"][..], "--max-risk"),
            (&["check disk usage", "--", "--dry-run"][..], "--dry-run"),
        ] {
            let argv = ["sysknife", "--yes"].iter().chain(args);
            let error = Cli::try_parse_args(argv).unwrap_err();
            assert_eq!(error.exit_code(), 2, "{args:?}");
            assert!(error.to_string().contains(flag), "{args:?}: {error}");
        }
    }

    #[test]
    fn a_flag_after_a_leading_double_dash_is_refused() {
        let error = Cli::try_parse_args(["sysknife", "--", "--dry-run"]).unwrap_err();
        assert_eq!(error.exit_code(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_flag_whose_value_is_not_utf_8_is_refused_after_the_intent() {
        use std::os::unix::ffi::OsStringExt;

        let flag = OsString::from_vec(b"--log-to=/tmp/\xff".to_vec());
        let argv = ["sysknife".into(), "check disk usage".into(), flag];
        let error = Cli::try_parse_args(argv).unwrap_err();
        assert!(error.to_string().contains("'--log-to'"), "{error}");
    }

    #[test]
    fn every_flag_of_the_cli_is_refused_after_the_intent() {
        let mut command = Cli::command();
        command.build();
        let flags: Vec<String> = command
            .get_arguments()
            .filter_map(|arg| arg.get_long().map(|long| format!("--{long}")))
            .collect();
        for expected in ["--yes", "--dangerously-skip-approval", "--log-to", "--help"] {
            assert!(flags.iter().any(|flag| flag == expected), "{flags:?}");
        }
        for flag in flags {
            assert!(
                Cli::try_parse_args(["sysknife", "check disk usage", &flag]).is_err(),
                "{flag}"
            );
        }
    }

    #[test]
    fn a_flag_name_that_is_not_a_separate_flag_stays_text() {
        for args in [
            &["what does --dry-run do"][..],
            &["--dry-run", "what does --dry-run do"][..],
            &["explain", "apt", "--no-install-recommends"][..],
            &["explain", "--dry-runs"][..],
            &["show", "df", "-h"][..],
        ] {
            let cli = Cli::try_parse_args(["sysknife"].iter().chain(args)).unwrap();
            let words: Vec<_> = args.iter().filter(|arg| **arg != "--dry-run").collect();
            let expected = words.iter().map(|w| **w).collect::<Vec<_>>().join(" ");
            assert_eq!(cli.command.unwrap().intent_string().unwrap(), expected);
        }
    }

    #[test]
    fn global_flags_still_work_after_a_subcommand() {
        let cli = Cli::try_parse_args(["sysknife", "doctor", "--json"]).unwrap();
        assert!(cli.json);
        assert!(matches!(cli.command, Some(Command::Doctor)));
    }

    #[test]
    fn yes_flag_parsed() {
        let cli = Cli::try_parse_from(["sysknife", "--yes", "intent"]).unwrap();
        assert!(cli.yes);
    }

    #[test]
    fn max_risk_low_medium_high_parsed() {
        for (input, expected) in [
            ("low", MaxRiskArg::Low),
            ("medium", MaxRiskArg::Medium),
            ("high", MaxRiskArg::High),
        ] {
            let cli = Cli::try_parse_from(["sysknife", "--max-risk", input]).unwrap();
            assert_eq!(cli.max_risk.unwrap(), expected);
        }
    }

    #[test]
    fn job_status_arg_matches_job_state() {
        // No wildcard: a new `JobState` does not compile here until the CLI
        // accepts it too.
        fn arg_for(state: JobState) -> JobStatusArg {
            match state {
                JobState::Queued => JobStatusArg::Queued,
                JobState::Running => JobStatusArg::Running,
                JobState::Succeeded => JobStatusArg::Succeeded,
                JobState::Failed => JobStatusArg::Failed,
                JobState::Canceled => JobStatusArg::Canceled,
                JobState::RolledBack => JobStatusArg::RolledBack,
                JobState::NeedsReboot => JobStatusArg::NeedsReboot,
            }
        }

        for arg in JobStatusArg::value_variants() {
            let state = JobState::from(*arg);
            assert_eq!(arg_for(state), *arg);

            let cli_name = arg.to_possible_value().unwrap().get_name().to_owned();
            assert_eq!(serde_json::to_value(state).unwrap(), cli_name);
        }
    }

    #[test]
    fn max_risk_arg_converts_to_max_risk() {
        assert_eq!(MaxRisk::from(MaxRiskArg::Low), MaxRisk::Low);
        assert_eq!(MaxRisk::from(MaxRiskArg::Medium), MaxRisk::Medium);
        assert_eq!(MaxRisk::from(MaxRiskArg::High), MaxRisk::High);
    }

    #[test]
    fn dry_run_and_non_interactive_parsed() {
        let cli =
            Cli::try_parse_from(["sysknife", "--dry-run", "--non-interactive", "intent"]).unwrap();
        assert!(cli.dry_run);
        assert!(cli.non_interactive);
    }

    #[test]
    fn json_and_timeout_and_step_by_step_parsed() {
        let cli = Cli::try_parse_from([
            "sysknife",
            "--json",
            "--timeout",
            "30",
            "--step-by-step",
            "intent",
        ])
        .unwrap();
        assert!(cli.json);
        assert_eq!(cli.timeout, Some(30));
        assert!(cli.step_by_step);
    }

    #[test]
    fn log_to_path_parsed() {
        let cli =
            Cli::try_parse_from(["sysknife", "--log-to", "/tmp/sysknife.log", "intent"]).unwrap();
        assert_eq!(
            cli.log_to.as_deref(),
            Some(std::path::Path::new("/tmp/sysknife.log"))
        );
    }

    /// The refusal `sysknife approve` returns on a truncated view tells the
    /// operator to re-run with `--full`. A message naming a flag the parser does
    /// not accept sends them in a circle, which is the same defect as
    /// `a_missing_terminal_is_not_reported_as_a_flag_the_user_never_passed` in
    /// error.rs, one layer further out.
    #[test]
    fn approve_accepts_the_full_flag_the_truncation_refusal_names() {
        let refusal = crate::error::CliError::ApprovalViewIncomplete {
            transaction_id: "tx-abc123".to_string(),
            withheld: 7,
            shortened_note: String::new(),
        }
        .to_string();
        assert!(
            refusal.contains("--full"),
            "the refusal must name the escape hatch: {refusal}"
        );

        let cli = Cli::try_parse_from(["sysknife", "approve", "tx-abc123", "--full"])
            .expect("--full must parse, because the refusal above tells operators to use it");
        match cli.command {
            Some(Command::Approve {
                ref transaction_id,
                full,
            }) => {
                assert_eq!(transaction_id, "tx-abc123");
                assert!(full);
            }
            other => panic!("expected Approve, got {other:?}"),
        }
    }

    #[test]
    fn approve_defaults_to_the_bounded_view() {
        let cli = Cli::try_parse_from(["sysknife", "approve", "tx-abc123"]).unwrap();
        match cli.command {
            Some(Command::Approve { full, .. }) => assert!(
                !full,
                "the bounded view is the default; --full is the deliberate escape"
            ),
            other => panic!("expected Approve, got {other:?}"),
        }
    }

    #[test]
    fn doctor_subcommand_parsed() {
        let cli = Cli::try_parse_from(["sysknife", "doctor"]).unwrap();
        assert!(matches!(cli.command, Some(Command::Doctor)));
    }

    #[test]
    fn history_subcommand_default_limit() {
        let cli = Cli::try_parse_from(["sysknife", "history"]).unwrap();
        match cli.command {
            Some(Command::History(args)) => {
                assert_eq!(args.limit, 20);
                assert!(args.status.is_none());
                assert!(args.action.is_none());
                assert!(args.since.is_none());
            }
            other => panic!("expected Command::History, got {other:?}"),
        }
    }

    #[test]
    fn history_subcommand_with_all_flags() {
        let cli = Cli::try_parse_from([
            "sysknife",
            "history",
            "--limit",
            "5",
            "--status",
            "succeeded",
            "--action",
            "InstallPackages",
            "--since",
            "2026-01-01T00:00:00Z",
        ])
        .unwrap();
        match cli.command {
            Some(Command::History(args)) => {
                assert_eq!(args.limit, 5);
                assert_eq!(args.status, Some(JobStatusArg::Succeeded));
                assert_eq!(args.action.as_deref(), Some("InstallPackages"));
                assert_eq!(args.since.as_deref(), Some("2026-01-01T00:00:00Z"));
            }
            other => panic!("expected Command::History, got {other:?}"),
        }
    }

    #[test]
    fn audit_export_subcommand_with_filters() {
        let cli = Cli::try_parse_from([
            "sysknife",
            "audit",
            "export",
            "--since",
            "2026-01-01T00:00:00Z",
            "--limit",
            "5",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Audit {
                command: AuditCommand::Export(args),
            }) => {
                assert_eq!(args.since.as_deref(), Some("2026-01-01T00:00:00Z"));
                assert_eq!(args.limit, Some(5));
            }
            other => panic!("expected audit export, got {other:?}"),
        }
    }

    #[test]
    fn global_flags_work_before_subcommand() {
        let cli = Cli::try_parse_from(["sysknife", "--yes", "--dry-run", "doctor"]).unwrap();
        assert!(cli.yes);
        assert!(cli.dry_run);
        assert!(matches!(cli.command, Some(Command::Doctor)));
    }

    #[test]
    fn intent_string_returns_none_for_non_intent_commands() {
        let cli = Cli::try_parse_from(["sysknife", "doctor"]).unwrap();
        assert!(cli.command.unwrap().intent_string().is_none());
    }

    #[test]
    fn completions_subcommand_parsed() {
        let cli = Cli::try_parse_from(["sysknife", "completions", "bash"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Completions {
                shell: clap_complete::Shell::Bash
            })
        ));
    }

    #[test]
    fn completions_unknown_shell_fails() {
        assert!(Cli::try_parse_from(["sysknife", "completions", "zsh-invalid"]).is_err());
    }

    #[test]
    fn history_with_partial_flags() {
        let cli =
            Cli::try_parse_from(["sysknife", "history", "--status", "failed", "--limit", "10"])
                .unwrap();
        match cli.command {
            Some(Command::History(args)) => {
                assert_eq!(args.status, Some(JobStatusArg::Failed));
                assert_eq!(args.limit, 10);
                assert!(args.action.is_none());
                assert!(args.since.is_none());
            }
            other => panic!("expected Command::History, got {other:?}"),
        }
    }
}
