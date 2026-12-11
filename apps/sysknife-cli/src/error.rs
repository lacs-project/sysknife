use sysknife_brain::planner::PlanRiskLevel;

use crate::approval::MaxRisk;

/// All CLI error categories with their exit-code mapping.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("plan rejected by user")]
    Rejected,

    #[error("execution failed: {0}")]
    ExecutionFailed(String),

    #[error("operation timed out after {0}s")]
    TimedOut(u64),

    /// The daemon requested a reboot. The run is not failed, but it is not
    /// complete; continuing with later dependent steps would be unsafe.
    #[error("execution paused: {0}")]
    NeedsReboot(String),

    #[error("planning failed: {0}")]
    PlanningFailed(String),

    /// The planner declined: no valid action can satisfy the request.
    ///
    /// Separate from [`PlanningFailed`](Self::PlanningFailed) because it is not
    /// a failure. The planner understood the request and answered; the answer is
    /// no. Rendering it as "planning failed" would tell the operator something
    /// broke, when in fact the one thing that could go wrong here — inventing an
    /// adjacent action to satisfy the schema — is exactly what did NOT happen
    /// (#179).
    #[error("cannot satisfy that request: {reason}")]
    Refused {
        reason: String,
        suggestion: Option<String>,
    },

    #[error("config/daemon error: {0}")]
    ConfigOrDaemon(String),

    #[error("plan contains a {} step, but --max-risk ceiling is {}", .highest.as_str(), .ceiling.as_str())]
    RiskCeilingExceeded {
        /// The highest risk level present in the plan (from the domain type).
        highest: PlanRiskLevel,
        /// The CLI-supplied ceiling (from the `--max-risk` flag).
        ceiling: MaxRisk,
    },

    /// Produced when `ApprovalDecision::RequiresInteraction` occurs: the plan
    /// needs human approval but `--non-interactive` was set.
    ///
    /// Exit code 1 — same bucket as `Rejected`: both mean "cannot proceed,
    /// a human decision is required before this can run".
    #[error("plan requires interactive approval but --non-interactive was set")]
    NonInteractive,

    /// `--dangerously-skip-approval` without `SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT=1`.
    ///
    /// Exit code 1, the "cannot proceed, and that is a legitimate outcome"
    /// bucket, rather than clap's usual 2 for a usage error. Nothing
    /// malfunctioned and no argument was malformed; the operator asked to run
    /// unattended and has not completed the second half of the handshake. A
    /// script that already treats 1 as "SysKnife declined to act" gets the
    /// right answer without a new case.
    #[error("{0}")]
    UnattendedConsentMissing(String),

    /// Produced when `sysknife approve` is run without a terminal on stdin.
    ///
    /// Distinct from [`Self::NonInteractive`] because the cause is different and
    /// the old shared message was simply wrong here: `approve` has no
    /// `--non-interactive` flag, so telling the user it "was set" sent anyone
    /// who piped or scripted the command looking for a flag that does not exist.
    ///
    /// Exit code 1 — a human decision is still required before this can run.
    #[error(
        "sysknife approve needs a terminal to confirm on, and stdin is not one \
         (it is a pipe, a redirect, or a non-interactive ssh command). \
         Run it directly in a shell."
    )]
    ApprovalNeedsTerminal,

    /// The proposed change did not fit the approval view.
    ///
    /// The prompt marked the omission and let the approval through anyway, so a
    /// receipt could be taken on a change the operator had seen the first forty
    /// lines of. The receipt still proved a human typed a word; it no longer
    /// proved the human read what they were approving. Refusing, and naming the
    /// flag that shows all of it, is the whole fix: nothing becomes
    /// unapprovable, it costs one word on the command line.
    #[error(
        "the proposed change does not fit the approval view: {withheld} line(s) were not \
         shown{shortened_note}. Approving would mean consenting to text you were not shown. \
         Re-run with --full to see all of it: sysknife approve {transaction_id} --full"
    )]
    ApprovalViewIncomplete {
        transaction_id: String,
        withheld: usize,
        shortened_note: String,
    },

    /// A run was about to ask for consent on a plan or a step preview that did
    /// not fit on screen.
    ///
    /// The run-path twin of [`Self::ApprovalViewIncomplete`]. `--json` prints
    /// the plan and every preview in full, so it is the way to see all of it.
    #[error(
        "{what} does not fit on screen: {withheld} line(s) were not shown{shortened_note}. \
         Approving would mean consenting to text you were not shown. Re-run with --json to \
         see all of it before you answer"
    )]
    RunViewIncomplete {
        what: String,
        withheld: usize,
        shortened_note: String,
    },

    /// `SYSKNIFE_DAEMON_KEY` is set and the daemon that answered holds a different
    /// audit key (#619).
    ///
    /// Exit code **4**, not 1. The daemon that answered is not the one the operator
    /// pinned — that is a daemon/configuration mismatch, not "the operator said no".
    /// Keeping it out of the `1` bucket stops a script that treats 1 as "declined to
    /// act" from reading a possible substitution as a refusal.
    ///
    /// The `audit` subcommands do **not** use this: they have a documented 0/1/2
    /// contract and route a pin failure through `cannot_verify_all` → 2, so that two
    /// exit-code contracts stay separate and each keeps its documented meaning.
    #[error(
        "refusing to use the daemon at the configured socket: its audit-key fingerprint does \
         not match SYSKNIFE_DAEMON_KEY.\n  expected: {expected}\n  actual:   {actual}"
    )]
    DaemonKeyMismatch { expected: String, actual: String },

    /// A pin is set and the daemon reported no fingerprint (#619).
    ///
    /// The trap the issue names: an older daemon omits the field, and "it did not
    /// tell me" must never be read as "it matches". Exit code 4 for the same reason
    /// as [`Self::DaemonKeyMismatch`].
    #[error(
        "refusing to use the daemon at the configured socket: SYSKNIFE_DAEMON_KEY is set but \
         the daemon reported no audit-key fingerprint (an older daemon). Restart a daemon \
         that reports one, or unset the pin.\n  expected: {expected}"
    )]
    DaemonKeyUnreported { expected: String },

    /// `SYSKNIFE_DAEMON_KEY` is set but is not a fingerprint (#619).
    ///
    /// Exit code 4, and checked before any I/O: a typo must not silently disable the
    /// guard, and it must not open the socket either.
    #[error(
        "SYSKNIFE_DAEMON_KEY is not a fingerprint: expected 64 lowercase hexadecimal \
         characters, got {value:?}"
    )]
    DaemonKeyPinMalformed { value: String },

    /// Produced by subcommands that have their own exit-code semantics (e.g.
    /// `sysknife audit verify` uses 0/1/2). The wrapped value is the literal
    /// exit code the process should return.
    #[error("subcommand exit code {0}")]
    Exit(i32),
}

impl CliError {
    pub fn exit_code(&self) -> i32 {
        match self {
            // 1 is the "cannot proceed, and that is a legitimate outcome"
            // bucket. A refusal belongs here with Rejected, not with the
            // PlanningFailed fault bucket: nothing malfunctioned.
            Self::Rejected
            | Self::Refused { .. }
            | Self::RiskCeilingExceeded { .. }
            | Self::NonInteractive
            | Self::UnattendedConsentMissing(_)
            | Self::ApprovalNeedsTerminal
            | Self::ApprovalViewIncomplete { .. }
            | Self::RunViewIncomplete { .. } => 1,
            Self::ExecutionFailed(_) | Self::TimedOut(_) => 2,
            Self::PlanningFailed(_) => 3,
            Self::ConfigOrDaemon(_) => 4,
            // The daemon that answered is not the one that was pinned: a
            // daemon/config mismatch, same bucket as `ConfigOrDaemon` (#619).
            Self::DaemonKeyMismatch { .. }
            | Self::DaemonKeyUnreported { .. }
            | Self::DaemonKeyPinMalformed { .. } => 4,
            Self::NeedsReboot(_) => 5,
            Self::Exit(code) => *code,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal shares the "legitimate no" bucket with Rejected. Scripts that
    /// branch on exit code should not have to treat "that request is impossible"
    /// as an internal fault.
    #[test]
    fn exit_code_refused_is_1_not_the_planning_fault_code() {
        let refused = CliError::Refused {
            reason: "Port 0 is not a valid port number.".into(),
            suggestion: None,
        };
        assert_eq!(refused.exit_code(), 1);
        assert_ne!(
            refused.exit_code(),
            CliError::PlanningFailed(String::new()).exit_code(),
            "a refusal is not a planning failure"
        );
    }

    #[test]
    fn exit_code_rejected_is_1() {
        assert_eq!(CliError::Rejected.exit_code(), 1);
    }

    #[test]
    fn exit_code_risk_ceiling_exceeded_is_1() {
        assert_eq!(
            CliError::RiskCeilingExceeded {
                highest: PlanRiskLevel::High,
                ceiling: MaxRisk::Medium,
            }
            .exit_code(),
            1
        );
    }

    #[test]
    fn exit_code_non_interactive_is_1() {
        assert_eq!(CliError::NonInteractive.exit_code(), 1);
    }

    #[test]
    fn exit_code_approval_needs_terminal_is_1() {
        assert_eq!(CliError::ApprovalNeedsTerminal.exit_code(), 1);
    }

    #[test]
    fn a_missing_terminal_is_not_reported_as_a_flag_the_user_never_passed() {
        // `sysknife approve` has no --non-interactive flag, so the shared
        // message used to state a cause that could not be true.
        let msg = CliError::ApprovalNeedsTerminal.to_string();
        assert!(
            !msg.contains("--non-interactive"),
            "must not blame a flag that does not exist for this subcommand: {msg}"
        );
        assert!(msg.contains("terminal"), "names the real cause: {msg}");
        assert!(
            msg.contains("Run it directly in a shell"),
            "tells the user what to do instead: {msg}"
        );
        // The genuine flag case keeps its own, accurate wording.
        assert!(CliError::NonInteractive
            .to_string()
            .contains("--non-interactive"));
    }

    #[test]
    fn exit_code_execution_failed_is_2() {
        assert_eq!(CliError::ExecutionFailed("boom".into()).exit_code(), 2);
    }

    #[test]
    fn exit_code_planning_failed_is_3() {
        assert_eq!(CliError::PlanningFailed("bad".into()).exit_code(), 3);
    }

    #[test]
    fn exit_code_config_or_daemon_is_4() {
        assert_eq!(CliError::ConfigOrDaemon("nope".into()).exit_code(), 4);
    }

    /// #619 — all three pin failures are daemon/config mismatches, not refusals.
    /// A script that treats exit 1 as "the operator declined" must not see a
    /// possibly-substituted daemon as the same answer.
    #[test]
    fn exit_code_daemon_key_failures_are_4_not_1() {
        let cases = [
            CliError::DaemonKeyMismatch {
                expected: "aa".into(),
                actual: "bb".into(),
            },
            CliError::DaemonKeyUnreported {
                expected: "aa".into(),
            },
            CliError::DaemonKeyPinMalformed {
                value: "abc".into(),
            },
        ];
        for error in cases {
            assert_eq!(error.exit_code(), 4, "{error} must exit 4");
            assert_ne!(error.exit_code(), 1, "{error} is not a refusal");
        }
    }

    /// The refusal has to name both keys, or the operator cannot tell a typo in the
    /// pin from a swapped daemon.
    #[test]
    fn daemon_key_mismatch_message_names_both_values() {
        let message = CliError::DaemonKeyMismatch {
            expected: "expected-value".into(),
            actual: "actual-value".into(),
        }
        .to_string();
        assert!(message.contains("expected-value"), "{message}");
        assert!(message.contains("actual-value"), "{message}");
        assert!(
            message.contains("SYSKNIFE_DAEMON_KEY"),
            "names the variable to fix: {message}"
        );
    }

    /// The trap's message must say the daemon reported *nothing*, not that it
    /// reported something wrong — the fix is different.
    #[test]
    fn daemon_key_unreported_message_explains_the_absent_field() {
        let message = CliError::DaemonKeyUnreported {
            expected: "expected-value".into(),
        }
        .to_string();
        assert!(
            message.contains("no audit-key fingerprint"),
            "must say nothing was reported: {message}"
        );
        assert!(message.contains("older daemon"), "{message}");
        assert!(message.contains("expected-value"), "{message}");
        assert!(
            message.to_lowercase().contains("unset"),
            "offers the way out: {message}"
        );
    }
}
