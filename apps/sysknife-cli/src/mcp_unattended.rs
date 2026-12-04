//! Unattended approval for the MCP server (#898).
//!
//! The CLI lets an operator lift the approval gate with
//! `--dangerously-skip-approval` plus `SYSKNIFE_I_ACCEPT_UNATTENDED_ROOT=1`.
//! This module gives `sysknife mcp-server` the same switch, built from the same
//! flags and the same [`ApprovalPolicy`], so there is one policy engine and one
//! ceiling rule for both surfaces.
//!
//! The switch is a property of the server process, set by whoever starts it.
//! It is never a tool argument, so a model cannot enable it or raise the
//! ceiling, and text in a tool result cannot either.
//!
//! What the server may approve is decided from the daemon's record of the
//! transaction, not from anything the caller sends: the recorded action name,
//! the recorded risk and the recorded unattended declaration. A caller that
//! lies about a step's risk gains nothing, because the claim is never read.

use sysknife_brain::planner::PlanRiskLevel;
use sysknife_types::RiskLevel;

use crate::approval::{ApprovalDecision, ApprovalPolicy, MaxRisk};
use crate::cli::UnattendedConsent;
use crate::client::ApprovalDetails;
use crate::error::CliError;

/// The decision to run the MCP server without a human approving each step.
///
/// A value of this type exists only if both halves of the two-key rule were
/// supplied and `--yes` named an approval ceiling; [`UnattendedMcp::from_flags`]
/// is the one constructor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnattendedMcp {
    max_risk: Option<MaxRisk>,
}

impl UnattendedMcp {
    /// Resolve the flags `mcp-server` was started with.
    ///
    /// `Ok(None)` is ordinary operation: the server keeps requiring a receipt
    /// minted by `sysknife approve` for every step. A flag without its
    /// environment half has already been refused by `main` before any
    /// subcommand runs, so it never reaches here as `Granted`.
    ///
    /// With consent granted, `--yes` is required, exactly as on the CLI
    /// (`docs/cli.md`, "Unattended mode"). Granted without it would print a
    /// banner saying the gate is off while approving nothing, which is the
    /// quiet failure the two-key rule exists to avoid.
    pub fn from_flags(
        consent: &UnattendedConsent,
        yes: bool,
        max_risk: Option<MaxRisk>,
    ) -> Result<Option<Self>, CliError> {
        if !consent.is_granted() {
            return Ok(None);
        }
        if !yes {
            return Err(CliError::UnattendedConsentMissing(
                "sysknife mcp-server was started with --dangerously-skip-approval but without \
                 --yes, so it would approve nothing while claiming the approval gate is off. \
                 Name the ceiling you accept: add --yes and --max-risk low|medium|high."
                    .to_owned(),
            ));
        }
        Ok(Some(Self { max_risk }))
    }

    fn policy(&self) -> ApprovalPolicy {
        // `skip_approval` is `true` here and only here: a value of `Self`
        // proves `UnattendedConsent::Granted` (see `from_flags`).
        ApprovalPolicy::new(true, self.max_risk, true, false, true)
    }

    /// The highest risk this server approves without a human.
    pub fn ceiling(&self) -> MaxRisk {
        self.policy()
            .effective_auto_ceiling()
            .expect("`yes` is always true for an unattended policy")
    }

    /// Why this server must not approve `details` for `expected_action`, or
    /// `None` when it may.
    pub fn refusal(&self, expected_action: &str, details: &ApprovalDetails) -> Option<String> {
        let tx = &details.transaction_id;
        if details.action_name != expected_action {
            return Some(format!(
                "{tx}: the daemon recorded {} for this transaction, not {expected_action}. \
                 Take the step from a fresh sysknife_plan call.",
                details.action_name
            ));
        }
        if !crate::runner::unattended_marker_present(&details.preview.warnings) {
            return Some(format!(
                "{tx}: this transaction was not previewed by an unattended server, so approving \
                 it here would leave no record that no human did. Plan it again with \
                 sysknife_plan, or approve it by hand with `sysknife approve {tx}`."
            ));
        }
        let risk = match details.preview.risk_level {
            RiskLevel::Low => PlanRiskLevel::Low,
            RiskLevel::Medium => PlanRiskLevel::Medium,
            RiskLevel::High => PlanRiskLevel::High,
        };
        match self.policy().decide_step(&risk) {
            ApprovalDecision::AutoApproved => None,
            _ => Some(format!(
                "{tx}: the daemon rates {expected_action} {} risk, above the {} ceiling this \
                 server approves unattended. Approve it by hand with `sysknife approve {tx}` \
                 and pass the receipt.",
                risk.as_str(),
                self.ceiling().as_str(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sysknife_types::{PreviewEnvelope, TransactionId};

    const MARKER: &str = sysknife_daemon::dispatcher::UNATTENDED_WARNING;

    fn details(action: &str, risk: RiskLevel, warnings: &[&str]) -> ApprovalDetails {
        ApprovalDetails {
            transaction_id: TransactionId::new("tx-1"),
            action_name: action.to_owned(),
            preview: PreviewEnvelope {
                summary: "s".into(),
                risk_level: risk,
                current_state: serde_json::json!({}),
                proposed_change: serde_json::json!({}),
                expected_side_effects: vec![],
                reboot_required: false,
                rollback_available: false,
                warnings: warnings.iter().map(|w| (*w).to_owned()).collect(),
                request_hash: "hash".to_owned().into(),
            },
        }
    }

    fn granted(max_risk: Option<MaxRisk>) -> UnattendedMcp {
        UnattendedMcp::from_flags(&UnattendedConsent::Granted, true, max_risk)
            .expect("both keys and --yes are enough")
            .expect("granted consent yields the mode")
    }

    // ---- from_flags ------------------------------------------------------

    #[test]
    fn both_keys_and_yes_turn_the_mode_on() {
        let mode = UnattendedMcp::from_flags(&UnattendedConsent::Granted, true, None).unwrap();
        assert!(mode.is_some());
    }

    /// The banner says the gate is off. Without `--yes` nothing would be
    /// approved, so the server refuses to start rather than mislead.
    #[test]
    fn granted_without_yes_refuses_and_names_the_missing_flag() {
        let err = UnattendedMcp::from_flags(&UnattendedConsent::Granted, false, None)
            .expect_err("granted without --yes must not start");
        assert!(
            matches!(err, CliError::UnattendedConsentMissing(_)),
            "{err}"
        );
        let text = err.to_string();
        assert!(text.contains("--yes"), "{text}");
        assert!(text.contains("--max-risk"), "{text}");
    }

    /// `--yes` and `--max-risk high` with no second key must change nothing:
    /// they are the CLI's own flags and an `mcp-server` started with them
    /// today approves nothing.
    #[test]
    fn without_both_keys_the_mode_stays_off_whatever_else_is_set() {
        for consent in [
            UnattendedConsent::NotRequested,
            UnattendedConsent::EnvWithoutFlag,
            UnattendedConsent::FlagWithoutEnv,
        ] {
            let mode = UnattendedMcp::from_flags(&consent, true, Some(MaxRisk::High)).unwrap();
            assert_eq!(mode, None, "{consent:?} must not enable the mode");
        }
    }

    #[test]
    fn the_ceiling_is_the_cli_ceiling() {
        assert_eq!(granted(None).ceiling(), MaxRisk::Low, "bare --yes is low");
        assert_eq!(granted(Some(MaxRisk::Medium)).ceiling(), MaxRisk::Medium);
        assert_eq!(granted(Some(MaxRisk::High)).ceiling(), MaxRisk::High);
    }

    // ---- refusal ---------------------------------------------------------

    #[test]
    fn a_low_step_with_the_declaration_is_approved_at_the_default_ceiling() {
        let d = details("GetDiskUsage", RiskLevel::Low, &[MARKER]);
        assert_eq!(granted(None).refusal("GetDiskUsage", &d), None);
    }

    #[test]
    fn a_high_step_is_refused_below_the_high_ceiling_and_names_the_manual_route() {
        let d = details("AptRemove", RiskLevel::High, &[MARKER]);
        let why = granted(Some(MaxRisk::Medium))
            .refusal("AptRemove", &d)
            .expect("HIGH is above a medium ceiling");
        assert!(why.contains("sysknife approve tx-1"), "{why}");
        assert!(why.contains("high risk"), "{why}");
        assert!(why.contains("medium ceiling"), "{why}");
    }

    #[test]
    fn a_high_step_is_approved_at_the_high_ceiling() {
        let d = details("AptRemove", RiskLevel::High, &[MARKER]);
        assert_eq!(granted(Some(MaxRisk::High)).refusal("AptRemove", &d), None);
    }

    /// A transaction previewed by a plain `sysknife_plan` call, or by anyone
    /// not declaring, has no marker. Approving it here would leave an audit row
    /// that reads as if a human approved.
    #[test]
    fn a_transaction_without_the_declaration_is_refused() {
        let d = details("GetDiskUsage", RiskLevel::Low, &["some other warning"]);
        let why = granted(Some(MaxRisk::High))
            .refusal("GetDiskUsage", &d)
            .expect("no marker, no auto-approval");
        assert!(
            why.contains("not previewed by an unattended server"),
            "{why}"
        );
        assert!(why.contains("sysknife approve tx-1"), "{why}");
    }

    #[test]
    fn a_swapped_action_name_is_refused() {
        let d = details("GetDiskUsage", RiskLevel::Low, &[MARKER]);
        let why = granted(Some(MaxRisk::High))
            .refusal("AptRemove", &d)
            .expect("the step names a different action than the daemon recorded");
        assert!(why.contains("GetDiskUsage"), "{why}");
        assert!(why.contains("AptRemove"), "{why}");
    }

    /// The decision reads the daemon's recorded risk. Pin that by giving the
    /// daemon's record a higher risk than the action name suggests: the
    /// function has no parameter through which a caller could claim otherwise.
    #[test]
    fn risk_is_read_from_the_daemons_record_only() {
        let d = details("GetDiskUsage", RiskLevel::High, &[MARKER]);
        assert!(granted(Some(MaxRisk::Low))
            .refusal("GetDiskUsage", &d)
            .is_some());
    }
}
