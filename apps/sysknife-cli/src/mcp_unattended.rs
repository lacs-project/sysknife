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
//!
//! The server also keeps a ledger of the steps it planned itself. The
//! daemon's record says a transaction was previewed by an unattended client;
//! it cannot say that this process planned it, and `sysknife_query_history`
//! lists queued transactions that a command-line run or a failed plan left
//! behind. The ledger closes that gap: a step is approved only if this server
//! handed it to the agent, with the action and parameters it handed over.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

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
/// is the one constructor. Clones share one ledger of planned steps.
#[derive(Debug, Clone)]
pub struct UnattendedMcp {
    max_risk: Option<MaxRisk>,
    planned: Arc<Mutex<HashMap<String, PlannedStep>>>,
}

/// What `sysknife_plan` handed the agent for one transaction.
#[derive(Debug, PartialEq)]
struct PlannedStep {
    action_name: String,
    params: serde_json::Value,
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
    ///
    /// `--dry-run` and `--step-by-step` are refused for the same reason: the
    /// server has no preview-only mode and nobody to pause for, so accepting
    /// them would run the agent's steps for real while the flag said otherwise.
    pub fn from_flags(
        consent: &UnattendedConsent,
        yes: bool,
        max_risk: Option<MaxRisk>,
        dry_run: bool,
        step_by_step: bool,
    ) -> Result<Option<Self>, CliError> {
        if !consent.is_granted() {
            return Ok(None);
        }
        if dry_run {
            return Err(CliError::UnattendedConsentMissing(
                "sysknife mcp-server was started with --dry-run and --dangerously-skip-approval. \
                 An MCP server has no dry-run mode: it would execute every step the agent sends. \
                 Remove --dry-run."
                    .to_owned(),
            ));
        }
        if step_by_step {
            return Err(CliError::UnattendedConsentMissing(
                "sysknife mcp-server was started with --step-by-step and \
                 --dangerously-skip-approval. An unattended server has no one to pause for and \
                 would run every step without stopping. Remove --step-by-step."
                    .to_owned(),
            ));
        }
        if !yes {
            return Err(CliError::UnattendedConsentMissing(
                "sysknife mcp-server was started with --dangerously-skip-approval but without \
                 --yes, so it would approve nothing while claiming the approval gate is off. \
                 Name the ceiling you accept: add --yes and --max-risk low|medium|high."
                    .to_owned(),
            ));
        }
        Ok(Some(Self {
            max_risk,
            planned: Arc::default(),
        }))
    }

    fn planned(&self) -> MutexGuard<'_, HashMap<String, PlannedStep>> {
        // The map is only ever inserted into and read, so a panic elsewhere
        // cannot leave it half-updated.
        self.planned.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Remember that this server returned `transaction_id` from `sysknife_plan`
    /// for this action and these parameters.
    ///
    /// The caller records a plan's steps only after every step of it was
    /// previewed, so a plan that failed part-way leaves nothing executable.
    pub fn record_planned(
        &self,
        transaction_id: &str,
        action_name: &str,
        params: &serde_json::Value,
    ) {
        self.planned().insert(
            transaction_id.to_owned(),
            PlannedStep {
                action_name: action_name.to_owned(),
                params: params.clone(),
            },
        );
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

    /// The refusal for a transaction this server never returned from
    /// `sysknife_plan`, or `None` when it did.
    ///
    /// Checked before the daemon is asked anything: the ledger is the server's
    /// own record, so a transaction missing from it needs no daemon answer, and a
    /// record this server did not plan is none of its business to read.
    pub fn not_planned(&self, tx: &str) -> Option<String> {
        (!self.planned().contains_key(tx)).then(|| Self::not_planned_message(tx))
    }

    fn not_planned_message(tx: &str) -> String {
        format!(
            "{tx}: this server did not plan this transaction. Take the step from a fresh \
             sysknife_plan call, or approve it by hand with `sysknife approve {tx}` and \
             pass the receipt."
        )
    }

    /// Why this server must not approve `details` for the step `expected_action`
    /// with `params`, or `None` when it may.
    pub fn refusal(
        &self,
        expected_action: &str,
        params: &serde_json::Value,
        details: &ApprovalDetails,
    ) -> Option<String> {
        let tx = &details.transaction_id;
        match self.planned().get(tx.as_str()) {
            None => return Some(Self::not_planned_message(tx.as_str())),
            Some(planned)
                if planned.action_name != expected_action || &planned.params != params =>
            {
                return Some(format!(
                    "{tx}: this step differs from what sysknife_plan returned for it. Pass the \
                     action name and params unchanged, or plan it again."
                ));
            }
            Some(_) => {}
        }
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

    fn params() -> serde_json::Value {
        serde_json::json!({ "path": "/" })
    }

    /// A mode that has planned `tx-1` for `action` with [`params`], as
    /// `sysknife_plan` would have.
    fn granted_having_planned(max_risk: Option<MaxRisk>, action: &str) -> UnattendedMcp {
        let mode = granted(max_risk);
        mode.record_planned("tx-1", action, &params());
        mode
    }

    fn granted(max_risk: Option<MaxRisk>) -> UnattendedMcp {
        UnattendedMcp::from_flags(&UnattendedConsent::Granted, true, max_risk, false, false)
            .expect("both keys and --yes are enough")
            .expect("granted consent yields the mode")
    }

    // ---- from_flags ------------------------------------------------------

    #[test]
    fn both_keys_and_yes_turn_the_mode_on() {
        let mode = UnattendedMcp::from_flags(&UnattendedConsent::Granted, true, None, false, false)
            .unwrap();
        assert!(mode.is_some());
    }

    /// The banner says the gate is off. Without `--yes` nothing would be
    /// approved, so the server refuses to start rather than mislead.
    #[test]
    fn granted_without_yes_refuses_and_names_the_missing_flag() {
        let err = UnattendedMcp::from_flags(&UnattendedConsent::Granted, false, None, false, false)
            .expect_err("granted without --yes must not start");
        assert!(
            matches!(err, CliError::UnattendedConsentMissing(_)),
            "{err}"
        );
        let text = err.to_string();
        assert!(text.contains("--yes"), "{text}");
        assert!(text.contains("--max-risk"), "{text}");
    }

    /// `--dry-run` means "execute nothing". This server has no such mode and
    /// would execute every step, so it refuses to start instead of ignoring
    /// the flag.
    #[test]
    fn dry_run_is_refused_because_the_server_would_run_for_real() {
        let err = UnattendedMcp::from_flags(
            &UnattendedConsent::Granted,
            true,
            Some(MaxRisk::High),
            true,
            false,
        )
        .expect_err("an unattended server cannot honour --dry-run");
        assert!(
            matches!(err, CliError::UnattendedConsentMissing(_)),
            "{err}"
        );
        assert!(err.to_string().contains("--dry-run"), "{err}");
    }

    #[test]
    fn step_by_step_is_refused_because_nobody_is_there_to_pause_for() {
        let err = UnattendedMcp::from_flags(
            &UnattendedConsent::Granted,
            true,
            Some(MaxRisk::High),
            false,
            true,
        )
        .expect_err("an unattended server cannot honour --step-by-step");
        assert!(
            matches!(err, CliError::UnattendedConsentMissing(_)),
            "{err}"
        );
        assert!(err.to_string().contains("--step-by-step"), "{err}");
    }

    /// `--yes` and `--max-risk high` with no second key must change nothing:
    /// they are the CLI's own flags and an `mcp-server` started with them
    /// today approves nothing. The same holds for the flags the mode refuses:
    /// an attended server has always ignored them and keeps doing so.
    #[test]
    fn without_both_keys_the_mode_stays_off_whatever_else_is_set() {
        for consent in [
            UnattendedConsent::NotRequested,
            UnattendedConsent::EnvWithoutFlag,
            UnattendedConsent::FlagWithoutEnv,
        ] {
            let mode =
                UnattendedMcp::from_flags(&consent, true, Some(MaxRisk::High), true, true).unwrap();
            assert!(mode.is_none(), "{consent:?} must not enable the mode");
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
        assert_eq!(
            granted_having_planned(None, "GetDiskUsage").refusal("GetDiskUsage", &params(), &d),
            None
        );
    }

    #[test]
    fn a_high_step_is_refused_below_the_high_ceiling_and_names_the_manual_route() {
        let d = details("AptRemove", RiskLevel::High, &[MARKER]);
        let why = granted_having_planned(Some(MaxRisk::Medium), "AptRemove")
            .refusal("AptRemove", &params(), &d)
            .expect("HIGH is above a medium ceiling");
        assert!(why.contains("sysknife approve tx-1"), "{why}");
        assert!(why.contains("high risk"), "{why}");
        assert!(why.contains("medium ceiling"), "{why}");
    }

    #[test]
    fn a_high_step_is_approved_at_the_high_ceiling() {
        let d = details("AptRemove", RiskLevel::High, &[MARKER]);
        assert_eq!(
            granted_having_planned(Some(MaxRisk::High), "AptRemove").refusal(
                "AptRemove",
                &params(),
                &d
            ),
            None
        );
    }

    /// A transaction previewed by a plain `sysknife_plan` call, or by anyone
    /// not declaring, has no marker. Approving it here would leave an audit row
    /// that reads as if a human approved.
    #[test]
    fn a_transaction_without_the_declaration_is_refused() {
        let d = details("GetDiskUsage", RiskLevel::Low, &["some other warning"]);
        let why = granted_having_planned(Some(MaxRisk::High), "GetDiskUsage")
            .refusal("GetDiskUsage", &params(), &d)
            .expect("no marker, no auto-approval");
        assert!(
            why.contains("not previewed by an unattended server"),
            "{why}"
        );
        assert!(why.contains("sysknife approve tx-1"), "{why}");
    }

    /// The daemon's record is what decides, so a step that names a different
    /// action than the daemon recorded is refused even when this server did
    /// plan the transaction under the name the step carries.
    #[test]
    fn a_swapped_action_name_is_refused() {
        let d = details("GetDiskUsage", RiskLevel::Low, &[MARKER]);
        let why = granted_having_planned(Some(MaxRisk::High), "AptRemove")
            .refusal("AptRemove", &params(), &d)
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
        assert!(granted_having_planned(Some(MaxRisk::Low), "GetDiskUsage")
            .refusal("GetDiskUsage", &params(), &d)
            .is_some());
    }

    // ---- the ledger of planned steps -------------------------------------

    /// The daemon lists queued transactions to anyone who asks. One that this
    /// process never planned carries the declaration if a command-line run or
    /// a failed plan left it behind, and approving it would run a step the
    /// server never showed the agent.
    #[test]
    fn a_marked_transaction_this_server_did_not_plan_is_refused() {
        let d = details("GetDiskUsage", RiskLevel::Low, &[MARKER]);
        let why = granted(Some(MaxRisk::High))
            .refusal("GetDiskUsage", &params(), &d)
            .expect("nothing was planned, so nothing is approved");
        assert!(why.contains("did not plan"), "{why}");
        assert!(why.contains("sysknife approve tx-1"), "{why}");
    }

    #[test]
    fn a_step_with_other_params_than_the_plan_returned_is_refused() {
        let d = details("GetDiskUsage", RiskLevel::Low, &[MARKER]);
        let why = granted_having_planned(Some(MaxRisk::High), "GetDiskUsage")
            .refusal("GetDiskUsage", &serde_json::json!({ "path": "/etc" }), &d)
            .expect("the params differ from what was planned");
        assert!(
            why.contains("differs from what sysknife_plan returned"),
            "{why}"
        );
    }

    #[test]
    fn a_step_with_another_action_than_the_plan_returned_is_refused() {
        let d = details("AptRemove", RiskLevel::Low, &[MARKER]);
        let why = granted_having_planned(Some(MaxRisk::High), "GetDiskUsage")
            .refusal("AptRemove", &params(), &d)
            .expect("the action differs from what was planned");
        assert!(
            why.contains("differs from what sysknife_plan returned"),
            "{why}"
        );
    }

    /// The tool route holds a clone of the mode and `sysknife_plan` holds the
    /// original. They must see one ledger, or nothing planned would ever be
    /// executable.
    #[test]
    fn clones_share_one_ledger() {
        let planner = granted(Some(MaxRisk::High));
        let executor = planner.clone();
        planner.record_planned("tx-1", "GetDiskUsage", &params());
        let d = details("GetDiskUsage", RiskLevel::Low, &[MARKER]);
        assert_eq!(executor.refusal("GetDiskUsage", &params(), &d), None);
    }

    /// Two servers are two operators' decisions; one must not approve what the
    /// other planned.
    #[test]
    fn separate_servers_do_not_share_a_ledger() {
        let a = granted(Some(MaxRisk::High));
        let b = granted(Some(MaxRisk::High));
        a.record_planned("tx-1", "GetDiskUsage", &params());
        let d = details("GetDiskUsage", RiskLevel::Low, &[MARKER]);
        assert!(b.refusal("GetDiskUsage", &params(), &d).is_some());
    }
}
