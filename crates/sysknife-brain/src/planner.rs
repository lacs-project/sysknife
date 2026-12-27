//! Core planning types and `LlmPlanner`.
//!
//! `LlmPlanner` drives a tool-use loop with a configured `LlmProvider`,
//! calls `StateClient::curated_state()` when the LLM invokes the
//! `get_system_state` tool, and returns a validated `Plan` when the LLM
//! calls `propose_plan`.
//!
//! The loop is bounded by `max_turns`. If the LLM exhausts all turns without
//! calling `propose_plan`, the planner returns `PlanningError::PlannerStuck`.
//!
//! Note: `StateClient::curated_state()` is synchronous. The production
//! `DaemonIpcClient` in `sysknife-shell` uses a blocking `UnixStream`; Tauri
//! async commands run on a thread pool so blocking is acceptable there.
//! Other runtimes using `StateClient` on a single-threaded async executor
//! must use `spawn_blocking`.

use crate::action_name::ActionName;
use crate::audit::SafetyAuditLog;
use crate::config::{BrainConfig, ProviderConfig};
use crate::planning_tools::get_state::get_state_tool_def;
use crate::planning_tools::propose_plan::{parse_proposed_plan, propose_plan_tool_def};
use crate::planning_tools::query_tools::query_tools_for_distro;
use crate::prompt::build_system_prompt;
use std::time::Duration;

use crate::provider::{
    Completion, ContentBlock, LlmProvider, Message, ProviderError, Role, StopReason,
    ToolDefinition, ToolResultBlock,
};
use crate::providers::openai_adapter::AsyncOpenAiAdapter;
use crate::providers::rig_adapter::RigCompletionAdapter;
use crate::sanitize::sanitize_tool_output;
use crate::state_client::StateClient;
use rig::client::CompletionClient;
use serde::Serialize;
use sysknife_types::DistroHint;
use thiserror::Error;

// ---------------------------------------------------------------------------
// Ollama-provider tuning constants
// ---------------------------------------------------------------------------

/// Output token budget passed to Ollama as `options.num_predict`.
///
/// Why this is needed at all: Rig's `OllamaCompletionRequest` sends
/// `max_tokens` at the top level of the JSON body, which Ollama's
/// `/api/chat` endpoint **ignores**. Ollama reads `options.num_predict`
/// for the generation limit. The `RigCompletionAdapter::with_additional_params`
/// keys (other than `think`/`keep_alive`, which the Ollama provider
/// consumes as top-level fields) flow into `options`, so writing
/// `num_predict` there lands it in the right place.
///
/// Why this specific value: we need enough headroom for:
///   - a thinking trace (qwen3 typically emits 100–400 tokens),
///   - a complete `propose_plan` tool-call JSON (150–300 tokens),
///   - a small buffer for retries and fallbacks.
///
/// 4096 covers the worst case comfortably while staying below values
/// that would let the model wander for minutes of thinking on CPU.
/// Empirically, well-behaved SysKnife runs never approach this limit;
/// untuned models that *do* approach it are the ones we cannot use
/// anyway (CPU inference hits Ollama's internal request timeout first).
pub const OLLAMA_NUM_PREDICT: u32 = 4096;

/// Maximum output tokens for the planning loop.
///
/// Must be large enough for: a thinking trace (100–400 tokens),
/// a `propose_plan` tool-call JSON (150–300 tokens), and a
/// buffer for multi-turn retries. 4096 is generous for all
/// providers — well-behaved runs rarely exceed 1000.
pub const PLANNING_MAX_TOKENS: u32 = 4096;

/// How many times one turn's provider call may be re-attempted after a
/// retryable failure (so at most `1 + PROVIDER_RETRY_LIMIT` attempts).
///
/// Small on purpose. This covers the momentary failures — a 502, a truncated
/// payload, one 429 — and deliberately does not try to ride out a real outage:
/// an operator waiting on a plan is better served by a clear failure than by a
/// command that hangs for a minute and then fails anyway.
const PROVIDER_RETRY_LIMIT: u32 = 2;

/// First backoff before re-attempting a failed provider call; doubles per retry.
const PROVIDER_RETRY_BACKOFF: Duration = Duration::from_millis(400);

/// First backoff when the provider explicitly signalled rate limiting. Longer
/// than [`PROVIDER_RETRY_BACKOFF`]: retrying a 429 on the same schedule as a 502
/// is how a rate limit turns into a rate-limit loop.
const PROVIDER_RETRY_RATE_LIMIT_BACKOFF: Duration = Duration::from_millis(2_000);

/// Connect timeout for every provider HTTP client (#674).
///
/// Applies to all eight providers: an endpoint that accepts the TCP connection
/// but never answers would otherwise hold a planning turn open forever, and
/// over MCP that means a tool call that never returns.
pub const DEFAULT_PROVIDER_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Whole-request timeout for every provider HTTP client (#674).
///
/// Generous on purpose: local Ollama on a CPU host legitimately spends minutes
/// on one turn. The point is that it ends at all, not that it ends quickly.
/// `SYSKNIFE_PROVIDER_TIMEOUT_SECS` overrides this at runtime.
pub const DEFAULT_PROVIDER_REQUEST_TIMEOUT: Duration = Duration::from_secs(600);

/// Runtime override for [`DEFAULT_PROVIDER_CONNECT_TIMEOUT`], in seconds.
pub const PROVIDER_CONNECT_TIMEOUT_ENV: &str = "SYSKNIFE_PROVIDER_CONNECT_TIMEOUT_SECS";

/// Runtime override for [`DEFAULT_PROVIDER_REQUEST_TIMEOUT`], in seconds.
pub const PROVIDER_REQUEST_TIMEOUT_ENV: &str = "SYSKNIFE_PROVIDER_TIMEOUT_SECS";

/// Parse a seconds value from an env var, falling back to `default` for unset,
/// unparseable or zero values. A zero timeout would mean "no timeout" to
/// reqwest, which is the failure this whole change exists to remove.
fn parse_timeout_seconds(raw: Option<&str>, default: Duration) -> Duration {
    match raw.map(str::trim).and_then(|v| v.parse::<u64>().ok()) {
        Some(secs) if secs > 0 => Duration::from_secs(secs),
        Some(_) => {
            eprintln!(
                "sysknife: ignoring a zero provider timeout; using {}s",
                default.as_secs()
            );
            default
        }
        None if raw.is_some() => {
            eprintln!(
                "sysknife: ignoring an unparseable provider timeout; using {}s",
                default.as_secs()
            );
            default
        }
        None => default,
    }
}

fn provider_timeout(env_key: &str, default: Duration) -> Duration {
    parse_timeout_seconds(std::env::var(env_key).ok().as_deref(), default)
}

/// Build the HTTP client every provider uses, with the configured timeouts.
///
/// One client serves all eight providers: rig-core 0.40 and async-openai 0.43
/// are both built against reqwest 0.13, so the same `reqwest::Client` type is
/// accepted by both.
fn build_provider_http_client(
    connect: Duration,
    request: Duration,
) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .connect_timeout(connect)
        .timeout(request)
        .build()
        .map_err(|e| format!("failed to build the provider HTTP client: {e}"))
}

fn provider_http_client() -> Result<reqwest::Client, String> {
    build_provider_http_client(
        provider_timeout(
            PROVIDER_CONNECT_TIMEOUT_ENV,
            DEFAULT_PROVIDER_CONNECT_TIMEOUT,
        ),
        provider_timeout(
            PROVIDER_REQUEST_TIMEOUT_ENV,
            DEFAULT_PROVIDER_REQUEST_TIMEOUT,
        ),
    )
}

/// The sentence to add before retrying a call the provider rejected because the
/// model named a nonexistent tool.
///
/// Returns `None` for every other error, so an ordinary 502 or timeout still
/// retries the request unchanged — resending is the correct response when the
/// request was never the problem. The classification itself lives on
/// [`ProviderError::is_invalid_tool_call`], because the cassette has to record
/// exactly the failures this corrects — see its doc for why the two sets must
/// be the same one.
fn tool_call_correction(error: &ProviderError, tools: &[ToolDefinition]) -> Option<String> {
    if !error.is_invalid_tool_call() {
        return None;
    }

    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    Some(format!(
        "Your previous response was rejected: it called a tool that does not exist. \
         Call one of these tools by its exact name: {}. \
         Emit a real tool call, not a JSON object describing one, and do not wrap \
         the call in another name. If the plan you had in mind was correct, send \
         the same plan through `propose_plan`.",
        names.join(", ")
    ))
}

/// Maximum byte length accepted for a natural-language intent.
///
/// 2 KB covers any realistic user request. Values larger than this are
/// almost certainly copy-paste accidents or prompt-injection attempts.
/// Enforced before the intent string is forwarded to the LLM provider,
/// so oversized payloads are rejected without incurring API cost.
pub const INTENT_MAX_BYTES: usize = 2048;

/// Default rate limit applied by `from_config`: 20 planning requests per 60-second
/// sliding window. Override at runtime with `SYSKNIFE_MAX_RPM`.
///
/// This prevents a looping script or misconfigured automation from exhausting
/// cloud LLM quota. Interactive users rarely exceed 5 requests per minute;
/// 20 provides generous headroom while still bounding runaway usage.
pub const DEFAULT_MAX_RPM: usize = 20;

/// Maximum output tokens for the summarization endpoint.
///
/// Summarization produces short plain-language text (no tools,
/// no structured output). 512 tokens is ample for a one-paragraph
/// summary of daemon execution output.
pub const SUMMARIZATION_MAX_TOKENS: u32 = 512;

/// Model-name prefixes that signal thinking-mode capability in Ollama.
///
/// Source of truth: Ollama documents which models accept the `think`
/// field on `/api/chat`. Sending `think: true` to a non-thinking model
/// returns HTTP 400 with `"does not support thinking"`. This list
/// therefore must be kept conservative — add a prefix only after
/// verifying the model's tag + Ollama version combination accepts it.
///
/// Current entries, verified live:
///   - `qwen3`    — all Qwen3 variants (0.6b … 30b-a3b)
///   - `qwq`      — Qwen reasoning-focused variant (qwq:32b)
///   - `deepseek-r` — DeepSeek-R1 family
///
/// NOT listed (do not support thinking): `llama3.2`, `gemma3`,
/// `qwen2.5`, `mistral`, `gemma2`.
///
/// An out-of-process override lives in `SYSKNIFE_OLLAMA_THINK`; this
/// auto-detection is only the default.
pub const THINKING_MODEL_PREFIXES: &[&str] = &["qwen3", "qwq", "deepseek-r"];

/// Environment variable that overrides the auto-detected thinking mode.
///
/// Set to `"true"` or `"false"` (case-insensitive). Any other value
/// falls back to auto-detection. Populated by `LacsConfig` from
/// `config.toml`'s `[llm] ollama_think` field.
pub const SYSKNIFE_OLLAMA_THINK_ENV: &str = "SYSKNIFE_OLLAMA_THINK";

/// Decide whether to send `think: true` for a given Ollama model.
///
/// Resolution order (highest priority wins):
///   1. `SYSKNIFE_OLLAMA_THINK` env var, if set to a parseable `true`/`false`.
///   2. Auto-detection against [`THINKING_MODEL_PREFIXES`].
///
/// An unparseable env-var value (neither `"true"` nor `"false"` after
/// trimming and lowercasing) is ignored — we fall back to auto-detection
/// so a typo does not silently break tool use.
///
/// The distinction matters on CPU-only hosts: thinking models on 4 vCPUs
/// emit long reasoning traces that exceed Ollama's request timeout before
/// any tool call lands. Users on CPU should set `ollama_think = false`
/// in `config.toml` for qwen3-class models; this helper respects that.
pub fn resolve_ollama_think(model: &str) -> bool {
    if let Ok(raw) = std::env::var(SYSKNIFE_OLLAMA_THINK_ENV) {
        match raw.trim().to_lowercase().as_str() {
            "true" => return true,
            "false" => return false,
            _ => {
                // Unparseable override — fall through to auto-detection.
                // We intentionally do not log this; startup noise is not
                // worth it and the auto-detected behaviour is safe.
            }
        }
    }
    let model_lower = model.to_lowercase();
    THINKING_MODEL_PREFIXES
        .iter()
        .any(|prefix| model_lower.starts_with(prefix))
}

// ---------------------------------------------------------------------------
// PlanEvent
// ---------------------------------------------------------------------------

/// Progress events emitted by the LLM planning loop.
///
/// Consumers (e.g. the `sysknife` CLI) subscribe via an
/// `tokio::sync::mpsc::UnboundedSender<PlanEvent>` and update a spinner
/// message in real time.  Events are fire-and-forget; a closed channel is
/// silently ignored.
#[derive(Debug, Clone)]
pub enum PlanEvent {
    /// The planner sent the first prompt to the LLM.
    Thinking,
    /// The LLM called a query or state tool by the given name.
    QueryingTool(String),
    /// The LLM called `propose_plan` with a valid proposal.
    ProposingPlan,
}

// ---------------------------------------------------------------------------
// Risk level
// ---------------------------------------------------------------------------

/// Risk classification for a single plan step.
///
/// Determines whether the step requires explicit user approval before execution.
/// Serialises to lowercase strings (`"low"`, `"medium"`, `"high"`) matching the
/// values expected by `parse_proposed_plan` and the system prompt.
/// Ordering is declaration order (`Low < Medium < High`), so risk levels compare
/// directly (`daemon <= approved`, `steps.max()`) without a separate rank table.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PlanRiskLevel {
    Low,
    Medium,
    High,
}

impl PlanRiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Shared by [`PlanStep::approval_required`] and [`AuthorizedStep::approval_required`]:
/// any risk above `Low` requires approval.
fn requires_approval(risk: &PlanRiskLevel) -> bool {
    !matches!(risk, PlanRiskLevel::Low)
}

// ---------------------------------------------------------------------------
// PlanStep
// ---------------------------------------------------------------------------

/// A single action within a plan.
///
/// `approval_required` is a pure function of `risk_level`: `Low` → false,
/// `Medium`/`High` → true. It is not stored separately to prevent the class of
/// bugs where the stored value disagrees with the risk level.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlanStep {
    action_name: ActionName,
    summary: String,
    risk_level: PlanRiskLevel,
    params: serde_json::Value,
}

impl PlanStep {
    /// Construct a step. Returns an error if `summary` is empty.
    ///
    /// `action_name` is an [`ActionName`] which guarantees membership in
    /// the approved action catalogue at construction time.
    pub fn new(
        action_name: ActionName,
        summary: String,
        risk_level: PlanRiskLevel,
        params: serde_json::Value,
    ) -> Result<Self, PlanValidationError> {
        if summary.is_empty() {
            return Err(PlanValidationError(
                "PlanStep summary must not be empty".into(),
            ));
        }
        Ok(Self {
            action_name,
            summary,
            risk_level,
            params,
        })
    }

    pub fn action_name(&self) -> &str {
        self.action_name.as_str()
    }

    pub fn summary(&self) -> &str {
        &self.summary
    }

    /// The LLM's *proposed* risk for this step. NOT authoritative — it must never
    /// drive an approval decision. Convert the plan with [`Plan::into_authorized`]
    /// and gate on [`AuthorizedStep::risk_level`], which reflects the daemon's
    /// `ActionSpec` (the single source of truth). This accessor exists only for
    /// display of the raw proposal and for the proposed-vs-authoritative
    /// mismatch warning.
    pub fn proposed_risk_level(&self) -> &PlanRiskLevel {
        &self.risk_level
    }

    /// Derived from the *proposed* risk level: `true` for Medium and High,
    /// `false` for Low. For gating, prefer [`AuthorizedStep::approval_required`].
    pub fn approval_required(&self) -> bool {
        requires_approval(&self.risk_level)
    }

    pub fn params(&self) -> &serde_json::Value {
        &self.params
    }
}

// ---------------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------------

/// A complete, validated plan returned by `LlmPlanner::plan_intent`.
///
/// Guaranteed to have at least one step. Constructed only through
/// `parse_proposed_plan`, which validates all fields before calling `Plan::new`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Plan {
    intent: String,
    summary: String,
    explanation: String,
    steps: Vec<PlanStep>,
    /// Preference changes the model asked for, unwritten. Not serialised: the
    /// MCP path has no operator to confirm them, so they never leave the
    /// process there (see [`crate::prefs::PendingPrefChange`]).
    #[serde(skip)]
    pref_changes: Vec<crate::prefs::PendingPrefChange>,
}

impl Plan {
    /// Construct a plan. Returns an error if `steps` is empty or any string
    /// field is empty.
    pub fn new(
        intent: String,
        summary: String,
        explanation: String,
        steps: Vec<PlanStep>,
    ) -> Result<Self, PlanValidationError> {
        if intent.is_empty() {
            return Err(PlanValidationError("Plan intent must not be empty".into()));
        }
        if summary.is_empty() {
            return Err(PlanValidationError("Plan summary must not be empty".into()));
        }
        if explanation.is_empty() {
            return Err(PlanValidationError(
                "Plan explanation must not be empty".into(),
            ));
        }
        if steps.is_empty() {
            return Err(PlanValidationError(
                "Plan must have at least one step".into(),
            ));
        }
        Ok(Self {
            intent,
            summary,
            explanation,
            steps,
            pref_changes: Vec::new(),
        })
    }

    /// Attach the preference changes the model asked for while planning.
    #[must_use]
    pub fn with_pref_changes(mut self, changes: Vec<crate::prefs::PendingPrefChange>) -> Self {
        self.pref_changes = changes;
        self
    }

    /// Preference changes awaiting the operator's confirmation.
    pub fn pref_changes(&self) -> &[crate::prefs::PendingPrefChange] {
        &self.pref_changes
    }

    pub fn intent(&self) -> &str {
        &self.intent
    }

    pub fn summary(&self) -> &str {
        &self.summary
    }

    pub fn explanation(&self) -> &str {
        &self.explanation
    }

    pub fn steps(&self) -> &[PlanStep] {
        &self.steps
    }

    /// Consume this plan and replace every step's risk with the authoritative
    /// value from `risk_for` (keyed by action name), yielding an
    /// [`AuthorizedPlan`].
    ///
    /// The CLI supplies the daemon's `ActionSpec`-derived risk (the single source
    /// of truth) so both the plan the operator sees and the auto-approval gate
    /// reflect authoritative risk rather than a model guess. Brain stays agnostic
    /// to the daemon's action catalogue: the caller supplies the mapping. This is
    /// the only substituting constructor of `AuthorizedPlan`, so the gate can
    /// never be handed un-substituted (LLM-proposed) risk.
    #[must_use]
    pub fn into_authorized(mut self, risk_for: impl Fn(&str) -> PlanRiskLevel) -> AuthorizedPlan {
        for step in &mut self.steps {
            step.risk_level = risk_for(step.action_name.as_str());
        }
        AuthorizedPlan { plan: self }
    }

    /// Wrap this plan as authoritative *without* substituting risk.
    ///
    /// **Test-only.** `AuthorizedPlan` exists to make it structurally
    /// impossible to feed the approval gate the LLM's self-reported risk, and
    /// this function is the one hole in that guarantee. It was a plain `pub fn`
    /// whose contract lived only in a doc comment, so any crate — including a
    /// future refactor of the MCP planning path reaching for something simpler
    /// than the per-step daemon preview — could construct an `AuthorizedPlan`
    /// from unvalidated risk and still compile.
    ///
    /// Gating it behind `test-support` makes that a compile error outside
    /// tests. Production paths must use [`Plan::into_authorized`], which forces
    /// the caller to supply the substitution function.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn assume_authorized(self) -> AuthorizedPlan {
        AuthorizedPlan { plan: self }
    }
}

// ---------------------------------------------------------------------------
// AuthorizedPlan / AuthorizedStep
// ---------------------------------------------------------------------------

/// A plan whose per-step risk levels are the daemon's authoritative
/// `ActionSpec`-derived risk, not the LLM's proposal.
///
/// This is the only type whose steps expose [`AuthorizedStep::risk_level`] for
/// gating. A raw [`Plan`] exposes only [`PlanStep::proposed_risk_level`], so it
/// is impossible to feed the approval gate an un-substituted (proposed) risk by
/// accident. Construct via [`Plan::into_authorized`] (substitutes) or, where the
/// risks are already authoritative, `Plan::assume_authorized` — which is
/// gated behind the `test-support` feature and so is not part of the public
/// API this documentation describes (hence the plain reference, not a link).
pub struct AuthorizedPlan {
    plan: Plan,
}

impl AuthorizedPlan {
    pub fn intent(&self) -> &str {
        self.plan.intent()
    }

    pub fn summary(&self) -> &str {
        self.plan.summary()
    }

    pub fn explanation(&self) -> &str {
        self.plan.explanation()
    }

    /// The plan's steps, each exposing its authoritative risk.
    pub fn steps(&self) -> impl ExactSizeIterator<Item = AuthorizedStep<'_>> {
        self.plan.steps.iter().map(AuthorizedStep)
    }

    /// Preference changes awaiting the operator's confirmation.
    pub fn pref_changes(&self) -> &[crate::prefs::PendingPrefChange] {
        self.plan.pref_changes()
    }

    /// Highest authoritative risk across all steps (`None` only if empty, which
    /// [`Plan::new`] forbids). Relies on `PlanRiskLevel: Ord`.
    pub fn highest_risk(&self) -> Option<&PlanRiskLevel> {
        self.plan.steps.iter().map(|s| &s.risk_level).max()
    }
}

/// A view over a single [`PlanStep`] whose risk is known to be authoritative.
/// Obtainable only from [`AuthorizedPlan::steps`].
#[derive(Clone, Copy)]
pub struct AuthorizedStep<'a>(&'a PlanStep);

impl<'a> AuthorizedStep<'a> {
    pub fn action_name(&self) -> &'a str {
        self.0.action_name.as_str()
    }

    pub fn summary(&self) -> &'a str {
        &self.0.summary
    }

    pub fn params(&self) -> &'a serde_json::Value {
        &self.0.params
    }

    /// The authoritative (`ActionSpec`-derived) risk for this step.
    pub fn risk_level(&self) -> &'a PlanRiskLevel {
        &self.0.risk_level
    }

    /// Derived from the authoritative risk: `true` for Medium and High.
    pub fn approval_required(&self) -> bool {
        requires_approval(&self.0.risk_level)
    }
}

// ---------------------------------------------------------------------------
// PlanValidationError
// ---------------------------------------------------------------------------

/// Returned when `Plan::new` or `PlanStep::new` receives invalid arguments.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct PlanValidationError(pub String);

// ---------------------------------------------------------------------------
// PlanningError
// ---------------------------------------------------------------------------

#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PlanningError {
    #[error("intent must not be empty")]
    EmptyIntent,

    #[error(
        "intent exceeds maximum length of {max} bytes (got {len}); \
         shorten the request or split it into multiple commands"
    )]
    IntentTooLong { len: usize, max: usize },

    #[error(
        "intent contains sensitive data (API keys, passwords, or tokens \
         must not be forwarded to LLM providers)"
    )]
    IntentContainsSensitiveData,

    #[error(
        "rate limit exceeded; too many planning requests in the last 60 seconds \
         (retry after {retry_after_secs}s)"
    )]
    RateLimitExceeded { retry_after_secs: u64 },

    #[error("state unavailable: {0}")]
    StateUnavailable(String),

    #[error("planner did not propose a plan within the allowed turns")]
    PlannerStuck,

    #[error("planner ended without proposing a plan")]
    NoPlanProposed,

    /// The model declined: no valid action can satisfy the request.
    ///
    /// Deliberately distinct from [`PlannerStuck`](Self::PlannerStuck) and
    /// [`NoPlanProposed`](Self::NoPlanProposed). Those mean the planner failed;
    /// this means it succeeded and the answer is no. Before the `refuse` tool
    /// existed the two were indistinguishable, so an impossible request either
    /// crashed as PlannerStuck or came back as an adjacent action the user never
    /// asked for (#179).
    ///
    /// It is an `Err` because the caller has no plan to execute, not because
    /// anything went wrong — callers are expected to match it and render the
    /// reason, never to print it as an internal failure.
    #[error("{reason}")]
    Refused {
        reason: String,
        suggestion: Option<String>,
    },

    /// Carries the provider failure structurally.
    ///
    /// This used to be a `String` built from `ProviderError::to_string()`,
    /// which threw away a classification the provider layer had already made.
    /// Callers that needed it back — the shell's error mapper — recovered it by
    /// searching the rendered message for `"429"` and `"http"`, so an edit to a
    /// `#[error(...)]` format string in `provider.rs` could silently reclassify
    /// a rate limit as a parse error.
    #[error("provider error: {0}")]
    Provider(#[from] ProviderError),

    #[error("invalid plan output: {0}")]
    InvalidPlanOutput(String),
}

impl From<PlanValidationError> for PlanningError {
    fn from(e: PlanValidationError) -> Self {
        Self::InvalidPlanOutput(e.0)
    }
}

// ---------------------------------------------------------------------------
// LlmPlanner
// ---------------------------------------------------------------------------

/// Drives the LLM planning loop.
///
/// Tool definitions and the system prompt are both rebuilt per `plan_intent()`
/// call, from the same state: current user preferences and, when set, a
/// distro-specific action family hint.
///
/// The tools used to be snapshotted in [`LlmPlanner::new`]. That was safe only
/// while the schema was distro-agnostic — [`with_distro`] runs *after* `new`, so
/// a construction-time snapshot could not reflect the hint, and the Debian
/// `propose_plan` schema went out offering every Fedora action.
///
/// [`with_distro`]: LlmPlanner::with_distro
pub struct LlmPlanner {
    provider: Box<dyn LlmProvider>,
    state_client: Box<dyn StateClient>,
    max_turns: usize,
    audit_log: Option<SafetyAuditLog>,
    prefs_path: Option<std::path::PathBuf>,
    progress_tx: Option<tokio::sync::mpsc::UnboundedSender<PlanEvent>>,
    rate_limiter: Option<std::sync::Arc<crate::rate_limit::RateLimiter>>,
    distro_hint: Option<DistroHint>,
}

/// Build a provider around the planner's HTTP client.
///
/// Every arm must pass `http` through, so the connect/request timeouts apply
/// to the provider that actually gets used (#674).
fn build_provider(
    provider_config: ProviderConfig,
    http: reqwest::Client,
) -> Result<Box<dyn LlmProvider>, String> {
    let provider: Box<dyn LlmProvider> = match provider_config {
        ProviderConfig::Anthropic {
            api_key,
            model,
            base_url,
        } => {
            let client = rig::providers::anthropic::Client::builder()
                .api_key(api_key)
                .base_url(base_url)
                .http_client(http.clone())
                .build()
                .map_err(|e| format!("failed to initialize anthropic provider: {e}"))?;
            // Every turn resends the tools and the system prompt, and Anthropic
            // caches only up to a `cache_control` marker. This marks the last
            // tool, the system prompt and the newest message.
            let completion_model = client.completion_model(&model).with_prompt_caching();
            Box::new(RigCompletionAdapter::new(completion_model))
        }
        ProviderConfig::Ollama { base_url, model } => {
            let client = rig::providers::ollama::Client::builder()
                .api_key(rig::client::Nothing)
                .base_url(base_url)
                .http_client(http.clone())
                .build()
                .map_err(|e| format!("failed to initialize ollama provider: {e}"))?;
            let completion_model = client.completion_model(&model);
            // See `OLLAMA_NUM_PREDICT` and `THINKING_MODEL_PREFIXES`
            // at the top of this module for the rationale behind each
            // key sent through `additional_params`.
            let think = resolve_ollama_think(&model);
            let mut params = serde_json::json!({ "num_predict": OLLAMA_NUM_PREDICT });
            if think {
                params["think"] = serde_json::Value::Bool(true);
            }
            Box::new(RigCompletionAdapter::new(completion_model).with_additional_params(params))
        }
        ProviderConfig::OpenAI { api_key, model } => {
            // Use async-openai directly with the Chat Completions API.
            // rig's OpenAI backend defaults to the Responses API, which:
            //   - emits reasoning-only items on some model variants → parse errors
            //   - places the system prompt in a user message (rig issue #1599)
            // async-openai targets /v1/chat/completions, has none of these issues.
            Box::new(AsyncOpenAiAdapter::with_http_client(
                api_key,
                model,
                http.clone(),
            ))
        }
        ProviderConfig::Gemini { api_key, model } => {
            let client = rig::providers::gemini::Client::builder()
                .api_key(api_key)
                .http_client(http.clone())
                .build()
                .map_err(|e| format!("failed to initialize gemini provider: {e}"))?;
            let completion_model = client.completion_model(&model);
            Box::new(RigCompletionAdapter::new(completion_model))
        }
        ProviderConfig::Groq { api_key, model } => {
            let client = rig::providers::groq::Client::builder()
                .api_key(api_key)
                .http_client(http.clone())
                .build()
                .map_err(|e| format!("failed to initialize groq provider: {e}"))?;
            let completion_model = client.completion_model(&model);
            Box::new(RigCompletionAdapter::new(completion_model))
        }
        ProviderConfig::DeepSeek { api_key, model } => {
            let client = rig::providers::deepseek::Client::builder()
                .api_key(api_key)
                .http_client(http.clone())
                .build()
                .map_err(|e| format!("failed to initialize deepseek provider: {e}"))?;
            let completion_model = client.completion_model(&model);
            Box::new(RigCompletionAdapter::new(completion_model))
        }
        ProviderConfig::Mistral { api_key, model } => {
            let client = rig::providers::mistral::Client::builder()
                .api_key(api_key)
                .http_client(http.clone())
                .build()
                .map_err(|e| format!("failed to initialize mistral provider: {e}"))?;
            let completion_model = client.completion_model(&model);
            Box::new(RigCompletionAdapter::new(completion_model))
        }
        ProviderConfig::XAI { api_key, model } => {
            let client = rig::providers::xai::Client::builder()
                .api_key(api_key)
                .http_client(http.clone())
                .build()
                .map_err(|e| format!("failed to initialize xai provider: {e}"))?;
            let completion_model = client.completion_model(&model);
            Box::new(RigCompletionAdapter::new(completion_model))
        }
    };
    Ok(provider)
}

impl LlmPlanner {
    /// Construct a planner directly.
    ///
    /// # Panics
    /// Panics if `max_turns` is zero.
    pub fn new(
        provider: Box<dyn LlmProvider>,
        state_client: Box<dyn StateClient>,
        max_turns: usize,
    ) -> Self {
        assert!(max_turns >= 1, "max_turns must be at least 1");
        Self {
            provider,
            state_client,
            max_turns,
            audit_log: None,
            prefs_path: None,
            progress_tx: None,
            rate_limiter: None,
            distro_hint: None,
        }
    }

    /// Attach an optional [`SafetyAuditLog`] for persistent logging of
    /// safety fence activations. When set, every `propose_plan` rejection
    /// is appended to the log file in addition to being printed to stderr.
    pub fn with_audit_log(mut self, log: SafetyAuditLog) -> Self {
        self.audit_log = Some(log);
        self
    }

    /// Set the path to the user preferences file.
    ///
    /// When set, preferences are read at the start of each `plan_intent()`
    /// call and injected into the system prompt. The `remember` and `forget`
    /// tools write to this file.
    pub fn with_prefs_path(mut self, path: std::path::PathBuf) -> Self {
        self.prefs_path = Some(path);
        self
    }

    /// Attach a progress channel for real-time planning feedback.
    ///
    /// The planner emits [`PlanEvent`]s on `tx` as it progresses through the
    /// tool-use loop. The sender is owned by this `LlmPlanner` and closes
    /// when the planner itself is dropped. Drop the planner explicitly after
    /// `plan_intent` returns if you need the receiver to drain before proceeding.
    pub fn with_progress(mut self, tx: tokio::sync::mpsc::UnboundedSender<PlanEvent>) -> Self {
        self.progress_tx = Some(tx);
        self
    }

    /// Attach a [`RateLimiter`] to cap LLM requests per 60-second window.
    ///
    /// When set, `plan_intent` and `summarize` call
    /// [`check_and_consume_async`] before forwarding the request to the LLM
    /// provider. If the window is full, they return
    /// [`PlanningError::RateLimitExceeded`] with the number of seconds until
    /// a slot opens.
    ///
    /// [`check_and_consume_async`]: crate::rate_limit::RateLimiter::check_and_consume_async
    ///
    /// [`RateLimiter`]: crate::rate_limit::RateLimiter
    pub fn with_rate_limiter(mut self, rl: crate::rate_limit::RateLimiter) -> Self {
        self.rate_limiter = Some(std::sync::Arc::new(rl));
        self
    }

    /// The tools offered for one planning call: the query tools, the preference
    /// tools, and a `propose_plan` schema scoped to the detected distro family.
    ///
    /// Built per call, not cached, because [`Self::with_distro`] can only run
    /// after [`Self::new`] — see the type-level note on `LlmPlanner`.
    fn tool_defs(&self) -> Vec<ToolDefinition> {
        let mut t = vec![get_state_tool_def()];
        t.extend(query_tools_for_distro(self.distro_hint.as_ref()));
        t.push(crate::planning_tools::preferences::remember_tool_def());
        t.push(crate::planning_tools::preferences::forget_tool_def());
        t.push(propose_plan_tool_def(self.distro_hint.as_ref()));
        t.push(crate::planning_tools::refuse::refuse_tool_def());
        t
    }

    /// Attach a [`DistroHint`] to guide action-family selection in the prompt.
    ///
    /// When set, the system prompt gains a **Detected distro** section that
    /// names which action families are available on the running distro and
    /// which are not.  This tells the model to choose `AptInstall` on Ubuntu
    /// and `AddLayeredPackage` on Fedora without requiring a planning-time
    /// query tool call.
    ///
    /// When `None` (the default), the prompt falls back to the existing
    /// distro-agnostic text so all existing tests and no-distro deployments
    /// continue to work unchanged.
    pub fn with_distro(mut self, distro: DistroHint) -> Self {
        self.distro_hint = Some(distro);
        self
    }

    /// Shared prelude for the `remember`/`forget` tool-call handlers: extract
    /// the `fact` string and run the checks common to both — non-empty, then a
    /// caller-supplied extra check (`remember` rejects sensitive data; `forget`
    /// has none), then confirm preference storage is configured. Returns
    /// `Err((message, is_error))` in the same shape both callers push into a
    /// `ToolResultBlock` on failure, so only the differing async operation and
    /// its success/failure formatting stay in each match arm.
    fn prepare_pref_op<'a>(
        &self,
        input: &'a serde_json::Value,
        extra_check: impl FnOnce(&str) -> Option<String>,
    ) -> Result<(&'a str, std::path::PathBuf), (String, bool)> {
        let fact = input.get("fact").and_then(|v| v.as_str()).unwrap_or("");
        if fact.is_empty() {
            return Err((
                "Error: 'fact' parameter must not be empty.".to_string(),
                true,
            ));
        }
        if let Some(msg) = extra_check(fact) {
            return Err((msg, true));
        }
        match self.prefs_path.clone() {
            Some(p) => Ok((fact, p)),
            None => Err((
                "Error: preference storage is not configured.".to_string(),
                true,
            )),
        }
    }

    /// Send a [`PlanEvent`] to the progress channel, if one is attached.
    ///
    /// A closed or absent channel is silently ignored — progress events are
    /// advisory and must never affect planning behaviour.
    fn emit(&self, event: PlanEvent) {
        if let Some(ref tx) = self.progress_tx {
            let _ = tx.send(event);
        }
    }

    /// Construct a planner from a [`BrainConfig`].
    ///
    /// Uses Rig provider clients for all backends. Returns an error if the
    /// HTTP client cannot be initialised (rare; only fails if the TLS
    /// subsystem is unavailable).
    ///
    /// Safety-fence rejection logging is enabled by default and writes to
    /// [`SafetyAuditLog::default_path`]. Use [`Self::new`] for a planner
    /// without runtime defaults.
    ///
    /// Rate limiting is **enabled by default** at [`DEFAULT_MAX_RPM`] requests
    /// per minute. Override with the `SYSKNIFE_MAX_RPM` environment variable.
    /// Call `with_rate_limiter` after this to replace the default limiter, or
    /// use `new` directly to build a planner without any rate limiting.
    pub fn from_config(
        config: BrainConfig,
        state_client: Box<dyn StateClient>,
    ) -> Result<Self, String> {
        // Read before the match below consumes `config.provider`. This names the
        // cassette surface, so a recording made against one model can never be
        // replayed as evidence about another.
        let surface = format!("{}/{}", config.provider_name(), config.model_name());
        let cassette = crate::cassette::from_env()?;
        // One client for every provider below, so a stalled endpoint fails the
        // turn instead of hanging it (#674).
        let http = provider_http_client()?;

        let provider = build_provider(config.provider, http)?;
        let replaying = matches!(
            cassette.as_ref().map(crate::cassette::Cassette::mode),
            Some(crate::cassette::CassetteMode::Replay)
        );
        let provider: Box<dyn LlmProvider> = match cassette {
            Some(cassette) => Box::new(crate::cassette::CassetteProvider::new(
                provider, cassette, surface,
            )),
            None => provider,
        };

        let mut planner = Self::new(provider, state_client, config.max_turns)
            .with_audit_log(SafetyAuditLog::new(SafetyAuditLog::default_path()));
        // `from_config` is the production construction path used by the CLI,
        // MCP server, and shell. Attach the default safety log here so every
        // runtime planner records fence rejections; direct `new` remains
        // opt-in for callers such as tests and embedded consumers.
        planner.prefs_path = Some(sysknife_core::config::prefs_path());
        if replaying {
            // No rate limiter under replay. It exists to bound spend and load on a
            // provider, and a replay reaches neither: every answer comes off disk.
            // Leaving it installed would throttle a 50-story suite at story 20 on
            // the strength of requests that were never sent.
            return Ok(planner);
        }

        // Wire the default rate limiter. `SYSKNIFE_MAX_RPM` overrides at runtime.
        // The timestamp file lives next to the audit log in $XDG_DATA_HOME/sysknife/.
        let rate_log_path = {
            let xdg = std::env::var("XDG_DATA_HOME").unwrap_or_default();
            let base = if xdg.is_empty() {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
                std::path::PathBuf::from(home).join(".local/share")
            } else {
                std::path::PathBuf::from(xdg)
            };
            base.join("sysknife").join("rate-limit.log")
        };
        planner.rate_limiter = Some(std::sync::Arc::new(crate::rate_limit::RateLimiter::new(
            rate_log_path,
            DEFAULT_MAX_RPM,
        )));
        Ok(planner)
    }

    /// Expose the current system state from the underlying `StateClient`.
    ///
    /// Used by the Tauri commands layer to populate system-context fields in
    /// `PlanResponse` without requiring a second network call.
    pub fn curated_state(&self) -> Result<crate::state_client::CuratedState, PlanningError> {
        self.state_client.curated_state()
    }

    /// Length, sensitive-data, and rate-limit checks shared by every entry point
    /// that forwards free text to the LLM provider. `plan_intent` and
    /// `summarize` used to repeat this three-step gate independently; keeping it
    /// in one place means a future change to the sequence (e.g. an added scan)
    /// can't be made at one call site and forgotten at the other.
    async fn admit_request(&self, text: &str) -> Result<(), PlanningError> {
        if text.len() > INTENT_MAX_BYTES {
            return Err(PlanningError::IntentTooLong {
                len: text.len(),
                max: INTENT_MAX_BYTES,
            });
        }
        if crate::prefs::contains_sensitive(text) {
            return Err(PlanningError::IntentContainsSensitiveData);
        }
        if let Some(ref rl) = self.rate_limiter {
            if let Err(retry_after_secs) = std::sync::Arc::clone(rl).check_and_consume_async().await
            {
                return Err(PlanningError::RateLimitExceeded { retry_after_secs });
            }
        }
        Ok(())
    }

    /// Generate a plain-language summary of a short prompt, bypassing the
    /// tool-use loop. Used for post-execution review.
    ///
    /// Returns the raw text content from the LLM. No tools are provided, so
    /// the LLM is constrained to text-only output.
    pub async fn summarize(&self, prompt: &str) -> Result<String, PlanningError> {
        self.admit_request(prompt).await?;

        let messages = vec![Message::user_text(prompt)];
        let completion = self
            .provider
            .complete(
                "You are a concise technical writer. Respond with a short plain-language summary. Do not use markdown formatting.",
                &messages,
                &[], // no tools
                SUMMARIZATION_MAX_TOKENS,
            )
            .await
            .map_err(PlanningError::from)?;

        // Extract text from the completion
        let text = completion
            .content
            .iter()
            .filter_map(|b| {
                if let ContentBlock::Text { text } = b {
                    Some(text.as_str())
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
            .join("\n");

        if text.is_empty() {
            Err(PlanningError::NoPlanProposed)
        } else {
            Ok(text)
        }
    }

    /// One turn's provider call, re-attempted on failures that could plausibly
    /// succeed a moment later.
    ///
    /// The turn loop already retries the *model's* mistakes; a provider-level
    /// failure used to end planning outright, so one 502 or one truncated payload
    /// wasted an entire intent with most of the turn budget unused.
    /// [`ProviderError::is_retryable`] draws the line — notably `Auth` and
    /// `CassetteMiss` are attempted exactly once, because neither can change its
    /// answer.
    ///
    /// Retries consume a rate-limiter token like any other request, rather than
    /// slipping around the limiter: a retry storm during a provider outage is
    /// precisely the traffic the limiter exists to cap. If the limiter declines,
    /// the retry is abandoned and the original provider error is returned — the
    /// operator needs to see what actually failed, not a rate-limit error that
    /// only describes our own reaction to it.
    async fn complete_with_retry(
        &self,
        system: &str,
        messages: &[Message],
        tools: &[ToolDefinition],
    ) -> Result<Completion, ProviderError> {
        let mut attempt: u32 = 0;
        // Owned, because a retry may need to say something the first attempt did
        // not. See `tool_call_correction` below.
        let mut messages: Vec<Message> = messages.to_vec();
        loop {
            let error = match self
                .provider
                .complete(system, &messages, tools, PLANNING_MAX_TOKENS)
                .await
            {
                Ok(completion) => return Ok(completion),
                Err(e) => e,
            };

            if !error.is_retryable() || attempt >= PROVIDER_RETRY_LIMIT {
                return Err(error);
            }

            // Some failures are the model's output being malformed rather than
            // our request being wrong, and for those a plain retry is not a
            // retry at all: the request is byte-identical, so the model
            // reproduces the same malformed answer. Observed live on Groq, three
            // attempts in a row naming a tool called `json` whose arguments were
            // a perfectly good plan — the three `failed_generation` payloads
            // differed only in prose wording. Changing the input is the whole
            // point, so say what went wrong before asking again.
            if let Some(correction) = tool_call_correction(&error, tools) {
                messages.push(Message::user_text(correction));
            }

            if let Some(ref rl) = self.rate_limiter {
                if std::sync::Arc::clone(rl)
                    .check_and_consume_async()
                    .await
                    .is_err()
                {
                    return Err(error);
                }
            }

            // Exponential, and longer when the provider has explicitly asked us
            // to slow down: retrying a 429 on the same schedule as a 502 is how a
            // rate limit becomes a rate-limit loop.
            let base = if matches!(
                error,
                ProviderError::RateLimit(_) | ProviderError::Http { status: 429, .. }
            ) {
                PROVIDER_RETRY_RATE_LIMIT_BACKOFF
            } else {
                PROVIDER_RETRY_BACKOFF
            };
            let backoff = base * 2_u32.pow(attempt);
            eprintln!(
                "[sysknife-brain] provider call failed ({error}); \
                 retrying in {:.1}s (attempt {}/{})",
                backoff.as_secs_f32(),
                attempt + 1,
                PROVIDER_RETRY_LIMIT,
            );
            tokio::time::sleep(backoff).await;
            attempt += 1;
        }
    }

    /// Run the planning loop for the given natural-language intent.
    ///
    /// Returns `Err(EmptyIntent)` immediately if the intent is blank.
    /// Returns `Err(PlannerStuck)` if `max_turns` elapse without a plan.
    /// Returns `Err(NoPlanProposed)` if the LLM ends the turn without a plan.
    pub async fn plan_intent(&self, intent: &str) -> Result<Plan, PlanningError> {
        self.plan_intent_with_context(intent, None).await
    }

    /// Run a separate planning request with follow-up context in addition to
    /// the original intent.
    ///
    /// This is used when a caller validates a proposed plan against an
    /// authoritative executor and needs the model to correct that plan. It is
    /// a distinct request, so it passes the same input checks and consumes its
    /// own rate-limit token. Including the follow-up in the request content
    /// also gives record/replay cassettes a distinct key for the correction.
    pub async fn plan_intent_with_feedback(
        &self,
        intent: &str,
        feedback: &str,
    ) -> Result<Plan, PlanningError> {
        self.plan_intent_with_context(intent, Some(feedback)).await
    }

    async fn plan_intent_with_context(
        &self,
        intent: &str,
        feedback: Option<&str>,
    ) -> Result<Plan, PlanningError> {
        let intent = intent.trim();
        if intent.is_empty() {
            return Err(PlanningError::EmptyIntent);
        }
        let admission_text = match feedback {
            Some(feedback) => format!("{intent}\n\n{feedback}"),
            None => intent.to_owned(),
        };
        self.admit_request(&admission_text).await?;

        let mut messages: Vec<Message> = vec![Message::user_text(admission_text)];

        // Rebuild the system prompt with current preferences and distro hint
        // on each call so that preferences saved during a prior `plan_intent`
        // are visible, and the distro routing section reflects the hint.
        let effective_prompt = {
            let prefs_content = match self.prefs_path.clone() {
                Some(p) => match crate::prefs::read_prefs_async(p.clone()).await {
                    Ok(content) => content,
                    Err(e) => {
                        eprintln!(
                            "[sysknife-brain] failed to read preferences from {}: {e}",
                            p.display()
                        );
                        None
                    }
                },
                None => None,
            };
            build_system_prompt(prefs_content.as_deref(), self.distro_hint.as_ref())
        };
        // Same lifetime as the prompt: one build per plan, reused across turns.
        let tools = self.tool_defs();

        // `remember`/`forget` calls, returned with the plan and written by
        // nobody here. A refused or failed plan drops them.
        let mut pref_changes = Vec::new();

        for turn in 0..self.max_turns {
            self.emit(PlanEvent::Thinking);
            let completion = self
                .complete_with_retry(&effective_prompt, &messages, &tools)
                .await
                .map_err(PlanningError::from)?;

            messages.push(Message {
                role: Role::Assistant,
                content: completion.content.clone(),
            });

            match completion.stop_reason {
                StopReason::MaxTokens => {
                    return Err(PlanningError::NoPlanProposed);
                }
                StopReason::EndTurn => {
                    // Some providers (e.g. Gemini via rig) may output the plan
                    // as a plain-text JSON block instead of calling propose_plan.
                    // Inject a correction and let the model retry — but only if
                    // we have turns remaining.
                    let has_text = completion
                        .content
                        .iter()
                        .any(|b| matches!(b, ContentBlock::Text { .. }));
                    if has_text && turn + 1 < self.max_turns {
                        messages.push(Message::user_text(
                            "You must call the `propose_plan` tool. \
                             Do not output JSON or text directly — \
                             your response must be a tool call to `propose_plan`.",
                        ));
                        continue;
                    }
                    if has_text {
                        eprintln!(
                            "[sysknife-brain] LLM returned text instead of propose_plan on \
                             the final turn (turn {}/{max}); discarding output.",
                            turn + 1,
                            max = self.max_turns
                        );
                    }
                    return Err(PlanningError::NoPlanProposed);
                }
                StopReason::ToolUse => {
                    let tool_calls: Vec<_> = completion
                        .content
                        .iter()
                        .filter_map(|b| {
                            if let ContentBlock::ToolUse {
                                id,
                                call_id,
                                name,
                                input,
                            } = b
                            {
                                Some((id.clone(), call_id.clone(), name.clone(), input.clone()))
                            } else {
                                None
                            }
                        })
                        .collect();

                    if tool_calls.is_empty() {
                        return Err(PlanningError::NoPlanProposed);
                    }

                    let mut tool_results: Vec<ToolResultBlock> =
                        Vec::with_capacity(tool_calls.len());
                    let mut proposed_plan = None;
                    let mut current_user: Option<Result<String, String>> = None;

                    for (id, call_id, name, input) in &tool_calls {
                        // A valid plan ends the model turn. Continue only for
                        // same-turn preference calls so they travel with the
                        // plan; ignore any other calls that followed it.
                        if proposed_plan.is_some()
                            && !matches!(name.as_str(), "remember" | "forget")
                        {
                            continue;
                        }

                        // Emit a progress event before dispatching each tool.
                        self.emit(progress_event(name, &tools));

                        match name.as_str() {
                            "get_system_state" => {
                                let state = self.state_client.curated_state()?;
                                // Propagate serialisation errors: feeding `{}` to the LLM
                                // would cause it to plan against phantom data. In practice
                                // CuratedState is always serialisable (only String/Vec<String>
                                // fields), but this guards against future type changes.
                                let state_json = serde_json::to_string(&state).map_err(|e| {
                                    PlanningError::StateUnavailable(format!(
                                        "failed to serialize system state: {e}"
                                    ))
                                })?;
                                tool_results.push(
                                    sanitize_tool_output("get_system_state", &state_json)
                                        .into_tool_result(id.clone(), call_id.clone()),
                                );
                            }
                            "propose_plan" => {
                                // Parse and validate before accepting the plan.
                                // If validation fails, log the rejection (safety fence
                                // activations are security-relevant events) and feed the
                                // error back as a tool result so the LLM can self-correct
                                // within the remaining turns. Symmetric with the
                                // unknown-tool retry path below.
                                match parse_proposed_plan(intent, input) {
                                    Ok(plan) => proposed_plan = Some(plan),
                                    Err(e) => {
                                        let reason = e.to_string();
                                        let raw_plan = input.to_string();
                                        eprintln!(
                                            "{}",
                                            rejected_plan_notice(
                                                &reason,
                                                &raw_plan,
                                                turn + 1,
                                                self.max_turns
                                            )
                                        );
                                        if let Some(audit) = self.audit_log.clone() {
                                            audit
                                                .log_rejection_async(
                                                    intent.to_string(),
                                                    reason.clone(),
                                                    raw_plan.clone(),
                                                )
                                                .await;
                                        }
                                        tool_results.push(ToolResultBlock {
                                            tool_use_id: id.clone(),
                                            call_id: call_id.clone(),
                                            content: format!(
                                                "Plan rejected: {reason}. \
                                                 Correct the plan and call propose_plan again."
                                            ),
                                            is_error: true,
                                        });
                                    }
                                }
                            }
                            "refuse" => {
                                // A terminal state, like a valid propose_plan:
                                // the model has answered, and the answer is no.
                                match crate::planning_tools::refuse::parse_refusal(input) {
                                    Ok(refusal) => {
                                        return Err(PlanningError::Refused {
                                            reason: refusal.reason,
                                            suggestion: refusal.suggestion,
                                        });
                                    }
                                    Err(reason) => {
                                        // A refusal with no reason is the give-up
                                        // case in disguise. Feed it back and let
                                        // the model try again, exactly as a
                                        // malformed propose_plan does — accepting
                                        // it would reopen the hole `refuse` closes.
                                        eprintln!(
                                            "[SYSKNIFE SAFETY] refuse rejected (turn {}/{max}): \
                                             {reason}",
                                            turn + 1,
                                            max = self.max_turns
                                        );
                                        // audit.rs promises a record of ALL fence
                                        // activations. This path printed and did not
                                        // record, so a reviewer treating
                                        // safety-audit.jsonl as complete silently
                                        // missed every reasonless refusal.
                                        if let Some(audit) = self.audit_log.clone() {
                                            audit
                                                .log_rejection_async(
                                                    intent.to_string(),
                                                    reason.clone(),
                                                    input.to_string(),
                                                )
                                                .await;
                                        }
                                        tool_results.push(ToolResultBlock {
                                            tool_use_id: id.clone(),
                                            call_id: call_id.clone(),
                                            content: format!(
                                                "Refusal rejected: {reason}. Either call \
                                                 `refuse` again with a concrete reason, or \
                                                 propose a plan."
                                            ),
                                            is_error: true,
                                        });
                                    }
                                }
                            }
                            "remember" | "forget" => {
                                // Queued, never written here. The plan carries
                                // the change out, and the CLI writes it only
                                // after the operator has seen it and said yes
                                // (see `prefs::PendingPrefChange`).
                                let (kind, verb) = if name == "remember" {
                                    (crate::prefs::PrefChangeKind::Remember, "save")
                                } else {
                                    (crate::prefs::PrefChangeKind::Forget, "remove")
                                };
                                let prepared = self.prepare_pref_op(input, |fact| {
                                    (kind == crate::prefs::PrefChangeKind::Remember
                                        && crate::prefs::contains_sensitive(fact))
                                    .then(|| {
                                        "Error: preference rejected — it appears to contain \
                                         sensitive data (passwords, tokens, keys). Preferences \
                                         must not store secrets."
                                            .to_string()
                                    })
                                });
                                let (result_text, err) = match prepared {
                                    Ok((fact, prefs_path)) => {
                                        pref_changes.push(crate::prefs::PendingPrefChange::new(
                                            kind,
                                            fact.to_string(),
                                            prefs_path,
                                        ));
                                        (
                                            format!(
                                                "Queued, not yet done: the operator will be asked \
                                                 to {verb} this preference after the plan is \
                                                 shown: {fact}"
                                            ),
                                            false,
                                        )
                                    }
                                    Err(pair) => pair,
                                };
                                tool_results.push(ToolResultBlock {
                                    tool_use_id: id.clone(),
                                    call_id: call_id.clone(),
                                    content: result_text,
                                    is_error: err,
                                });
                            }
                            // query_current_user is served from the client env —
                            // no daemon round-trip needed.
                            "query_current_user" => {
                                let (content, is_error) = match self.state_client.current_user() {
                                    Ok(u) => (format!("Current user: {u}"), false),
                                    Err(e) => {
                                        (format!("Error: cannot determine current user: {e}"), true)
                                    }
                                };
                                let sanitized =
                                    sanitize_tool_output("query_current_user", &content);
                                tool_results.push(if is_error {
                                    sanitized.into_error_tool_result(id.clone(), call_id.clone())
                                } else {
                                    sanitized.into_tool_result(id.clone(), call_id.clone())
                                });
                            }
                            other_name => {
                                match crate::planning_tools::query_tools::query_tool_to_action(
                                    other_name, input,
                                ) {
                                    Ok(Some((action_name, mut params))) => {
                                        if crate::planning_tools::query_tools::
                                            query_tool_needs_current_user(other_name)
                                        {
                                            let username = current_user.get_or_insert_with(|| {
                                                self.state_client
                                                    .current_user()
                                                    .map_err(|error| error.to_string())
                                            });
                                            match username {
                                                Ok(username) => {
                                                    params["username"] = username.clone().into();
                                                }
                                                Err(reason) => {
                                                    let result = sanitize_tool_output(
                                                        other_name,
                                                        &format!(
                                                            "Query failed: cannot determine current user: {reason}"
                                                        ),
                                                    );
                                                    tool_results.push(
                                                        result.into_error_tool_result(
                                                            id.clone(),
                                                            call_id.clone(),
                                                        ),
                                                    );
                                                    continue;
                                                }
                                            }
                                        }

                                        match self.state_client.query_action(action_name, &params) {
                                            Ok(output) => {
                                                tool_results.push(
                                                    sanitize_tool_output(other_name, &output)
                                                        .into_tool_result(
                                                            id.clone(),
                                                            call_id.clone(),
                                                        ),
                                                );
                                            }
                                            Err(e) => {
                                                // Daemon errors are trusted (they come from us
                                                // and don't include attacker-controlled bytes
                                                // beyond the action name they reflect back), but
                                                // wrap anyway: it's a uniform contract for the
                                                // model and costs nothing.
                                                tool_results.push(
                                                    sanitize_tool_output(
                                                        other_name,
                                                        &format!("Query failed: {e}"),
                                                    )
                                                    .into_error_tool_result(
                                                        id.clone(),
                                                        call_id.clone(),
                                                    ),
                                                );
                                            }
                                        }
                                    }
                                    Err(msg) => {
                                        // Missing required param — give the LLM a clear,
                                        // actionable message so it can retry correctly.
                                        tool_results.push(ToolResultBlock {
                                            tool_use_id: id.clone(),
                                            call_id: call_id.clone(),
                                            content: msg,
                                            is_error: true,
                                        });
                                    }
                                    Ok(None) => {
                                        // An unknown tool call is a protocol violation — log
                                        // it as a safety event and feed the error back so the
                                        // LLM has a chance to recover within the remaining
                                        // turns. The logging half of that sentence was missing:
                                        // this printed to stderr only, so the one fence event
                                        // that says "the model went off-protocol" was the one
                                        // absent from the audit trail.
                                        eprintln!(
                                            "{}",
                                            unknown_tool_notice(
                                                other_name,
                                                turn + 1,
                                                self.max_turns
                                            )
                                        );
                                        if let Some(audit) = self.audit_log.clone() {
                                            audit
                                                .log_rejection_async(
                                                    intent.to_string(),
                                                    format!("unknown tool: {other_name}"),
                                                    input.to_string(),
                                                )
                                                .await;
                                        }
                                        tool_results.push(ToolResultBlock {
                                            tool_use_id: id.clone(),
                                            call_id: call_id.clone(),
                                            content: format!("unknown tool: {other_name}"),
                                            is_error: true,
                                        });
                                    }
                                }
                            }
                        }
                    }

                    if let Some(plan) = proposed_plan {
                        return Ok(plan.with_pref_changes(pref_changes));
                    }

                    // Local feedback/preferences can reflect free text too.
                    // Screen every result before retaining it in provider context.
                    for result in &mut tool_results {
                        result.content = crate::tool_secrets::redact_tool_secrets(&result.content);
                    }
                    messages.push(Message::tool_results(tool_results));
                }
            }
        }

        Err(PlanningError::PlannerStuck)
    }
}

/// The progress event for a tool call the model just made.
///
/// The tool name is model-written, and the CLI puts the label in its spinner.
/// Only a name from `tools`, the set this planner offered, becomes a label; any
/// other name is the fixed string `unknown tool`, so no byte the model chose
/// reaches the operator's terminal this way.
fn progress_event(name: &str, tools: &[ToolDefinition]) -> PlanEvent {
    match name {
        "propose_plan" => PlanEvent::ProposingPlan,
        "get_system_state" => PlanEvent::QueryingTool("system state".into()),
        offered if tools.iter().any(|t| t.name == offered) => {
            PlanEvent::QueryingTool(offered.replace('_', " "))
        }
        _ => PlanEvent::QueryingTool("unknown tool".into()),
    }
}

/// Longest model-written fragment a planner notice prints on stderr.
const NOTICE_FRAGMENT_MAX_BYTES: usize = 1024;

/// Model-written text made safe for one line of the operator's terminal.
///
/// The notices below print to the same terminal as the plan and the approval
/// prompt. `normalise_free_text_capped` removes escapes, bidi, zero-width and
/// TAG-block characters and bounds the length; it keeps `\n`, `\r` and `\t`,
/// which are fine in a tool result and are line forgery on a terminal, so they
/// become spaces here.
fn terminal_fragment(raw: &str) -> String {
    crate::sanitize::normalise_free_text_capped(raw, NOTICE_FRAGMENT_MAX_BYTES)
        .replace(['\n', '\r', '\t'], " ")
}

/// The stderr line for a `propose_plan` call the fence rejected. The reason
/// quotes model strings (`propose_plan.rs` builds it from the step), and the
/// input is the model's call verbatim.
fn rejected_plan_notice(reason: &str, raw_plan: &str, turn: usize, max: usize) -> String {
    format!(
        "[SYSKNIFE SAFETY] propose_plan rejected (turn {turn}/{max}): {}. Input: {}",
        terminal_fragment(reason),
        terminal_fragment(raw_plan),
    )
}

/// The stderr line for a call to a tool the planner does not offer.
fn unknown_tool_notice(name: &str, turn: usize, max: usize) -> String {
    format!(
        "[SYSKNIFE WARNING] LLM called unknown tool '{}' (turn {turn}/{max}); \
         sending error feedback.",
        terminal_fragment(name),
    )
}

// ---------------------------------------------------------------------------
// Unit tests (module-local helpers only — integration tests live in
// crates/sysknife-brain/tests/planner.rs).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn provider_timeout_overrides_ignore_zero_and_junk() {
        let fallback = Duration::from_secs(1);
        assert_eq!(
            parse_timeout_seconds(Some("5"), fallback),
            Duration::from_secs(5)
        );
        assert_eq!(
            parse_timeout_seconds(Some(" 5 "), fallback),
            Duration::from_secs(5)
        );
        // Zero would mean "no timeout" to reqwest, which is the bug.
        assert_eq!(parse_timeout_seconds(Some("0"), fallback), fallback);
        assert_eq!(parse_timeout_seconds(Some("soon"), fallback), fallback);
        assert_eq!(parse_timeout_seconds(None, fallback), fallback);
    }

    /// #674: an endpoint that accepts the connection and then never answers
    /// must fail the request within the configured bound. This pins the client
    /// builder; `the_built_ollama_provider_uses_the_bounded_client` pins that
    /// the planner's provider actually receives it.
    #[tokio::test]
    async fn provider_http_clients_end_a_silent_response() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Accept both clients and hold the connections open without replying.
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            for _ in 0..2 {
                let (socket, _) = listener.accept().await.unwrap();
                held.push(socket);
            }
            std::future::pending::<()>().await;
            drop(held);
        });

        let client =
            build_provider_http_client(Duration::from_millis(100), Duration::from_millis(250))
                .expect("provider HTTP client builds");

        let first = tokio::time::timeout(
            Duration::from_secs(5),
            client.get(format!("http://{addr}/")).send(),
        )
        .await;
        assert!(first.is_ok(), "the client never returned");
        assert!(first.unwrap().is_err(), "the client should time out");

        let second = tokio::time::timeout(
            Duration::from_secs(5),
            client.get(format!("http://{addr}/")).send(),
        )
        .await;
        assert!(
            second.is_ok(),
            "the client never returned on the second call"
        );
        assert!(
            second.unwrap().is_err(),
            "the client should time out on the second call"
        );

        server.abort();
    }

    /// #674, the part the other tests cannot see: the provider the planner
    /// actually builds must use the bounded client. Delete the Ollama arm's
    /// `.http_client(http.clone())` and this test trips its own timeout instead
    /// of returning an error.
    #[tokio::test]
    async fn the_built_ollama_provider_uses_the_bounded_client() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
            drop(socket);
        });

        let http =
            build_provider_http_client(Duration::from_millis(100), Duration::from_millis(250))
                .expect("provider HTTP client builds");
        let provider = build_provider(
            ProviderConfig::Ollama {
                base_url: format!("http://{addr}"),
                model: "test-model".to_string(),
            },
            http,
        )
        .expect("the ollama provider builds");

        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            provider.complete("system", &[], &[], 16),
        )
        .await;

        server.abort();
        let result = outcome.expect("the provider call never returned");
        let err = result.expect_err("a silent provider must not succeed");
        assert!(err.is_retryable(), "a timeout should be retryable: {err}");
    }

    /// Read one HTTP request, return its body, and answer with a turn that
    /// calls a tool the planner does not have, so the planner asks again.
    async fn answer_one_anthropic_turn(listener: &tokio::net::TcpListener) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut socket, _) = listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        let body = loop {
            let read = socket.read(&mut chunk).await.unwrap();
            assert!(read > 0, "the client closed before the body arrived");
            raw.extend_from_slice(&chunk[..read]);
            let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .expect("the request has a content-length")
                .trim()
                .parse()
                .unwrap();
            if raw.len() >= end + 4 + length {
                break String::from_utf8(raw[end + 4..end + 4 + length].to_vec()).unwrap();
            }
        };

        let events = [
            r#"{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[],"model":"test-model","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":0}}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu_1","name":"no_such_tool","input":{}}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{}"}}"#,
            r#"{"type":"content_block_stop","index":0}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"output_tokens":1}}"#,
            r#"{"type":"message_stop"}"#,
        ];
        let mut sse = String::new();
        for data in events {
            let event: serde_json::Value = serde_json::from_str(data).unwrap();
            let name = event["type"].as_str().unwrap();
            sse.push_str(&format!("event: {name}\ndata: {data}\n\n"));
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{sse}",
            sse.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
        socket.shutdown().await.unwrap();
        body
    }

    /// The bytes of one top-level array member, exactly as they were sent.
    fn raw_member<'a>(body: &'a str, key: &str) -> &'a str {
        let needle = format!("\"{key}\":[");
        let start = body.find(&needle).expect("member is in the request") + needle.len() - 1;
        let mut values =
            serde_json::Deserializer::from_str(&body[start..]).into_iter::<serde_json::Value>();
        values.next().unwrap().unwrap();
        &body[start..start + values.byte_offset()]
    }

    /// #896: every planning turn resends the tools and the system prompt, and
    /// Anthropic caches them only where a `cache_control` marker says so. Drive
    /// the built provider through two turns and read what it sent.
    #[tokio::test]
    async fn anthropic_turns_mark_an_unchanged_prefix_for_caching() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            [
                answer_one_anthropic_turn(&listener).await,
                answer_one_anthropic_turn(&listener).await,
            ]
        });

        let provider = build_provider(
            ProviderConfig::Anthropic {
                api_key: "test-key".to_string(),
                model: "test-model".to_string(),
                base_url: format!("http://{addr}"),
            },
            build_provider_http_client(Duration::from_secs(5), Duration::from_secs(5)).unwrap(),
        )
        .expect("the anthropic provider builds");
        let planner = LlmPlanner::new(provider, Box::new(UnusedState), 2);

        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            planner.plan_intent("check disk usage"),
        )
        .await
        .expect("planning never returned");
        assert!(
            matches!(outcome, Err(PlanningError::PlannerStuck)),
            "expected both turns to be spent, got {outcome:?}"
        );
        let [first, second] = server.await.unwrap();

        assert_eq!(raw_member(&first, "tools"), raw_member(&second, "tools"));
        assert_eq!(raw_member(&first, "system"), raw_member(&second, "system"));

        let ephemeral = serde_json::json!({"type": "ephemeral"});
        for body in [&first, &second] {
            let request: serde_json::Value = serde_json::from_str(body).unwrap();

            let tools = request["tools"].as_array().unwrap();
            let (last, rest) = tools.split_last().unwrap();
            assert_eq!(last["cache_control"], ephemeral, "last tool");
            assert!(rest.iter().all(|t| t.get("cache_control").is_none()));

            let system = request["system"].as_array().unwrap();
            assert_eq!(system.len(), 1);
            assert_eq!(system[0]["cache_control"], ephemeral, "system prompt");

            // The markers change nothing the model reads.
            assert_eq!(system[0]["text"], build_system_prompt(None, None));
            let sent: Vec<_> = tools
                .iter()
                .map(|t| (&t["name"], &t["description"], &t["input_schema"]))
                .collect();
            let built = planner.tool_defs();
            assert_eq!(sent.len(), built.len());
            for ((name, description, schema), tool) in sent.into_iter().zip(&built) {
                assert_eq!(*name, tool.name);
                assert_eq!(*description, tool.description);
                assert_eq!(*schema, tool.input_schema);
            }

            // The third marker moves with the conversation: only the newest
            // message carries it.
            let messages = request["messages"].as_array().unwrap();
            let marked: Vec<bool> = messages
                .iter()
                .flat_map(|m| m["content"].as_array().unwrap())
                .map(|block| block.get("cache_control").is_some())
                .collect();
            assert_eq!(marked.iter().filter(|m| **m).count(), 1);
            assert_eq!(marked.last(), Some(&true));
        }
    }

    /// A model-chosen string carrying every class that rewrites a terminal: an
    /// erase-line CSI, a carriage return, a newline that forges a line, a
    /// right-to-left override and a TAG-block character.
    const HOSTILE: &str = "evil\x1b[2K\rfake\nline\u{202e}rev\u{e0041}";

    fn assert_terminal_safe(s: &str) {
        for bad in ['\x1b', '\r', '\n', '\u{202e}', '\u{e0041}'] {
            assert!(!s.contains(bad), "{bad:?} reached the terminal: {s:?}");
        }
    }

    /// GHSA-23mr item 2: an unknown tool name went into the spinner as is.
    #[test]
    fn an_unknown_tool_name_never_reaches_the_progress_event() {
        let tools = vec![crate::planning_tools::preferences::remember_tool_def()];
        match progress_event(HOSTILE, &tools) {
            PlanEvent::QueryingTool(label) => assert_eq!(label, "unknown tool"),
            other => panic!("expected QueryingTool, got {other:?}"),
        }
        match progress_event("remember", &tools) {
            PlanEvent::QueryingTool(label) => assert_eq!(label, "remember"),
            other => panic!("expected QueryingTool, got {other:?}"),
        }
    }

    #[test]
    fn the_unknown_tool_notice_is_one_neutralised_line() {
        let line = unknown_tool_notice(HOSTILE, 1, 5);
        assert_terminal_safe(&line);
        assert!(line.contains("evil") && line.contains("fake"), "{line}");
    }

    #[test]
    fn the_rejected_plan_notice_is_one_neutralised_line() {
        let line = rejected_plan_notice(HOSTILE, &format!("{{\"summary\":\"{HOSTILE}\"}}"), 2, 5);
        assert_terminal_safe(&line);
        assert!(line.contains("propose_plan rejected"), "{line}");
    }

    #[test]
    fn the_rejected_plan_notice_is_bounded() {
        let line = rejected_plan_notice("r", &"x".repeat(100_000), 1, 5);
        assert!(line.len() < 4096, "{} bytes", line.len());
    }

    // Env-var mutation is process-global; tests that touch it must be
    // serialised to avoid cross-test interference on a multi-threaded
    // test runner.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// A StateClient is required to build a planner but is never consulted by
    /// `from_config`, so the methods stay unreachable on purpose.
    struct UnusedState;

    impl crate::state_client::StateClient for UnusedState {
        fn curated_state(&self) -> Result<crate::state_client::CuratedState, PlanningError> {
            unreachable!("from_config must not query system state")
        }
        fn query_action(
            &self,
            _action: &str,
            _params: &serde_json::Value,
        ) -> Result<String, PlanningError> {
            unreachable!("from_config must not query the daemon")
        }
    }

    /// The limiter is consulted per `plan_intent`, before the provider call, so
    /// leaving it installed under replay throttled a 50-story suite at story 20 on
    /// the strength of requests that were never sent. A replay reaches neither
    /// spend nor provider load.
    #[test]
    fn replay_installs_no_rate_limiter_because_nothing_is_sent() {
        let _g = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cassette = dir.path().join("c.json");
        std::fs::write(
            &cassette,
            serde_json::json!({"version": 1, "meta": {}, "entries": {}}).to_string(),
        )
        .unwrap();

        unsafe {
            std::env::set_var(crate::cassette::ENV_CASSETTE, &cassette);
            std::env::set_var(crate::cassette::ENV_CASSETTE_MODE, "replay");
        }
        let replaying = ollama_planner();
        unsafe {
            std::env::remove_var(crate::cassette::ENV_CASSETTE);
            std::env::remove_var(crate::cassette::ENV_CASSETTE_MODE);
        }
        let live = ollama_planner();

        assert!(
            replaying.rate_limiter.is_none(),
            "a replay sends nothing, so there is nothing to rate limit"
        );
        assert!(
            live.rate_limiter.is_some(),
            "a live run must keep its spend guard"
        );
    }

    /// Built twice in the test above; a helper so the env manipulation stays
    /// readable. Ollama needs no credentials, which is what makes it usable here.
    fn ollama_planner() -> LlmPlanner {
        LlmPlanner::from_config(BrainConfig::ollama_defaults(), Box::new(UnusedState))
            .expect("ollama defaults need no credentials")
    }

    /// The integration test exercises the rejection path and reads the JSONL;
    /// this test pins that the production constructor actually attaches the
    /// log without mutating process-global path configuration.
    #[test]
    fn configured_planner_attaches_audit_log_and_matches_distro_query_prompts() {
        let planner = ollama_planner();
        assert!(
            planner.audit_log.is_some(),
            "from_config must attach the safety audit log"
        );

        for (id, family) in [
            ("ubuntu", sysknife_types::DISTRO_FAMILY_DEBIAN),
            ("fedora", sysknife_types::DISTRO_FAMILY_FEDORA),
        ] {
            let hint = DistroHint {
                id: id.to_string(),
                family,
                version: None,
            };
            let prompt = build_system_prompt(None, Some(&hint));
            let planner = ollama_planner().with_distro(hint);
            let offered: std::collections::HashSet<String> = planner
                .tool_defs()
                .into_iter()
                .filter(|tool| tool.name.starts_with("query_"))
                .map(|tool| tool.name)
                .collect();
            let mentioned: std::collections::HashSet<String> = prompt
                .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
                .filter(|name| name.starts_with("query_") && name.len() > "query_".len())
                .map(str::to_owned)
                .collect();

            assert_eq!(
                mentioned, offered,
                "{id} prompt and planner must expose the same query tools"
            );
            assert!(
                offered.contains("query_current_user"),
                "{id} must keep the planner-local current-user query"
            );
            assert_eq!(
                offered.contains("query_packages"),
                id == "fedora",
                "query_packages must only be offered on Fedora"
            );
        }
    }

    #[test]
    fn into_authorized_replaces_every_step_risk() {
        let step = |name: &str, risk| {
            PlanStep::new(
                ActionName::parse(name).unwrap(),
                "s".into(),
                risk,
                serde_json::json!({}),
            )
            .unwrap()
        };
        let plan = Plan::new(
            "i".into(),
            "s".into(),
            "e".into(),
            vec![
                step("GetDiskUsage", PlanRiskLevel::High), // model over-rated
                step("RebootSystem", PlanRiskLevel::Low),  // model under-rated
            ],
        )
        .unwrap();

        // The caller-supplied mapping is authoritative; the LLM value is ignored.
        let authorized = plan.into_authorized(|name| match name {
            "GetDiskUsage" => PlanRiskLevel::Low,
            _ => PlanRiskLevel::High,
        });

        let risks: Vec<PlanRiskLevel> =
            authorized.steps().map(|s| s.risk_level().clone()).collect();
        assert_eq!(risks, vec![PlanRiskLevel::Low, PlanRiskLevel::High]);
        // highest_risk uses PlanRiskLevel: Ord.
        assert_eq!(authorized.highest_risk(), Some(&PlanRiskLevel::High));
    }

    #[test]
    fn resolve_think_auto_detects_qwen3() {
        let _g = ENV_LOCK.lock().unwrap();
        // SAFETY: single-threaded within this test under ENV_LOCK.
        unsafe { std::env::remove_var(SYSKNIFE_OLLAMA_THINK_ENV) };
        assert!(resolve_ollama_think("qwen3:8b"));
        assert!(resolve_ollama_think("Qwen3:30b-a3b"));
        assert!(resolve_ollama_think("qwq:32b"));
        assert!(resolve_ollama_think("deepseek-r1:7b"));
    }

    #[test]
    fn resolve_think_auto_detects_non_thinking_models() {
        let _g = ENV_LOCK.lock().unwrap();
        unsafe { std::env::remove_var(SYSKNIFE_OLLAMA_THINK_ENV) };
        assert!(!resolve_ollama_think("llama3.2:3b"));
        assert!(!resolve_ollama_think("gemma3:1b"));
        assert!(!resolve_ollama_think("qwen2.5:3b"));
        assert!(!resolve_ollama_think("mistral-small3.2:24b"));
    }

    #[test]
    fn resolve_think_env_override_true_wins_over_non_thinking_model() {
        let _g = ENV_LOCK.lock().unwrap();
        unsafe { std::env::set_var(SYSKNIFE_OLLAMA_THINK_ENV, "true") };
        let got = resolve_ollama_think("llama3.2:3b");
        unsafe { std::env::remove_var(SYSKNIFE_OLLAMA_THINK_ENV) };
        assert!(got, "env override should force think=true");
    }

    #[test]
    fn resolve_think_env_override_false_wins_over_thinking_model() {
        let _g = ENV_LOCK.lock().unwrap();
        unsafe { std::env::set_var(SYSKNIFE_OLLAMA_THINK_ENV, "false") };
        let got = resolve_ollama_think("qwen3:8b");
        unsafe { std::env::remove_var(SYSKNIFE_OLLAMA_THINK_ENV) };
        assert!(!got, "env override should force think=false");
    }

    #[test]
    fn resolve_think_env_override_case_insensitive() {
        let _g = ENV_LOCK.lock().unwrap();
        unsafe { std::env::set_var(SYSKNIFE_OLLAMA_THINK_ENV, "  TRUE  ") };
        let got = resolve_ollama_think("llama3.2:3b");
        unsafe { std::env::remove_var(SYSKNIFE_OLLAMA_THINK_ENV) };
        assert!(got);
    }

    #[test]
    fn resolve_think_unparseable_env_falls_back_to_auto() {
        let _g = ENV_LOCK.lock().unwrap();
        unsafe { std::env::set_var(SYSKNIFE_OLLAMA_THINK_ENV, "yes") };
        let qwen = resolve_ollama_think("qwen3:8b");
        let llama = resolve_ollama_think("llama3.2:3b");
        unsafe { std::env::remove_var(SYSKNIFE_OLLAMA_THINK_ENV) };
        assert!(qwen, "unparseable value should NOT disable auto-detection");
        assert!(!llama, "unparseable value should NOT force think on");
    }

    // ── The permanent-4xx retry policy, through the real adapter path ─────────
    //
    // Issue #475: every adapter mapped `StatusClass::Other` (400/404/413/422, and
    // 5xx) onto a bare `ProviderError::Request`, and `Request` is retried
    // unconditionally — so `complete_with_retry` sent the identical bytes three
    // times. The fix makes the adapters carry the HTTP status into
    // `ProviderError::Http`, whose arm already held the correct policy. These
    // tests drive the *real* classifier (`map_rig_error` → `classify_status`) and
    // the public retry entry point, and count attempts. A hand-built `Http` would
    // prove nothing — that is the trap `cassette.rs` documents.

    use crate::providers::rig_adapter::map_rig_error;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A transport that always fails with a given (real, adapter-built) error.
    struct AlwaysFails {
        calls: Arc<AtomicUsize>,
        error: ProviderError,
    }

    #[async_trait::async_trait]
    impl LlmProvider for AlwaysFails {
        async fn complete(
            &self,
            _system: &str,
            _messages: &[Message],
            _tools: &[ToolDefinition],
            _max_tokens: u32,
        ) -> Result<Completion, ProviderError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(self.error.clone())
        }
    }

    fn planner_always_failing_with(error: ProviderError) -> (LlmPlanner, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let planner = LlmPlanner::new(
            Box::new(AlwaysFails {
                calls: Arc::clone(&calls),
                error,
            }),
            Box::new(UnusedState),
            1,
        );
        (planner, calls)
    }

    /// The 400 the rig adapter actually builds: `classify_status` → `Other` →
    /// `Http { status: 400, .. }`. Built through the real mapping function, not
    /// by hand.
    fn rig_status(status: http::StatusCode, body: &str) -> ProviderError {
        map_rig_error(rig::completion::CompletionError::from_http_response(
            status, body,
        ))
    }

    #[tokio::test]
    async fn a_permanent_400_is_attempted_exactly_once() {
        let (planner, calls) = planner_always_failing_with(rig_status(
            http::StatusCode::BAD_REQUEST,
            "model not found",
        ));
        let err = planner
            .complete_with_retry("SYS", &[Message::user_text("hi")], &[])
            .await
            .expect_err("the provider always fails");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "a permanent 400 must be sent once, not retried: {err}"
        );
        assert!(!err.is_retryable(), "…and it is not retryable: {err}");
    }

    #[tokio::test]
    async fn a_5xx_is_still_retried() {
        let (planner, calls) = planner_always_failing_with(rig_status(
            http::StatusCode::INTERNAL_SERVER_ERROR,
            "boom",
        ));
        let err = planner
            .complete_with_retry("SYS", &[Message::user_text("hi")], &[])
            .await
            .expect_err("the provider always fails");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            (PROVIDER_RETRY_LIMIT + 1) as usize,
            "a 5xx is the provider's fault and must be retried: {err}"
        );
    }

    #[tokio::test]
    async fn a_429_is_still_retried() {
        let (planner, calls) = planner_always_failing_with(rig_status(
            http::StatusCode::TOO_MANY_REQUESTS,
            "slow down",
        ));
        planner
            .complete_with_retry("SYS", &[Message::user_text("hi")], &[])
            .await
            .expect_err("the provider always fails");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            (PROVIDER_RETRY_LIMIT + 1) as usize,
            "429 means \"later\" and must keep retrying"
        );
    }

    /// A 408 Request Timeout is the second 4xx worth retrying, and for a
    /// different reason than the tool-use 400: the status says the *server* did
    /// not see the whole request in time, so nothing about the bytes we built is
    /// known to be wrong. The identical request is re-sent, unchanged, and must
    /// reach the provider a second time.
    ///
    /// The stub times out on the first attempt and answers on the second, so the
    /// request count is exactly two — "a 408 goes out twice", not "a 408 goes out
    /// until the retry budget is spent".
    #[tokio::test]
    async fn a_408_request_timeout_goes_out_twice() {
        struct TimesOutOnceThenAnswers {
            calls: Arc<AtomicUsize>,
            second: Arc<tokio::sync::Mutex<Vec<Message>>>,
        }

        #[async_trait::async_trait]
        impl LlmProvider for TimesOutOnceThenAnswers {
            async fn complete(
                &self,
                _system: &str,
                messages: &[Message],
                _tools: &[ToolDefinition],
                _max_tokens: u32,
            ) -> Result<Completion, ProviderError> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(rig_status(
                        http::StatusCode::REQUEST_TIMEOUT,
                        "request timed out",
                    ));
                }
                *self.second.lock().await = messages.to_vec();
                Ok(Completion {
                    content: vec![ContentBlock::Text {
                        text: "recovered".into(),
                    }],
                    stop_reason: StopReason::EndTurn,
                })
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let second = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let planner = LlmPlanner::new(
            Box::new(TimesOutOnceThenAnswers {
                calls: Arc::clone(&calls),
                second: Arc::clone(&second),
            }),
            Box::new(UnusedState),
            1,
        );
        planner
            .complete_with_retry("SYS", &[Message::user_text("hi")], &[])
            .await
            .expect("the second attempt succeeds");

        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a 408 must be re-sent exactly once, so it goes out twice"
        );
        let sent = second.lock().await;
        assert_eq!(
            sent.len(),
            1,
            "a 408 retry re-sends the request unchanged — no correction is appended"
        );
    }

    /// A 400 that *is* worth retrying: the retry appends a correction, so the
    /// bytes change. It must reach the provider a second time.
    #[tokio::test]
    async fn a_tool_use_failed_400_is_retried_with_a_correction() {
        struct RejectsOnceThenAnswers {
            calls: Arc<AtomicUsize>,
            second: Arc<tokio::sync::Mutex<Vec<Message>>>,
        }

        #[async_trait::async_trait]
        impl LlmProvider for RejectsOnceThenAnswers {
            async fn complete(
                &self,
                _system: &str,
                messages: &[Message],
                _tools: &[ToolDefinition],
                _max_tokens: u32,
            ) -> Result<Completion, ProviderError> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(rig_status(
                        http::StatusCode::BAD_REQUEST,
                        r#"{"error":{"code":"tool_use_failed","message":"attempted to call tool 'json' which was not in request.tools"}}"#,
                    ));
                }
                *self.second.lock().await = messages.to_vec();
                Ok(Completion {
                    content: vec![ContentBlock::Text {
                        text: "recovered".into(),
                    }],
                    stop_reason: StopReason::EndTurn,
                })
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let second = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let planner = LlmPlanner::new(
            Box::new(RejectsOnceThenAnswers {
                calls: Arc::clone(&calls),
                second: Arc::clone(&second),
            }),
            Box::new(UnusedState),
            1,
        );
        planner
            .complete_with_retry("SYS", &[Message::user_text("hi")], &[])
            .await
            .expect("the second attempt succeeds");

        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a retryable 400 must be re-asked exactly once"
        );
        let sent = second.lock().await;
        assert_eq!(sent.len(), 2, "the retry must carry the correction");
        let last = format!("{:?}", sent.last().unwrap().content);
        assert!(
            last.contains("tool that does not exist"),
            "the retry must append the correction: {last}"
        );
    }
}
