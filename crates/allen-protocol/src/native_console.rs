//! Public native-console compatibility projection schema.
//!
//! These bounded types project a worker's live state onto client surfaces while excluding
//! private instructions, internal locators, provider credentials, and hidden reasoning.
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

macro_rules! bounded_text {
    ($(#[$meta:meta])* $name:ident, $minimum:expr, $maximum:expr) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        #[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
        #[serde(try_from = "String", into = "String")]
        #[cfg_attr(feature = "schemars", schemars(extend("minLength" = $minimum, "maxLength" = $maximum)))]
        pub struct $name(String);
        impl TryFrom<String> for $name {
            type Error = String;
            fn try_from(value: String) -> Result<Self, Self::Error> {
                let length = value.encode_utf16().count();
                if !($minimum..=$maximum).contains(&length) {
                    return Err("native console string length is invalid".into());
                }
                Ok(Self(value))
            }
        }
        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}
bounded_text!(
    /// UTF-16 length-bounded display string (`0..=32768` code units) for native console text.
    NativeText,
    0,
    32768
);
bounded_text!(
    /// Non-empty UTF-16 length-bounded identifier (`1..=256` code units) for native console keys.
    NativeId,
    1,
    256
);

/// Finite non-negative floating-point counter serialized for native console metrics and indices.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(try_from = "f64", into = "f64")]
#[cfg_attr(feature = "schemars", schemars(extend("minimum" = 0)))]
pub struct NativeCount(f64);
impl TryFrom<f64> for NativeCount {
    type Error = String;
    fn try_from(value: f64) -> Result<Self, Self::Error> {
        if !value.is_finite() || value < 0.0 {
            return Err("expected finite nonnegative native count".into());
        }
        Ok(Self(value))
    }
}
impl From<NativeCount> for f64 {
    fn from(value: NativeCount) -> Self {
        value.0
    }
}

/// Schema version tag pinned to `1` for [`NativeConsoleSnapshot`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(try_from = "u8", into = "u8")]
#[cfg_attr(feature = "schemars", schemars(extend("const" = 1)))]
pub struct NativeConsoleVersion(u8);
impl TryFrom<u8> for NativeConsoleVersion {
    type Error = String;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if value != 1 {
            return Err("unsupported native console version".into());
        }
        Ok(Self(value))
    }
}
impl From<NativeConsoleVersion> for u8 {
    fn from(value: NativeConsoleVersion) -> Self {
        value.0
    }
}

/// Explicit nullable field distinct from an omitted optional field in JSON.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum NativeNullable<T> {
    /// Non-null value of type `T`.
    Value(T),
    /// Explicit JSON `null`.
    Null,
}
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// Bounded JSON value allowed inside native console projections and history payloads.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum NativeJson {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Boolean(bool),
    /// JSON floating-point number.
    Number(f64),
    /// Bounded UTF-16 string.
    Text(NativeText),
    /// Bounded JSON array (at most 2,048 items).
    Array(NativeJsonArray),
    /// Bounded JSON object whose keys are at most 256 UTF-16 code units.
    Object(NativeJsonObject),
}

/// JSON array bounded to at most 2,048 [`NativeJson`] items.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(try_from = "Vec<NativeJson>", into = "Vec<NativeJson>")]
#[cfg_attr(feature = "schemars", schemars(extend("maxItems" = 2048)))]
pub struct NativeJsonArray(Vec<NativeJson>);
impl TryFrom<Vec<NativeJson>> for NativeJsonArray {
    type Error = String;
    fn try_from(value: Vec<NativeJson>) -> Result<Self, Self::Error> {
        if value.len() > 2048 {
            return Err("native JSON array exceeds limit".into());
        }
        Ok(Self(value))
    }
}
impl From<NativeJsonArray> for Vec<NativeJson> {
    fn from(value: NativeJsonArray) -> Self {
        value.0
    }
}

/// Ordered JSON object whose property names are bounded to 256 UTF-16 code units.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    try_from = "BTreeMap<String, NativeJson>",
    into = "BTreeMap<String, NativeJson>"
)]
#[cfg_attr(feature = "schemars", schemars(extend("propertyNames" = {"type": "string", "maxLength": 256})))]
pub struct NativeJsonObject(BTreeMap<String, NativeJson>);
impl TryFrom<BTreeMap<String, NativeJson>> for NativeJsonObject {
    type Error = String;
    fn try_from(value: BTreeMap<String, NativeJson>) -> Result<Self, Self::Error> {
        if value.keys().any(|key| key.encode_utf16().count() > 256) {
            return Err("native JSON key exceeds limit".into());
        }
        Ok(Self(value))
    }
}
impl From<NativeJsonObject> for BTreeMap<String, NativeJson> {
    fn from(value: NativeJsonObject) -> Self {
        value.0
    }
}

/// Full public state snapshot emitted by a native console runtime.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeConsoleSnapshot {
    /// Snapshot schema version (always `1`).
    pub schema: NativeConsoleVersion,
    /// Unique identifier of the native runtime process instance.
    pub runtime_id: NativeId,
    /// Monotonic publication sequence counter.
    pub sequence: NativeCount,
    /// Current high-level runtime activity indicator, if reported.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeActivity"))]
    pub activity: Option<NativeActivity>,
    /// Core session status, model selection, token counts, and queued inputs.
    pub session: NativeConsoleSession,
    /// Active workflow controller state (checklist, goal, plan, wait), or `null`.
    pub workflow: NativeNullable<NativeWorkflow>,
    /// Delegated resources or sub-processes tracked by the runtime, if any.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "Vec<NativeResource>"))]
    pub resources: Option<Vec<NativeResource>>,
    /// In-flight and recently finished live tool invocations, if reported.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "Vec<NativeLiveTool>"))]
    pub live_tools: Option<Vec<NativeLiveTool>>,
    /// Tracked user and RPC input queue entries, if reported.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "Vec<NativeInput>"))]
    pub inputs: Option<Vec<NativeInput>>,
    /// Models currently selectable in this runtime, if advertised.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "Vec<NativeModel>"))]
    pub models: Option<Vec<NativeModel>>,
    /// Reasoning effort levels supported by the active model, if advertised.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "Vec<NativeId>"))]
    pub thinking_levels: Option<Vec<NativeId>>,
    /// Tool catalog declared by the runtime.
    pub tools: Vec<NativeTool>,
    /// Slash-command catalog declared by the runtime.
    pub commands: Vec<NativeCommand>,
    /// Editable runtime settings snapshot, or `null` when unavailable.
    pub settings: NativeNullable<NativeSettings>,
    /// Feature capabilities reported by the runtime.
    pub capabilities: Vec<NativeCapability>,
}

/// High-level activity state displayed for a native console runtime.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NativeActivity {
    /// No active turn or background maintenance is running.
    Idle,
    /// The model is generating reasoning tokens.
    Thinking,
    /// The model is streaming assistant output text.
    Responding,
    /// One or more runtime tools are executing.
    Tool,
    /// The runtime is compacting older conversation history.
    Compacting,
}

/// Session-level metadata, token totals, and queued prompts inside [`NativeConsoleSnapshot`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeConsoleSession {
    /// Native session identifier.
    pub id: NativeId,
    /// Optional human-readable session name.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeText"))]
    pub name: Option<NativeText>,
    /// Currently selected transcript tree leaf ID, or `null`.
    pub leaf_id: NativeNullable<NativeId>,
    /// Whether an assistant response is currently streaming.
    pub streaming: bool,
    /// Whether context compaction is currently running.
    pub compacting: bool,
    /// Active model descriptor, or `null` when unset.
    pub model: NativeNullable<NativeModel>,
    /// Active thinking effort level name.
    pub thinking_level: NativeText,
    /// Current context window utilization, or `null` when unknown.
    pub context: NativeNullable<NativeContext>,
    /// Cumulative token counts for the session.
    pub tokens: NativeTokens,
    /// Cumulative estimated cost in USD.
    pub cost: NativeCount,
    /// Pending mid-turn steering prompts queued for delivery.
    pub steering: Vec<NativeText>,
    /// Pending follow-up prompts queued to run after the active turn.
    pub follow_up: Vec<NativeText>,
}

/// Model descriptor reported inside [`NativeConsoleSnapshot`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeModel {
    /// Upstream provider name.
    pub provider: NativeId,
    /// Provider-scoped model identifier.
    pub id: NativeId,
    /// Human-readable display name.
    pub name: NativeText,
    /// Maximum context window size in tokens.
    pub context_window: NativeCount,
    /// Optional maximum output tokens per completion.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeCount"))]
    pub max_tokens: Option<NativeCount>,
}

/// Context window consumption reported for a native session.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeContext {
    /// Tokens currently occupying the prompt window, or `null` when unmeasured.
    pub tokens: NativeNullable<NativeCount>,
    /// Total context window limit in tokens.
    pub context_window: NativeCount,
    /// Percentage of the context window used, or `null` when unmeasured.
    pub percent: NativeNullable<NativeCount>,
}

/// Cumulative token accounting reported by a native runtime.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeTokens {
    /// Prompt input tokens consumed.
    pub input: NativeCount,
    /// Completion output tokens generated.
    pub output: NativeCount,
    /// Prompt cache read tokens.
    pub cache_read: NativeCount,
    /// Prompt cache creation tokens.
    pub cache_write: NativeCount,
    /// Total combined token count.
    pub total: NativeCount,
}

/// Session and epoch scope carried on [`NativeWorkflow`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeScope {
    /// Native session identifier.
    pub session_id: NativeId,
    /// Current transcript branch epoch.
    pub branch_epoch: NativeId,
    /// Current runtime activity epoch.
    pub activity_epoch: NativeId,
    /// Optional work item identifier grouping related turns.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeId"))]
    pub work_id: Option<NativeId>,
}

/// Workflow controller projection including checklist, goal, plan, wait, and policy state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeWorkflow {
    /// Publication revision incremented on every workflow snapshot change.
    pub publication_revision: NativeCount,
    /// Active workflow controller mode (`ordinary`, `goal`, or `plan`), if reported.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schemars",
        schemars(with = "NativeNullable<NativeController>")
    )]
    pub controller: Option<NativeNullable<NativeController>>,
    /// High-level objective statement for the active workflow, if set.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeNullable<NativeText>"))]
    pub objective: Option<NativeNullable<NativeText>>,
    /// Whether the workflow is constrained to read-only reporting.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "bool"))]
    pub report_only: Option<bool>,
    /// Whether resource containment or cleanup is still pending.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "bool"))]
    pub containment_pending: Option<bool>,
    /// Explanations attached to recent workflow policy decisions.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "Vec<NativeText>"))]
    pub decision_reasons: Option<Vec<NativeText>>,
    /// Internal workflow state revision counter.
    pub revision: NativeCount,
    /// Scope bound to this workflow state.
    pub scope: NativeScope,
    /// Ordered checklist items tracked for the session.
    pub todos: Vec<NativeTodo>,
    /// Active autonomous goal state, or `null`.
    pub goal: NativeNullable<NativeGoal>,
    /// Active structured plan state, or `null`.
    pub plan: NativeNullable<NativePlan>,
    /// Active wait condition blocking progress, or `null`.
    pub wait: NativeNullable<NativeWait>,
    /// Current policy enforcement mode and quarantine flag.
    pub policy: NativePolicy,
}

/// Active workflow controller mode inside [`NativeWorkflow`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NativeController {
    /// Standard turn-by-turn interactive control.
    Ordinary,
    /// Autonomous goal loop controller.
    Goal,
    /// Plan-then-execute controller.
    Plan,
}

/// Completion status of a single [`NativeTodo`] item.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NativeTodoStatus {
    /// Work has not started.
    Pending,
    /// Work is currently underway.
    InProgress,
    /// Work completed successfully.
    Done,
    /// Work cannot proceed due to a blocker.
    Blocked,
    /// Work was intentionally dropped.
    Abandoned,
}

/// Single checklist item inside [`NativeWorkflow::todos`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeTodo {
    /// Numeric checklist item identifier.
    pub id: NativeCount,
    /// Short imperative description of the step.
    pub text: NativeText,
    /// Current completion status.
    pub status: NativeTodoStatus,
    /// Optional phase or grouping label.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeText"))]
    pub phase: Option<NativeText>,
}

/// Active autonomous goal projection inside [`NativeWorkflow::goal`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeGoal {
    /// Goal identifier.
    pub id: NativeId,
    /// Goal statement text.
    pub text: NativeText,
    /// Goal lifecycle status label.
    pub status: NativeText,
    /// Monotonic goal revision counter.
    pub revision: NativeCount,
    /// Current goal loop iteration count.
    pub iteration: NativeCount,
    /// Total tokens spent on this goal so far.
    pub tokens_used: NativeCount,
    /// Optional maximum token budget allocated to the goal.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeCount"))]
    pub token_budget: Option<NativeCount>,
    /// Number of autonomous model turns executed under this goal.
    pub automatic_model_turns: NativeCount,
    /// Elapsed wall-clock execution time in seconds.
    pub time_used_seconds: NativeCount,
    /// Optional description of why the goal is waiting.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeText"))]
    pub waiting: Option<NativeText>,
}

/// Active structured execution plan inside [`NativeWorkflow::plan`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativePlan {
    /// Plan identifier.
    pub id: NativeId,
    /// Plan lifecycle status label.
    pub status: NativeText,
    /// Monotonic plan revision counter.
    pub revision: NativeCount,
    /// Full plan text.
    pub text: NativeText,
    /// Ordered discrete steps in the plan.
    pub steps: Vec<NativePlanStep>,
}

/// Single step inside [`NativePlan::steps`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativePlanStep {
    /// Step identifier.
    pub id: NativeId,
    /// Step description text.
    pub text: NativeText,
    /// Whether this step is complete.
    pub completed: bool,
}

/// Active wait barrier inside [`NativeWorkflow::wait`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeWait {
    /// Wait identifier.
    pub id: NativeId,
    /// Component or actor that owns the wait condition.
    pub owner: NativeText,
    /// Kind of wait barrier (such as approval, dialog, or external task).
    pub kind: NativeText,
    /// Human-readable reason execution is paused.
    pub reason: NativeText,
    /// Current wait status label.
    pub status: NativeText,
    /// Monotonic wait revision counter.
    pub revision: NativeCount,
}

/// Policy enforcement summary inside [`NativeWorkflow::policy`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativePolicy {
    /// Active policy mode name.
    pub mode: NativeText,
    /// Whether the session is currently quarantined from mutating effects.
    pub quarantined: bool,
    /// Pending policy transition label, or `null`.
    pub transition: NativeNullable<NativeText>,
}

/// Delegated child worker or managed resource tracked in [`NativeConsoleSnapshot::resources`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeResource {
    /// Unique resource identifier.
    pub id: NativeId,
    /// Resource kind label (such as subagent or background task).
    pub kind: NativeText,
    /// Human-readable alias for the resource.
    pub alias: NativeText,
    /// Current lifecycle state label.
    pub state: NativeText,
    /// Associated delegated run identifier, or `null`.
    pub run_id: NativeNullable<NativeId>,
    /// Terminal outcome summary, or `null` while running.
    pub outcome: NativeNullable<NativeText>,
    /// Timestamp when the latest state was observed, or `null`.
    pub observed_at: NativeNullable<NativeText>,
    /// Owning session identifier, if distinct from the root session.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeId"))]
    pub owner_session_id: Option<NativeId>,
    /// Monotonic process epoch counter for the delegated worker, if applicable.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeCount"))]
    pub process_epoch: Option<NativeCount>,
    /// Final report text returned by the delegated resource, if available.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeText"))]
    pub report: Option<NativeText>,
}

/// In-flight or recently completed tool call tracked in [`NativeConsoleSnapshot::live_tools`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeLiveTool {
    /// Unique tool invocation identifier.
    pub id: NativeId,
    /// Registered tool name.
    pub name: NativeId,
    /// Parent invocation identifier for nested tool calls, if any.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeId"))]
    pub parent_id: Option<NativeId>,
    /// Execution status of this tool call.
    pub state: NativeToolState,
    /// Latest streamed or final output text, if available.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeText"))]
    pub output: Option<NativeText>,
    /// Structured JSON arguments passed to the tool, if exposed.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub input: Option<NativeJson>,
}

/// Execution state of a [`NativeLiveTool`] invocation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NativeToolState {
    /// Tool execution is in progress.
    Running,
    /// Tool finished successfully.
    Completed,
    /// Tool returned an error outcome.
    Error,
    /// Tool outcome could not be verified.
    Unknown,
}

/// Tracked input queue entry inside [`NativeConsoleSnapshot::inputs`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeInput {
    /// Unique identifier for this submitted input.
    pub input_id: NativeId,
    /// Ingress channel that produced the input.
    pub source: NativeInputSource,
    /// Current delivery stage of the input.
    pub stage: NativeInputStage,
    /// Whether this input is eligible for delivery on the next turn boundary.
    pub eligible: bool,
    /// Committed transcript entry identifier once delivered, if any.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeId"))]
    pub message_entry_id: Option<NativeId>,
}

/// Ingress source of a [`NativeInput`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NativeInputSource {
    /// Entered interactively by a local or web user.
    Interactive,
    /// Submitted through an RPC client.
    Rpc,
    /// Emitted by an extension or hook.
    Extension,
    /// Dispatched by a managed background task or trigger.
    ManagedTask,
}

/// Delivery lifecycle stage of a [`NativeInput`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NativeInputStage {
    /// Validated and accepted by the authority.
    Accepted,
    /// Waiting in the session queue for the next delivery boundary.
    Queued,
    /// Committed into the conversation branch and delivered to the model.
    Delivered,
    /// Removed from the queue before delivery.
    Cleared,
}

/// Tool descriptor advertised in [`NativeConsoleSnapshot::tools`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeTool {
    /// Canonical tool name.
    pub name: NativeId,
    /// Display label for user interfaces.
    pub label: NativeText,
    /// Summary of what the tool does.
    pub description: NativeText,
    /// Whether the tool is currently enabled in this session.
    pub active: bool,
    /// Whether the model is permitted to invoke the tool right now.
    pub callable: bool,
    /// Optional JSON Schema describing tool arguments.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub input_schema: Option<NativeJson>,
}

/// Slash command descriptor advertised in [`NativeConsoleSnapshot::commands`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeCommand {
    /// Command name without a leading slash.
    pub name: NativeId,
    /// Short summary of what the command does.
    pub description: NativeText,
    /// Source that registered the command (such as `"builtin"` or a skill name).
    pub source: NativeText,
}

/// Editable runtime settings projection inside [`NativeConsoleSnapshot::settings`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeSettings {
    /// Optimistic concurrency revision token for settings updates.
    pub revision: NativeId,
    /// Ordered display sections grouping settings fields.
    pub sections: Vec<NativeSettingsSection>,
    /// Individual setting descriptors and current values.
    pub fields: Vec<NativeSetting>,
}

/// Display section grouping related [`NativeSetting`] entries.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeSettingsSection {
    /// Stable section identifier referenced by [`NativeSetting::section`].
    pub id: NativeId,
    /// Human-readable section heading.
    pub label: NativeText,
}

/// Single setting field inside [`NativeSettings::fields`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeSetting {
    /// Dot-delimited setting key (for example `"guards.enabled"`).
    pub key: NativeId,
    /// Identifier of the [`NativeSettingsSection`] containing this field.
    pub section: NativeId,
    /// Human-readable field label.
    pub label: NativeText,
    /// Help text explaining what the setting controls.
    pub description: NativeText,
    /// Expected JSON value type for this setting.
    #[serde(rename = "type")]
    pub field_type: NativeSettingType,
    /// Current resolved setting value.
    pub value: NativeJson,
    /// Provenance label indicating where the value came from (such as `"default"` or `"profile"`).
    pub source: NativeText,
    /// Whether the setting is read-only in this runtime.
    pub locked: bool,
    /// Allowed choices when [`NativeSetting::field_type`] is [`NativeSettingType::Enum`].
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "Vec<NativeJson>"))]
    pub options: Option<Vec<NativeJson>>,
}

/// Value type discriminator for a [`NativeSetting`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NativeSettingType {
    /// Boolean toggle value.
    Boolean,
    /// Whole integer value.
    Integer,
    /// Floating-point number value.
    Number,
    /// Free-form string value.
    String,
    /// Discrete choice from [`NativeSetting::options`].
    Enum,
    /// Ordered list value.
    List,
    /// Key-value map value.
    Map,
}

/// Feature capability advertised inside [`NativeConsoleSnapshot::capabilities`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeCapability {
    /// Stable capability identifier.
    pub id: NativeId,
    /// Whether the capability is currently usable.
    pub available: bool,
    /// Optional explanation when `available` is `false`.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeText"))]
    pub reason: Option<NativeText>,
}
