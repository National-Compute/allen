//! Session progress checklist (`todo`) tool backed by an in-memory [`TodoItem`] list.

use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
use allen_runtime::tools::{ExecutionMode, Tool, ToolDescribeError, ToolOutput};
use allen_types::tool::ToolDeclaration;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

/// Canonical tool name registered for the session checklist tool.
pub const TODO_TOOL_NAME: &str = "todo";

const MAX_TODO_ITEMS: usize = 50;

/// Completion status of a [`TodoItem`] inside a session checklist.
///
/// Serializes in `snake_case` (`"pending"`, `"in_progress"`, `"completed"`).
///
/// # Examples
///
/// ```rust
/// use allen_harness::tools::TodoStatus;
///
/// assert_eq!(serde_json::to_string(&TodoStatus::Pending).unwrap(), "\"pending\"");
/// assert_eq!(serde_json::to_string(&TodoStatus::InProgress).unwrap(), "\"in_progress\"");
/// assert_eq!(serde_json::to_string(&TodoStatus::Completed).unwrap(), "\"completed\"");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TodoStatus {
    /// Step has not started.
    Pending,
    /// Step is actively in progress.
    InProgress,
    /// Step completed successfully.
    Completed,
}

/// Single ordered checklist item managed by [`TodoTool`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct TodoItem {
    /// Stable step identifier within the checklist (defaults to `todo-1`, `todo-2`, ...).
    pub id: String,
    /// Concise step description, trimmed and capped at 240 Unicode scalar values.
    pub label: String,
    /// Current completion status of the step.
    pub status: TodoStatus,
}

/// Tool that replaces the session's live checklist in shared memory.
///
/// Each invocation accepts the complete ordered list of up to 50 steps and writes the
/// validated [`TodoItem`] slice into the shared `Arc<Mutex<Vec<TodoItem>>>` buffer.
///
/// # Examples
///
/// ```rust
/// use allen_harness::tools::{TodoStatus, TodoTool, parse_todo_items};
/// use allen_runtime::tools::Tool;
/// use serde_json::json;
/// use std::sync::{Arc, Mutex};
///
/// let state = Arc::new(Mutex::new(Vec::new()));
/// let tool = TodoTool::new(state);
/// let args = json!({
///     "items": [
///         { "label": "Inspect schema", "status": "completed" },
///         { "id": "verify", "label": "Run tests", "status": "in_progress" }
///     ]
/// });
/// let rows = parse_todo_items(&args).expect("valid checklist");
/// assert_eq!(rows[0].status, TodoStatus::Completed);
/// assert_eq!(rows[1].id, "verify");
/// assert!(tool.describe(&args).is_ok());
/// ```
pub struct TodoTool {
    decl: ToolDeclaration,
    ident: ToolIdentity,
    state: Arc<Mutex<Vec<TodoItem>>>,
}

impl TodoTool {
    /// Creates a [`TodoTool`] that writes validated checklist updates into `state`.
    #[must_use]
    pub fn new(state: Arc<Mutex<Vec<TodoItem>>>) -> Self {
        let decl = ToolDeclaration {
            name: TODO_TOOL_NAME.to_owned(),
            description: "Replace the session progress checklist shown to the user. Send the full ordered list of steps with status `pending`, `in_progress`, or `completed`.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "items": {
                        "type": "array",
                        "maxItems": MAX_TODO_ITEMS,
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "label": { "type": "string", "minLength": 1 },
                                "status": {
                                    "type": "string",
                                    "enum": ["pending", "in_progress", "completed"]
                                }
                            },
                            "required": ["label", "status"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["items"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let ident = ToolIdentity {
            name: decl.name.clone(),
            implementation_id: "allen-harness::tools::todo".to_owned(),
            schema_sha256: decl.schema_sha256(),
        };
        Self { decl, ident, state }
    }

    /// Returns a snapshot clone of the current checklist stored in this tool's shared buffer.
    #[must_use]
    pub fn snapshot(&self) -> Vec<TodoItem> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Parses and validates `todo` tool arguments into [`TodoItem`] entries.
///
/// Omitted item IDs default to `todo-1`, `todo-2`, and so on, and each `label` is trimmed
/// and capped at 240 Unicode scalar values.
///
/// # Errors
///
/// Returns [`ToolDescribeError::MissingArgument`] when `items` is missing or not an array,
/// and [`ToolDescribeError::InvalidArgument`] when more than 50 items are supplied, an item
/// has an empty `label`, or `status` is not one of `pending`, `in_progress`, or `completed`.
///
/// # Examples
///
/// ```rust
/// use allen_harness::tools::{TodoStatus, parse_todo_items};
/// use serde_json::json;
///
/// let items = parse_todo_items(&json!({
///     "items": [{ "label": "Write unit tests", "status": "pending" }]
/// }))
/// .unwrap();
/// assert_eq!(items[0].id, "todo-1");
/// assert_eq!(items[0].label, "Write unit tests");
/// assert_eq!(items[0].status, TodoStatus::Pending);
/// ```
pub fn parse_todo_items(args: &Value) -> Result<Vec<TodoItem>, ToolDescribeError> {
    let items = args
        .get("items")
        .and_then(Value::as_array)
        .ok_or(ToolDescribeError::MissingArgument("items"))?;
    if items.len() > MAX_TODO_ITEMS {
        return Err(ToolDescribeError::InvalidArgument {
            name: "items",
            reason: format!("too many todo items (max {MAX_TODO_ITEMS})"),
        });
    }
    let mut rows = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let label = item
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ToolDescribeError::InvalidArgument {
                name: "items",
                reason: format!("items[{idx}].label must be a non-empty string"),
            })?;
        let status_raw = item
            .get("status")
            .and_then(Value::as_str)
            .map(str::trim)
            .ok_or_else(|| ToolDescribeError::InvalidArgument {
                name: "items",
                reason: format!("items[{idx}].status must be a string"),
            })?;
        let status = match status_raw {
            "pending" => TodoStatus::Pending,
            "in_progress" => TodoStatus::InProgress,
            "completed" => TodoStatus::Completed,
            other => {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "items",
                    reason: format!(
                        "items[{idx}].status `{other}` must be one of pending, in_progress, completed"
                    ),
                });
            }
        };
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("todo-{}", idx + 1));
        rows.push(TodoItem {
            id,
            label: label.chars().take(240).collect(),
            status,
        });
    }
    Ok(rows)
}

impl Tool for TodoTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::ReadFs
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Sequential
    }

    fn describe(&self, args: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let rows = parse_todo_items(args)?;
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            vec![format!("checklist:{} items", rows.len())],
            args,
        ))
    }

    fn execute(
        &self,
        args: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&args) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            if *cancel.borrow() {
                return ToolOutput::err("cancelled");
            }
            let rows = match parse_todo_items(&args) {
                Ok(r) => r,
                Err(e) => return ToolOutput::err(format!("invalid arguments: {e}")),
            };
            {
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                *guard = rows.clone();
            }
            let summary = json!({
                "ok": true,
                "count": rows.len(),
                "items": rows,
            });
            ToolOutput::ok(summary.to_string(), false)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_policy::policy::{Allowlist, ExecutionRole, PolicyCeiling, StaticPolicyGate};

    #[test]
    fn validates_and_parses_checklist_items() {
        let parsed = parse_todo_items(&json!({
            "items": [
                { "label": "Inspect runtime", "status": "completed" },
                { "id": "step-2", "label": "Add tests", "status": "in_progress" }
            ]
        }))
        .expect("valid items");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "todo-1");
        assert_eq!(parsed[0].label, "Inspect runtime");
        assert_eq!(parsed[0].status, TodoStatus::Completed);
        assert_eq!(parsed[1].id, "step-2");
        assert_eq!(parsed[1].status, TodoStatus::InProgress);

        assert!(
            parse_todo_items(&json!({ "items": [{ "label": "", "status": "pending" }] })).is_err()
        );
        assert!(
            parse_todo_items(&json!({ "items": [{ "label": "x", "status": "bogus" }] })).is_err()
        );
    }

    #[tokio::test]
    async fn execute_replaces_shared_checklist_and_respects_cancellation() {
        let state = Arc::new(Mutex::new(Vec::new()));
        let tool = TodoTool::new(Arc::clone(&state));
        let gate: Arc<dyn PolicyGate> = Arc::new(StaticPolicyGate::new(
            PolicyCeiling::try_new(
                ExecutionRole::Worker,
                vec![EffectClass::ReadFs],
                Allowlist::Only(vec![TODO_TOOL_NAME.to_owned()]),
                Allowlist::Any,
                Allowlist::Any,
                None,
                0,
            )
            .unwrap(),
            1,
        ));

        let args = json!({
            "items": [
                { "id": "s1", "label": "Build harness", "status": "completed" },
                { "label": "Run clippy", "status": "pending" }
            ]
        });
        let permit = gate.authorize(&tool.describe(&args).unwrap()).unwrap();
        let (tx, cancel) = watch::channel(false);
        let out = tool
            .execute(args.clone(), permit, Arc::clone(&gate), cancel.clone())
            .await;
        assert!(!out.is_error(), "unexpected error: {}", out.text());
        assert_eq!(tool.snapshot().len(), 2);
        assert_eq!(tool.snapshot()[1].id, "todo-2");

        // Cancelled call returns error without mutating state.
        let _ = tx.send(true);
        let permit2 = gate.authorize(&tool.describe(&args).unwrap()).unwrap();
        let cancelled = tool.execute(args, permit2, gate, cancel).await;
        assert!(cancelled.is_error());
        assert_eq!(cancelled.text(), "cancelled");
    }
}
