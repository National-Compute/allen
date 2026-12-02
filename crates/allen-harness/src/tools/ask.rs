//! Structured human question dialog tool (`ask`).

use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
use allen_runtime::tools::{ExecutionMode, Tool, ToolDescribeError, ToolOutput};
use allen_types::tool::ToolDeclaration;
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use std::sync::Arc;

/// Canonical tool name registered for the interactive question dialog tool.
pub const ASK_TOOL_NAME: &str = "ask";
const MAX_QUESTIONS: usize = 6;
const MAX_PROMPT_BYTES: usize = 1_024;
const MAX_OPTIONS_PER_QUESTION: usize = 12;
const MAX_OPTION_BYTES: usize = 256;

/// Tool that validates and declares structured human-input questions (`ask`).
///
/// The model calls `ask` with 1 to 6 questions. During interactive execution,
/// [`allen_runtime::SessionRuntime`] configured with
/// `RuntimeOptions::with_dialog_tool_name("ask")` intercepts the validated call before
/// [`Tool::execute`] runs and pauses the turn until the user submits answers. Outside an
/// interactive runtime, [`Tool::execute`] returns a `dialog_unavailable` error instead of
/// fabricating an answer.
///
/// # Examples
///
/// ```rust
/// use allen_harness::tools::AskTool;
/// use allen_runtime::tools::Tool;
/// use serde_json::json;
///
/// let tool = AskTool::new();
/// let args = json!({
///     "questions": [
///         {
///             "id": "env",
///             "prompt": "Which environment should receive the migration?",
///             "options": ["staging", "production"],
///             "allow_other": false
///         }
///     ]
/// });
/// let descriptor = tool.describe(&args).expect("valid dialog payload");
/// assert_eq!(descriptor.targets(), &["dialog:env".to_owned()]);
/// ```
pub struct AskTool {
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl Default for AskTool {
    fn default() -> Self {
        Self::new()
    }
}

impl AskTool {
    /// Creates an [`AskTool`] with its JSON parameter schema and deterministic
    /// [`ToolIdentity`] digest.
    #[must_use]
    pub fn new() -> Self {
        let decl = ToolDeclaration {
            name: ASK_TOOL_NAME.to_owned(),
            description: "Ask the human user one or more concise, structured questions when a consequential decision or preference cannot be resolved by inspecting the workspace. Pauses execution until the user answers.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "questions": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_QUESTIONS,
                        "description": "Ordered list of 1 to 6 concise questions for the user",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": {
                                    "type": "string",
                                    "description": "Optional stable identifier for this question (defaults to q1, q2, ...)"
                                },
                                "prompt": {
                                    "type": "string",
                                    "description": "Clear, concise question text"
                                },
                                "options": {
                                    "type": "array",
                                    "maxItems": MAX_OPTIONS_PER_QUESTION,
                                    "items": { "type": "string" },
                                    "description": "Optional multiple-choice options; omit for free-text input"
                                },
                                "allow_other": {
                                    "type": "boolean",
                                    "description": "Whether the user may enter a custom response when options are provided"
                                }
                            },
                            "required": ["prompt"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["questions"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let ident = ToolIdentity {
            name: decl.name.clone(),
            implementation_id: "allen-harness::tools::ask".to_owned(),
            schema_sha256: decl.schema_sha256(),
        };
        Self { decl, ident }
    }
}

impl Tool for AskTool {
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

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let Some(arr) = arguments.get("questions").and_then(Value::as_array) else {
            return Err(ToolDescribeError::MissingArgument("questions"));
        };
        if arr.is_empty() || arr.len() > MAX_QUESTIONS {
            return Err(ToolDescribeError::InvalidArgument {
                name: "questions",
                reason: format!("must contain between 1 and {MAX_QUESTIONS} questions"),
            });
        }
        let mut targets = Vec::with_capacity(arr.len());
        let mut seen_ids = std::collections::HashSet::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let Some(obj) = item.as_object() else {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "questions",
                    reason: format!("question at index {idx} must be an object"),
                });
            };
            let Some(prompt) = obj.get("prompt").and_then(Value::as_str).map(str::trim) else {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "questions",
                    reason: format!("question at index {idx} requires a non-empty prompt string"),
                });
            };
            if prompt.is_empty() || prompt.len() > MAX_PROMPT_BYTES || prompt.contains('\0') {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "questions",
                    reason: format!(
                        "question prompt at index {idx} must be 1..={MAX_PROMPT_BYTES} bytes without NUL"
                    ),
                });
            }
            if let Some(id_val) = obj.get("id") {
                let Some(id_str) = id_val.as_str().map(str::trim) else {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "questions",
                        reason: format!("question id at index {idx} must be a string"),
                    });
                };
                if id_str.len() > 64 || id_str.contains('\0') {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "questions",
                        reason: format!("question id at index {idx} exceeds 64 bytes or has NUL"),
                    });
                }
            }
            let mut option_count = 0usize;
            if let Some(opts_val) = obj.get("options") {
                let Some(opts) = opts_val.as_array() else {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "questions",
                        reason: format!("options at index {idx} must be an array of strings"),
                    });
                };
                option_count = opts.len();
                if opts.len() > MAX_OPTIONS_PER_QUESTION {
                    return Err(ToolDescribeError::InvalidArgument {
                        name: "questions",
                        reason: format!(
                            "question at index {idx} has more than {MAX_OPTIONS_PER_QUESTION} options"
                        ),
                    });
                }
                for opt in opts {
                    let Some(s) = opt.as_str().map(str::trim) else {
                        return Err(ToolDescribeError::InvalidArgument {
                            name: "questions",
                            reason: format!("option at index {idx} must be a string"),
                        });
                    };
                    if s.is_empty() || s.len() > MAX_OPTION_BYTES || s.contains('\0') {
                        return Err(ToolDescribeError::InvalidArgument {
                            name: "questions",
                            reason: format!(
                                "option at index {idx} must be 1..={MAX_OPTION_BYTES} bytes without NUL"
                            ),
                        });
                    }
                }
            }
            if option_count == 0
                && obj
                    .get("allow_other")
                    .or_else(|| obj.get("allowOther"))
                    .and_then(Value::as_bool)
                    == Some(false)
            {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "questions",
                    reason: format!(
                        "question at index {idx} has no options and allow_other=false; provide options or allow_other=true"
                    ),
                });
            }
            let id = obj
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("q{}", idx + 1));
            if !seen_ids.insert(id.clone()) {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "questions",
                    reason: format!("duplicate question id `{id}`"),
                });
            }
            targets.push(format!("dialog:{id}"));
        }
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::ReadFs,
            targets,
            arguments,
        ))
    }

    fn execute(
        &self,
        _arguments: Value,
        _permit: Permit,
        _gate: Arc<dyn PolicyGate>,
        _cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        Box::pin(async {
            ToolOutput::err(
                "dialog_unavailable: Interactive question dialog is not active in this runtime.",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_policy::policy::{Allowlist, ExecutionRole, PolicyCeiling, StaticPolicyGate};
    use serde_json::json;

    #[test]
    fn describe_rejects_duplicate_explicit_and_implicit_question_ids() {
        let tool = AskTool::new();
        let explicit_dup = json!({
            "questions": [
                { "id": "env", "prompt": "First?" },
                { "id": "env", "prompt": "Second?" }
            ]
        });
        let err = tool.describe(&explicit_dup).unwrap_err();
        assert!(err.to_string().contains("duplicate question id"));

        // Explicit "q2" at index 0 collides with implicit default "q2" at index 1.
        let implicit_dup = json!({
            "questions": [
                { "id": "q2", "prompt": "First?" },
                { "prompt": "Second?" }
            ]
        });
        let err2 = tool.describe(&implicit_dup).unwrap_err();
        assert!(err2.to_string().contains("duplicate question id `q2`"));

        let valid = json!({
            "questions": [
                { "id": "env", "prompt": "Which env?" },
                { "prompt": "Notes?" }
            ]
        });
        assert!(tool.describe(&valid).is_ok());

        // Empty/omitted options with allow_other=false creates an unanswerable dialog -> must reject!
        let unanswerable = json!({
            "questions": [
                { "id": "branch", "prompt": "Which branch?", "allow_other": false }
            ]
        });
        let err3 = tool.describe(&unanswerable).unwrap_err();
        assert!(err3.to_string().contains("allow_other=false"));
    }

    #[tokio::test]
    async fn execute_returns_dialog_unavailable_when_not_intercepted() {
        let tool = AskTool::new();
        let gate = Arc::new(StaticPolicyGate::new(
            PolicyCeiling::try_new(
                ExecutionRole::Worker,
                vec![EffectClass::ReadFs],
                Allowlist::Only(vec![ASK_TOOL_NAME.to_owned()]),
                Allowlist::Any,
                Allowlist::Any,
                None,
                0,
            )
            .unwrap(),
            1,
        ));
        let args = json!({ "questions": [{ "prompt": "Proceed?" }] });
        let permit = gate.authorize(&tool.describe(&args).unwrap()).unwrap();
        let (_tx, cancel) = tokio::sync::watch::channel(false);
        let out = tool.execute(args, permit, gate, cancel).await;
        assert!(out.is_error());
        assert!(out.text().contains("dialog_unavailable"));
    }
}
