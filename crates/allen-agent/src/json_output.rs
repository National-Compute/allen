//! Structured JSON final-answer verification (`JsonOutputCheck`) and object extraction.
//!
//! Complements out-of-band [`allen_runtime::decide()`] by enforcing that a multi-turn,
//! tool-using [`crate::Agent::run`] / [`crate::AgentSession::send`] finishes with a valid JSON
//! object (optionally checking required top-level keys or a custom validator closure), retrying
//! with corrective guidance up to a bounded number of attempts.

use allen_model::provider::CompletionResponse;
use allen_runtime::{AnswerCheckVerdict, FinalAnswerCheck};
use serde_json::Value;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const DEFAULT_MAX_RETRIES: usize = 1;

type JsonValidatorFn = Arc<dyn Fn(&Value) -> Result<(), String> + Send + Sync>;

/// Extracts the first valid JSON object (`{ ... }`) from raw model text, a Markdown fenced
/// ```` ```json ```` / ```` ``` ```` block, or an embedded balanced `{ ... }` span.
///
/// Returns `None` if no valid JSON object can be parsed.
///
/// # Examples
///
/// ```rust
/// use allen_agent::json_output::extract_json_object;
///
/// let fenced = "Summary:\n```json\n{\"status\": \"ok\", \"count\": 2}\n```\n";
/// let val = extract_json_object(fenced).unwrap();
/// assert_eq!(val["status"], "ok");
/// assert_eq!(val["count"], 2);
/// ```
#[must_use]
pub fn extract_json_object(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && val.is_object()
    {
        return Some(val);
    }

    // Check Markdown code fences first so prose with stray braces does not shadow a fenced block.
    // Closing fences must appear at the start of a line so triple backticks inside JSON strings
    // do not prematurely truncate the block.
    let mut rest = trimmed;
    while let Some(fence_start) = rest.find("```") {
        let after_ticks = &rest[fence_start + 3..];
        let Some(nl) = after_ticks.find('\n') else {
            break;
        };
        let body = &after_ticks[nl + 1..];
        let mut close_pos = None;
        let mut scan_offset = 0usize;
        for line in body.split_inclusive('\n') {
            let line_trimmed = line.trim_start();
            if line_trimmed.starts_with("```") && line_trimmed[3..].trim().is_empty() {
                close_pos = Some((scan_offset, scan_offset + line.len()));
                break;
            }
            scan_offset += line.len();
        }
        let Some((fence_end, after_fence)) = close_pos else {
            break;
        };
        let candidate = body[..fence_end].trim();
        if let Ok(val) = serde_json::from_str::<Value>(candidate)
            && val.is_object()
        {
            return Some(val);
        }
        rest = &body[after_fence..];
    }

    // Fallback: single-pass O(N) balanced `{ ... }` scan outside JSON string literals.
    // Raw newlines cannot appear inside valid JSON strings (RFC 8259), so a stray unclosed quote
    // in prose resets at `\n`. If a same-line stray quote inside an earlier `{ ... }` still hides
    // a later JSON object, a second O(N) structural brace pass recovers it cleanly.
    let bytes = trimmed.as_bytes();
    for track_strings in [true, false] {
        let mut open_stack: Vec<usize> = Vec::new();
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut in_str = false;
        let mut escaped = false;
        for (i, &b) in bytes.iter().enumerate() {
            if track_strings && in_str {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' || b == b'\n' {
                    in_str = false;
                }
                continue;
            }
            match b {
                b'"' if track_strings && !open_stack.is_empty() => in_str = true,
                b'{' => open_stack.push(i),
                b'}' => {
                    if let Some(start) = open_stack.pop() {
                        spans.push((start, i));
                    }
                }
                _ => {}
            }
        }
        // Check earliest-starting, outermost spans first.
        spans.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
        for (start, end) in spans {
            if let Ok(val) = serde_json::from_str::<Value>(&trimmed[start..=end])
                && val.is_object()
            {
                return Some(val);
            }
        }
    }
    None
}

/// [`FinalAnswerCheck`] enforcing that a session's final tool-free response parses as a JSON
/// object satisfying optional required keys and a custom validator closure.
///
/// Retries at most [`Self::with_max_retries`] times (default `1`) before allowing completion so
/// malformed model output cannot cause an infinite loop.
///
/// # Examples
///
/// ```rust
/// use allen_agent::json_output::JsonOutputCheck;
///
/// let check = JsonOutputCheck::new()
///     .with_required_keys(["summary", "findings"])
///     .with_max_retries(1);
/// assert_eq!(check.max_retries(), 1);
/// ```
pub struct JsonOutputCheck {
    required_keys: Vec<String>,
    validator: Option<JsonValidatorFn>,
    max_retries: usize,
    retry_prompt: Option<String>,
    attempts: AtomicUsize,
}

impl Default for JsonOutputCheck {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for JsonOutputCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonOutputCheck")
            .field("required_keys", &self.required_keys)
            .field("has_validator", &self.validator.is_some())
            .field("max_retries", &self.max_retries)
            .field("attempts", &self.attempts.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl JsonOutputCheck {
    /// Creates a [`JsonOutputCheck`] requiring any valid JSON object with `1` retry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            required_keys: Vec::new(),
            validator: None,
            max_retries: DEFAULT_MAX_RETRIES,
            retry_prompt: None,
            attempts: AtomicUsize::new(0),
        }
    }

    /// Requires every key in `keys` to be present at the top level of the parsed JSON object.
    #[must_use]
    pub fn with_required_keys<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.required_keys = keys.into_iter().map(Into::into).collect();
        self
    }

    /// Installs a custom validator evaluated on the parsed JSON object after required-key checks.
    #[must_use]
    pub fn with_validator<F>(mut self, validator: F) -> Self
    where
        F: Fn(&Value) -> Result<(), String> + Send + Sync + 'static,
    {
        self.validator = Some(Arc::new(validator));
        self
    }

    /// Overrides the maximum number of corrective retry prompts (default `1`).
    #[must_use]
    pub const fn with_max_retries(mut self, max_retries: usize) -> Self {
        self.max_retries = max_retries;
        self
    }

    /// Overrides the corrective prompt sent when validation fails.
    #[must_use]
    pub fn with_retry_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.retry_prompt = Some(prompt.into());
        self
    }

    /// Returns the configured retry cap.
    #[must_use]
    pub const fn max_retries(&self) -> usize {
        self.max_retries
    }

    /// Resets the internal retry counter so the same check instance can be reused cleanly.
    pub fn reset(&self) {
        self.attempts.store(0, Ordering::SeqCst);
    }

    fn validate_text(&self, text: &str) -> Result<(), String> {
        let Some(val) = extract_json_object(text) else {
            return Err("response did not contain a valid JSON object".to_owned());
        };
        let Some(obj) = val.as_object() else {
            return Err("parsed JSON value was not an object".to_owned());
        };
        let missing: Vec<&str> = self
            .required_keys
            .iter()
            .filter(|k| !obj.contains_key(k.as_str()))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "JSON object missing required top-level key(s): {}",
                missing.join(", ")
            ));
        }
        if let Some(ref validator) = self.validator {
            validator(&val)?;
        }
        Ok(())
    }
}

impl FinalAnswerCheck for JsonOutputCheck {
    fn check(&self, response: &CompletionResponse) -> AnswerCheckVerdict {
        let final_text = response.text();
        match self.validate_text(&final_text) {
            Ok(()) => {
                self.attempts.store(0, Ordering::SeqCst);
                AnswerCheckVerdict::Complete
            }
            Err(reason) => {
                let prev = self.attempts.fetch_add(1, Ordering::SeqCst);
                if prev >= self.max_retries {
                    self.attempts.store(0, Ordering::SeqCst);
                    AnswerCheckVerdict::Complete
                } else if let Some(ref custom) = self.retry_prompt {
                    AnswerCheckVerdict::RetryWithPrompt(format!(
                        "{custom}\n\nValidation error: {reason}"
                    ))
                } else {
                    let keys_note = if self.required_keys.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " Include required top-level keys: {}.",
                            self.required_keys.join(", ")
                        )
                    };
                    AnswerCheckVerdict::RetryWithPrompt(format!(
                        "Your previous final response failed JSON validation ({reason}). Respond now with a single valid JSON object only (no surrounding prose).{keys_note}"
                    ))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_model::provider::StopReason;
    use allen_types::money::TokenUsage;
    use allen_types::session::ContentBlock;

    fn resp(text: &str) -> CompletionResponse {
        CompletionResponse {
            content: vec![ContentBlock::text(text)],
            stop_reason: StopReason::Stop,
            usage: TokenUsage::default(),
            reported_cost: None,
            answering_provider: None,
            model_id: "test-model".to_owned(),
        }
    }

    #[test]
    fn extract_json_object_handles_raw_fenced_embedded_and_escapes() {
        assert_eq!(extract_json_object(""), None);
        assert_eq!(extract_json_object("[1, 2, 3]"), None);
        assert_eq!(
            extract_json_object(r#"{"ok": true}"#).unwrap()["ok"],
            Value::Bool(true)
        );
        assert_eq!(
            extract_json_object("Here is the report:\n```json\n{\"items\": [\"a}b\"]}\n```")
                .unwrap()["items"][0],
            "a}b"
        );
        assert_eq!(
            extract_json_object("Prefix text {\"nested\": {\"msg\": \"brace } inside\"}} suffix")
                .unwrap()["nested"]["msg"],
            "brace } inside"
        );
    }

    #[test]
    fn json_output_check_validates_keys_custom_rule_and_bounds_retries() {
        let check = JsonOutputCheck::new()
            .with_required_keys(["summary", "findings"])
            .with_validator(|v| {
                if v["findings"].is_array() {
                    Ok(())
                } else {
                    Err("`findings` must be an array".to_owned())
                }
            })
            .with_max_retries(1);

        let r1 = check.check(&resp("plain prose without json"));
        assert!(matches!(r1, AnswerCheckVerdict::RetryWithPrompt(ref m) if m.contains("JSON")));

        // Second invalid response hits max_retries = 1 and completes rather than looping forever.
        let r2 = check.check(&resp(r#"{"summary": "ok", "findings": "not-array"}"#));
        assert_eq!(r2, AnswerCheckVerdict::Complete);

        check.reset();
        let ok = check.check(&resp(r#"{"summary": "clean", "findings": []}"#));
        assert_eq!(ok, AnswerCheckVerdict::Complete);
    }

    #[test]
    fn json_output_check_resets_between_turns_and_extracts_embedded_fences_in_linear_time() {
        // 1. Embedded triple backticks inside a JSON string value do not truncate fenced extraction.
        let fenced =
            "```json\n{\"snippet\": \"use ```rust\\nfn main() {}\\n``` here\", \"ok\": true}\n```";
        let extracted = extract_json_object(fenced).expect("fenced JSON with inner backticks");
        assert_eq!(extracted["ok"], Value::Bool(true));

        // 2. Leading stray quote or unmatched `{` (including unclosed quote inside earlier `{ ... }`)
        //    does not suppress a valid JSON object, and 100,000 unmatched `{` completes in linear time.
        assert_eq!(
            extract_json_object("He said \"hello: { unmatched {\"ok\": true}").unwrap()["ok"],
            Value::Bool(true)
        );
        assert_eq!(
            extract_json_object("prefix { invalid \"unclosed quote } followed by {\"ok\": true}")
                .unwrap()["ok"],
            Value::Bool(true)
        );
        let pathological = "{".repeat(100_000);
        let start = std::time::Instant::now();
        assert_eq!(extract_json_object(&pathological), None);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "extract_json_object must run in linear time"
        );

        // 3. JsonOutputCheck auto-resets its retry counter after completing a turn so subsequent
        //    turns on the same Agent/AgentSession retain their full retry allowance.
        let check = JsonOutputCheck::new().with_max_retries(1);
        assert!(matches!(
            check.check(&resp("bad turn 1")),
            AnswerCheckVerdict::RetryWithPrompt(_)
        ));
        assert_eq!(
            check.check(&resp("still bad turn 1")),
            AnswerCheckVerdict::Complete
        );
        // Next turn must get its retry again without manual reset().
        assert!(matches!(
            check.check(&resp("bad turn 2")),
            AnswerCheckVerdict::RetryWithPrompt(_)
        ));
        assert_eq!(
            check.check(&resp(r#"{"ok": true}"#)),
            AnswerCheckVerdict::Complete
        );
        assert!(matches!(
            check.check(&resp("bad turn 3")),
            AnswerCheckVerdict::RetryWithPrompt(_)
        ));
    }
}
