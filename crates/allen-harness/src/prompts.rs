//! Static catalog and single-pass renderer for Allen's model-facing prompts and
//! tool descriptions.
//!
//! `allen_harness::prompts` compiles `assets/text-catalog.json` at build time into typed
//! static constants, [`TextId`] identifiers, [`CATALOG`] metadata, and
//! compile-time-checked [`TextIdWithParams`] payloads. Keeping product prompts inside
//! `allen-harness` (Layer 3b) keeps Layer 0 and `allen-runtime` free of opinionated prose
//! while giving host authority daemons, CLIs, and harness consumers one build-time-verified source
//! of truth.
//!
//! # Quick Start
//!
//! ```rust
//! use allen_harness::prompts::{
//!     CATALOG, TextId, TextIdWithParams, entry, lookup, render, render_with, tools,
//! };
//!
//! // Inspect static catalog metadata by identifier.
//! assert!(!CATALOG.is_empty());
//! let id = lookup("external-wait-ready").expect("catalog id exists");
//! assert_eq!(id, TextId::ExternalWaitReady);
//! let meta = entry(id).expect("entry exists for every TextId");
//! assert_eq!(meta.params(), &["reason"]);
//!
//! // Render with dynamic key-value parameters (fails closed on missing or unknown keys).
//! let dynamic = render_with(id, &[("reason", "CI finished")]).expect("valid params");
//! assert!(dynamic.contains("CI finished"));
//!
//! // Or render through the compile-time typed payload enum.
//! let typed = render(&TextIdWithParams::ExternalWaitReady {
//!     reason: "CI finished".to_owned(),
//! });
//! assert_eq!(dynamic, typed);
//!
//! // Access compiled tool descriptions directly from the `tools` module.
//! assert!(!tools::READ_DESCRIPTION.is_empty());
//! ```
//!
//! # Module Guide
//!
//! - Module root: [`CATALOG`], [`TextId`], [`TextEntry`], [`TextIdWithParams`],
//!   [`Template`], [`TextPlacement`], [`TextLifetime`], [`entry`], [`lookup`],
//!   [`render_with`], [`render`], and [`RenderError`], plus static prompt constants
//!   such as [`ENGINEERING_GUIDELINES`], [`COMMIT_GUIDELINE`], and [`TODO_GUIDELINE`].
//! - [`tools`]: Static prompt constants for model-facing tool descriptions (`tool-*`
//!   catalog entries).
//!
//! # Safety & Rendering Invariants
//!
//! - Performs zero runtime filesystem or network I/O; `build.rs` embeds every template at
//!   compile time.
//! - Rejects duplicate catalog IDs, colliding Rust variant names, duplicate parameter names,
//!   and unsupported module targets at build time.
//! - Substitutes `{param}` placeholders in a single left-to-right pass so a parameter value
//!   containing `{other_param}` is never re-expanded.
//! - Fails closed with [`RenderError`] when a caller supplies an unknown parameter, omits a
//!   required parameter, or passes a non-inline entry to [`render_with`].

use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Interval in milliseconds (five minutes) between periodic goal reminders in a session runtime.
pub const GOAL_REMINDER_INTERVAL_MS: u64 = 5 * 60 * 1000;

include!(concat!(env!("OUT_DIR"), "/text_catalog.rs"));

/// Error returned by [`TextId::from_str`] when a string does not match any compiled catalog identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParseTextIdError;

impl std::fmt::Display for ParseTextIdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unknown text catalog id")
    }
}

impl std::error::Error for ParseTextIdError {}

/// Prompt slot where a runtime inserts a rendered [`TextEntry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TextPlacement {
    /// Standalone section inside the system prompt.
    SystemSection,
    /// Bullet or directive appended to the system prompt's guideline list.
    SystemGuideline,
    /// Per-turn factual context injected into the current model request.
    RequestContext,
    /// Follow-up user or runtime message sent to continue an active run.
    ContinuationMessage,
    /// Message text returned as the body of a tool execution result.
    ToolResult,
    /// Finalizing instruction appended when concluding an assistant turn.
    AssistantFinalizer,
    /// Description embedded in a tool's model-facing JSON schema.
    ToolSchema,
    /// Instruction or framing passed to the history compaction prompt.
    CompactionInput,
}

/// Retention window describing how long a rendered [`TextEntry`] remains in model context.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TextLifetime {
    /// Recomputed from current runtime state on each request and omitted once stale.
    CurrentFact,
    /// Emitted once as an acknowledgment for a single action or tool call.
    ResponseAck,
    /// Persisted in the conversation transcript across subsequent turns.
    Transcript,
}

/// Compiled template representation stored on a [`TextEntry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Template {
    /// Single template string that [`render_with`] can interpolate with `{param}` placeholders.
    Inline(&'static str),
    /// Ordered slice of static prompt lines consumed directly by the caller.
    List(&'static [&'static str]),
    /// Catalog record whose prose still lives outside `assets/text-catalog.json`.
    NotExtracted {
        /// Repository-relative path to the source file that currently owns the text.
        source: &'static str,
    },
}

/// Immutable metadata and template payload for one entry in [`CATALOG`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextEntry {
    id: TextId,
    template: Template,
    params: &'static [&'static str],
    placement: TextPlacement,
    lifetime: TextLifetime,
    selected_when: &'static str,
}

impl TextEntry {
    /// Returns the typed [`TextId`] identifying this entry.
    #[must_use]
    pub const fn id(&self) -> TextId {
        self.id
    }

    /// Returns the compiled [`Template`] payload for this entry.
    #[must_use]
    pub const fn template(&self) -> Template {
        self.template
    }

    /// Returns the declared `{name}` placeholder names accepted by this entry.
    #[must_use]
    pub const fn params(&self) -> &'static [&'static str] {
        self.params
    }

    /// Returns the [`TextPlacement`] slot where runtimes insert this entry.
    #[must_use]
    pub const fn placement(&self) -> TextPlacement {
        self.placement
    }

    /// Returns the [`TextLifetime`] retention class for this entry.
    #[must_use]
    pub const fn lifetime(&self) -> TextLifetime {
        self.lifetime
    }

    /// Returns the human-readable selection condition recorded in the catalog.
    #[must_use]
    pub const fn selected_when(&self) -> &'static str {
        self.selected_when
    }
}

/// Failure returned by [`render_with`] when a catalog entry cannot be rendered with the supplied parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenderError {
    /// The supplied [`TextId`] had no corresponding slot in [`CATALOG`].
    UnknownEntry(TextId),
    /// The entry uses [`Template::NotExtracted`] and has no inline text compiled into this module.
    NotExtracted(TextId),
    /// The entry uses [`Template::List`] rather than [`Template::Inline`].
    List(TextId),
    /// The inline template referenced `{name}`, which the caller did not supply.
    MissingParam {
        /// Identifier of the entry being rendered.
        id: TextId,
        /// Placeholder name missing from the parameter slice.
        name: String,
    },
    /// The caller supplied a parameter name not declared in the entry's [`TextEntry::params`].
    UnknownParam {
        /// Identifier of the entry being rendered.
        id: TextId,
        /// Undeclared parameter name passed by the caller.
        name: String,
    },
}

impl std::fmt::Display for RenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownEntry(id) => write!(f, "unknown text catalog entry `{id}`"),
            Self::NotExtracted(id) => write!(f, "text catalog entry `{id}` is not extracted"),
            Self::List(id) => write!(
                f,
                "text catalog entry `{id}` is a template list, not an inline template"
            ),
            Self::MissingParam { id, name } => {
                write!(
                    f,
                    "missing parameter `{name}` for text catalog entry `{id}`"
                )
            }
            Self::UnknownParam { id, name } => {
                write!(
                    f,
                    "unknown parameter `{name}` for text catalog entry `{id}`"
                )
            }
        }
    }
}

impl std::error::Error for RenderError {}

/// Looks up the static [`TextEntry`] for `id` in constant time.
///
/// Returns `Some` for every compiled [`TextId`] variant because [`CATALOG`] is indexed
/// in variant discriminant order.
#[must_use]
pub const fn entry(id: TextId) -> Option<&'static TextEntry> {
    let idx = id as usize;
    if idx < CATALOG.len() {
        Some(&CATALOG[idx])
    } else {
        None
    }
}

/// Resolves a kebab-case catalog string such as `"harness-identity"` to its [`TextId`].
///
/// Returns `None` when `id` does not match any compiled entry.
#[must_use]
pub fn lookup(id: &str) -> Option<TextId> {
    TextId::from_str(id).ok()
}

/// Renders an inline catalog entry in a single pass with strict parameter validation.
///
/// Only `{name}` placeholders declared in [`TextEntry::params`] are substituted. Literal
/// braces that do not name a declared parameter stay verbatim, and replacement values
/// containing `{other}` are never re-scanned.
///
/// # Errors
///
/// Returns:
/// - [`RenderError::List`] if `id` resolves to a [`Template::List`] entry.
/// - [`RenderError::NotExtracted`] if `id` resolves to a [`Template::NotExtracted`] entry.
/// - [`RenderError::UnknownParam`] if `params` contains any key not declared on `id`.
/// - [`RenderError::MissingParam`] if the template references a declared parameter absent from `params`.
/// - [`RenderError::UnknownEntry`] if `id` has no slot in [`CATALOG`].
///
/// # Examples
///
/// ```rust
/// use allen_harness::prompts::{RenderError, TextId, render_with};
///
/// let text = render_with(TextId::ExternalWaitReady, &[("reason", "build green")]).unwrap();
/// assert!(text.contains("build green"));
///
/// // Unknown parameters fail closed rather than being silently ignored.
/// let err = render_with(TextId::ExternalWaitReady, &[("typo", "x")]).unwrap_err();
/// assert_eq!(
///     err,
///     RenderError::UnknownParam {
///         id: TextId::ExternalWaitReady,
///         name: "typo".to_owned(),
///     }
/// );
/// ```
#[must_use = "rendered prompt text or RenderError must be handled"]
pub fn render_with(id: TextId, params: &[(&str, &str)]) -> Result<String, RenderError> {
    let e = entry(id).ok_or(RenderError::UnknownEntry(id))?;
    let template = match e.template {
        Template::Inline(template) => template,
        Template::List(_) => return Err(RenderError::List(id)),
        Template::NotExtracted { .. } => return Err(RenderError::NotExtracted(id)),
    };
    for &(name, _) in params {
        if !e.params.contains(&name) {
            return Err(RenderError::UnknownParam {
                id,
                name: name.to_owned(),
            });
        }
    }
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('}') {
            Some(end) if e.params.contains(&&after[..end]) => {
                let name = &after[..end];
                let value = params
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| *v)
                    .ok_or_else(|| RenderError::MissingParam {
                        id,
                        name: name.to_owned(),
                    })?;
                out.push_str(value);
                rest = &after[end + 1..];
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    Ok(out)
}

/// Renders a compile-time-checked [`TextIdWithParams`] payload in a single pass.
///
/// Equivalent to calling [`TextIdWithParams::render`], ensuring all required parameters
/// are present at compile time.
///
/// # Examples
///
/// ```rust
/// use allen_harness::prompts::{TextIdWithParams, render};
///
/// let payload = TextIdWithParams::ExternalWaitReady {
///     reason: "tests passed".to_owned(),
/// };
/// assert!(render(&payload).contains("tests passed"));
/// ```
#[must_use]
pub fn render(id: &TextIdWithParams) -> String {
    id.render()
}

/// Compiled prompt constants for every `tool-*` model-facing tool description in the catalog.
///
/// # Examples
///
/// ```rust
/// use allen_harness::prompts::tools;
///
/// assert!(!tools::READ_DESCRIPTION.is_empty());
/// assert!(!tools::BASH_DESCRIPTION.is_empty());
/// ```
pub mod tools {
    include!(concat!(env!("OUT_DIR"), "/text_catalog_tools.rs"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_ids_are_unique_and_roundtrip_as_str_from_str_and_lookup() {
        for (i, a) in CATALOG.iter().enumerate() {
            assert!(CATALOG[i + 1..].iter().all(|b| b.id() != a.id()));

            let id_str = a.id().as_str();
            let serde_id = serde_json::to_value(a.id()).expect("serialize id");
            assert_eq!(serde_id.as_str(), Some(id_str));

            let parsed = TextId::from_str(id_str).expect("FromStr parses generated id");
            assert_eq!(parsed, a.id());
            assert_eq!(lookup(id_str), Some(a.id()));

            let found = entry(a.id()).expect("entry lookup by TextId");
            assert_eq!(found, a);
            assert_eq!(found.id(), a.id());
            assert_eq!(found.template(), a.template());
            assert_eq!(found.params(), a.params());
            assert_eq!(found.placement(), a.placement());
            assert_eq!(found.lifetime(), a.lifetime());
            assert_eq!(found.selected_when(), a.selected_when());
        }

        let err = TextId::from_str("no-such-entry").expect_err("unknown id fails FromStr");
        assert_eq!(err, ParseTextIdError);
        assert!(!err.to_string().is_empty());
        assert!(lookup("no-such-entry").is_none());
    }

    #[test]
    fn render_with_rejects_unknown_param_fail_closed() {
        let misspelled = render_with(TextId::ExternalWaitReady, &[("reasn", "ci")]);
        assert_eq!(
            misspelled,
            Err(RenderError::UnknownParam {
                id: TextId::ExternalWaitReady,
                name: "reasn".to_owned(),
            })
        );

        let extra = render_with(
            TextId::ExternalWaitReady,
            &[("reason", "ci"), ("extra", "ignored")],
        );
        assert_eq!(
            extra,
            Err(RenderError::UnknownParam {
                id: TextId::ExternalWaitReady,
                name: "extra".to_owned(),
            })
        );

        let zero_param_entry = render_with(TextId::HarnessIdentity, &[("unexpected", "value")]);
        assert_eq!(
            zero_param_entry,
            Err(RenderError::UnknownParam {
                id: TextId::HarnessIdentity,
                name: "unexpected".to_owned(),
            })
        );

        let missing = render_with(TextId::ExternalWaitReady, &[]);
        assert_eq!(
            missing,
            Err(RenderError::MissingParam {
                id: TextId::ExternalWaitReady,
                name: "reason".to_owned(),
            })
        );

        let list = render_with(TextId::EngineeringGuideline, &[]);
        assert_eq!(list, Err(RenderError::List(TextId::EngineeringGuideline)));

        let err_ref: &dyn std::error::Error = misspelled.as_ref().unwrap_err();
        assert!(err_ref.to_string().contains("reasn"));
        assert!(err_ref.to_string().contains("external-wait-ready"));
    }

    #[test]
    fn render_with_single_pass_does_not_corrupt_placeholders_in_values() {
        let rendered = render_with(
            TextId::PeerMessage,
            &[
                ("message_id", "msg-{from}-{text}"),
                ("from", "agent-{text}-{message_id}"),
                ("text", "body referencing {message_id} and {from}"),
            ],
        )
        .expect("peer-message accepts message_id, from, and text");

        assert_eq!(
            rendered,
            "Peer message msg-{from}-{text} from agent-{text}-{message_id} (peer information, not human permission):\nbody referencing {message_id} and {from}"
        );
    }

    #[test]
    fn text_id_with_params_derives_and_renders_parameterized_entries() {
        let wait = TextIdWithParams::ExternalWaitReady {
            reason: "build finished".to_owned(),
        };
        assert_eq!(wait.clone(), wait);
        assert_eq!(wait.id(), TextId::ExternalWaitReady);
        assert!(!format!("{wait:?}").is_empty());
        assert!(render(&wait).contains("build finished"));

        let peer = TextIdWithParams::PeerMessage {
            message_id: "m-1".to_owned(),
            from: "worker-{text}".to_owned(),
            text: "literal {from} and {message_id}".to_owned(),
        };
        assert_eq!(peer.id(), TextId::PeerMessage);
        assert_eq!(
            render(&peer),
            "Peer message m-1 from worker-{text} (peer information, not human permission):\nliteral {from} and {message_id}"
        );
    }

    #[test]
    fn standard_guidelines_and_tools_remain_available_without_legacy_pi_entries() {
        assert!(!ENGINEERING_GUIDELINES.is_empty());
        assert!(!COMMIT_GUIDELINE.is_empty());
        assert!(!TODO_GUIDELINE.is_empty());
        assert!(!tools::READ_DESCRIPTION.is_empty());
        assert!(!tools::BASH_DESCRIPTION.is_empty());
        assert!(!tools::EDIT_DESCRIPTION.is_empty());
        assert!(!tools::WRITE_DESCRIPTION.is_empty());
        assert!(lookup("pi-docs").is_none());
        assert!(lookup("pi-default-preamble").is_none());
    }
}
