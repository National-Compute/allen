//! Read-only paginated transcript history query and response types.
//!
//! Each query carries an observed [`NativeStateView`] anchor rather than a permission grant;
//! when the anchor changes, clients restart pagination from the first page.
use crate::contracts::{NativeStateView, SessionId};
use crate::native_console::{NativeId, NativeJson, NativeNullable, NativeText};
use serde::{Deserialize, Deserializer, Serialize};

/// Pagination traversal direction relative to the query cursor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NativeHistoryDirection {
    /// Walks chronologically forward toward newer transcript entries.
    Forward,
    /// Walks chronologically backward toward older transcript entries.
    Backward,
}

/// Validated page size bounded between 1 and 100 entries inclusive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(try_from = "u16", into = "u16")]
#[cfg_attr(feature = "schemars", schemars(extend("minimum" = 1, "maximum" = 100)))]
pub struct NativeHistoryLimit(u16);
impl TryFrom<u16> for NativeHistoryLimit {
    type Error = String;
    fn try_from(value: u16) -> Result<Self, Self::Error> {
        if !(1..=100).contains(&value) {
            return Err("history page size must be 1–100".into());
        }
        Ok(Self(value))
    }
}
impl From<NativeHistoryLimit> for u16 {
    fn from(value: NativeHistoryLimit) -> Self {
        value.0
    }
}

/// Request for one page of committed transcript entries from a session.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeHistoryQuery {
    /// Target session whose transcript branch is read.
    pub session_id: SessionId,
    /// Observed native state anchor captured from the latest session snapshot.
    pub anchor: NativeStateView,
    /// Opaque pagination cursor returned by a previous page, or `None` for the first page.
    pub cursor: Option<NativeText>,
    /// Chronological direction in which to scan entries.
    pub direction: NativeHistoryDirection,
    /// Maximum number of entries to return (`1..=100`).
    pub limit: NativeHistoryLimit,
}

/// Paginated slice of projected transcript entries returned by [`crate::protocol::Response::NativeHistory`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NativeHistoryPage {
    /// Native state anchor against which this page was read.
    pub anchor: NativeStateView,
    /// Traversal direction applied to construct `entries`.
    pub direction: NativeHistoryDirection,
    /// Projected transcript entries in this page (at most 100 items).
    #[cfg_attr(feature = "schemars", schemars(length(max = 100)))]
    pub entries: Vec<NativeHistoryEntry>,
    /// Optional in-flight streaming entry that is not yet committed to the branch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_entry: Option<NativeHistoryEntry>,
    /// Cursor to pass on the next [`NativeHistoryQuery`], or `None` when no more entries remain.
    pub next_cursor: Option<NativeText>,
    /// Active branch leaf entry ID at the time the page was built, if any.
    pub leaf_id: Option<NativeId>,
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// Projected transcript entry safe for display surfaces.
///
/// Accepts only public console-projected fields; private instructions, raw provider
/// payloads, and internal locators are excluded from this contract.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeHistoryEntry {
    /// Unique identifier of this transcript entry.
    pub id: NativeId,
    /// Parent entry identifier on the session tree, or [`NativeNullable::Null`] for root entries.
    pub parent_id: NativeNullable<NativeId>,
    /// Entry discriminator (`"message"`, `"compaction"`, `"model_change"`, etc.).
    #[serde(rename = "type")]
    pub entry_type: NativeText,
    /// ISO-8601 or millisecond string timestamp recorded for the entry.
    pub timestamp: NativeText,
    /// Projected message object for conversational entries.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeJson"))]
    pub message: Option<NativeJson>,
    /// Compaction or branch summary text, when applicable.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeText"))]
    pub summary: Option<NativeText>,
    /// Custom entry subtype identifier for extension-emitted entries.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeText"))]
    pub custom_type: Option<NativeText>,
    /// Structured JSON payload attached to a custom entry.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeJson"))]
    pub data: Option<NativeJson>,
    /// Session rename title recorded by a session-info entry.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeText"))]
    pub name: Option<NativeText>,
    /// User-visible bookmark or branch label attached to the entry.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeText"))]
    pub label: Option<NativeText>,
    /// Model provider identifier recorded by a model-change entry.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeText"))]
    pub provider: Option<NativeText>,
    /// Model identifier recorded by a model-change entry.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeText"))]
    pub model_id: Option<NativeText>,
    /// Thinking effort level recorded by a thinking-level-change entry.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schemars", schemars(with = "NativeText"))]
    pub thinking_level: Option<NativeText>,
}
