//! Validated entity identifiers, monotonic fencing epochs, and optimistic CAS revisions.
//!
//! Every string identifier ([`TenantId`], [`SessionId`], [`RunId`], [`CommandId`],
//! [`EntryId`], [`EffectId`], [`ModelId`], and [`ProviderId`]) enforces two
//! invariants at construction and during Serde deserialization: the value
//! contains at least one non-whitespace character and contains no NUL (`'\0'`)
//! byte.
//!
//! [`OwnerFence`] enforces single-writer lease fencing across crashes,
//! [`SessionRevision`] guards optimistic compare-and-swap writes on a session,
//! and [`ScopeEpochs`] separates normal turn activity from session-tree branch
//! switches.
//!
//! # Examples
//!
//! ```rust
//! use allen_types::ids::{OwnerFence, ScopeEpochs, SessionId, SessionRevision};
//!
//! let session = SessionId::try_new("sess-42")?;
//! assert_eq!(session.as_str(), "sess-42");
//!
//! let fence = OwnerFence::INITIAL.next().unwrap();
//! assert_eq!(fence.as_u64(), 2);
//!
//! let rev = SessionRevision::INITIAL.next().unwrap();
//! assert_eq!(rev.as_u64(), 1);
//!
//! let epochs = ScopeEpochs::new(0, 0).bump_activity().bump_branch();
//! assert_eq!(epochs.branch_epoch(), 1);
//! assert_eq!(epochs.activity_epoch(), 1);
//! # Ok::<(), allen_types::ids::InvalidIdError>(())
//! ```

use serde::{Deserialize, Serialize};
use std::fmt;
use std::num::NonZeroU64;
use std::str::FromStr;

/// Error returned when a caller constructs a string identifier from invalid text.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InvalidIdError {
    /// The input string is empty or contains only Unicode whitespace.
    Empty,
    /// The input string contains an interior NUL (`'\0'`) byte.
    ContainsNul,
}

impl fmt::Display for InvalidIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("identifier must not be empty or whitespace-only"),
            Self::ContainsNul => f.write_str("identifier must not contain NUL bytes"),
        }
    }
}

impl std::error::Error for InvalidIdError {}

macro_rules! string_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Validates and wraps `value` as an identifier.
            ///
            /// Preserves leading and trailing whitespace when the string also
            /// contains non-whitespace characters, so persisted identifiers
            /// round-trip byte-for-byte.
            ///
            /// # Errors
            ///
            /// Returns [`InvalidIdError::Empty`] if `value.trim().is_empty()`,
            /// or [`InvalidIdError::ContainsNul`] if `value` contains `'\0'`.
            pub fn try_new(value: impl Into<String>) -> Result<Self, InvalidIdError> {
                let value = value.into();
                if value.trim().is_empty() {
                    return Err(InvalidIdError::Empty);
                }
                if value.contains('\0') {
                    return Err(InvalidIdError::ContainsNul);
                }
                Ok(Self(value))
            }

            /// Borrows the underlying identifier string.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Consumes the wrapper and returns the underlying [`String`].
            #[must_use]
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidIdError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::try_new(value)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = InvalidIdError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::try_new(value)
            }
        }

        impl FromStr for $name {
            type Err = InvalidIdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::try_new(s)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

string_id!(
    /// Multi-tenant workspace scope carried by every persisted operation.
    ///
    /// Local single-host deployments use a fixed local tenant identifier;
    /// hosted deployments filter every store query and index by this value.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_types::ids::{InvalidIdError, TenantId};
    ///
    /// let tenant = TenantId::try_new("org-acme")?;
    /// assert_eq!(tenant.as_str(), "org-acme");
    /// assert_eq!(TenantId::try_new("   "), Err(InvalidIdError::Empty));
    /// assert_eq!(TenantId::try_new("org\0bad"), Err(InvalidIdError::ContainsNul));
    /// # Ok::<(), InvalidIdError>(())
    /// ```
    TenantId
);
string_id!(
    /// Durable session identifier addressed by interactive and batch callers.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_types::ids::SessionId;
    ///
    /// let id: SessionId = "sess-01".parse()?;
    /// assert_eq!(id.into_inner(), "sess-01");
    /// # Ok::<(), allen_types::ids::InvalidIdError>(())
    /// ```
    SessionId
);
string_id!(
    /// Execution run identifier bound to one ownership lease.
    RunId
);
string_id!(
    /// Idempotent client command identifier used for receipt deduplication and terminal settlement.
    CommandId
);
string_id!(
    /// Node identifier in a session's durable entry tree.
    EntryId
);
string_id!(
    /// External effect identifier in the crash-recoverable effect journal.
    EffectId
);
string_id!(
    /// Validated model identifier passed to providers, catalogs, and session checkpoints.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_types::ids::{InvalidIdError, ModelId};
    ///
    /// let model = ModelId::try_new("claude-sonnet-4-5")?;
    /// assert_eq!(model.as_str(), "claude-sonnet-4-5");
    /// assert_eq!(ModelId::try_new(""), Err(InvalidIdError::Empty));
    /// assert_eq!(ModelId::try_new("gpt\0bad"), Err(InvalidIdError::ContainsNul));
    /// # Ok::<(), InvalidIdError>(())
    /// ```
    ModelId
);
string_id!(
    /// Validated model-provider slug (for example `"anthropic"`, `"openai"`, or `"openrouter"`).
    ///
    /// # Examples
    ///
    /// ```rust
    /// use allen_types::ids::{InvalidIdError, ProviderId};
    ///
    /// let provider: ProviderId = "anthropic".parse()?;
    /// assert_eq!(provider.as_str(), "anthropic");
    /// assert_eq!(ProviderId::try_new("   "), Err(InvalidIdError::Empty));
    /// assert_eq!(
    ///     ProviderId::try_new("open\0ai"),
    ///     Err(InvalidIdError::ContainsNul)
    /// );
    /// # Ok::<(), InvalidIdError>(())
    /// ```
    ProviderId
);

/// Monotonic non-zero lease ownership epoch checked atomically on every fenced store write.
///
/// The store increments the fence whenever a runtime acquires a lease or recovers
/// from a crash, so writes carrying an older fence fail instead of overwriting
/// newer state. Serde serializes `OwnerFence` transparently as a JSON integer
/// and rejects `0`.
///
/// # Examples
///
/// ```rust
/// use allen_types::ids::OwnerFence;
///
/// assert_eq!(OwnerFence::try_new(0), None);
/// let fence = OwnerFence::INITIAL;
/// assert_eq!(fence.as_u64(), 1);
/// assert_eq!(fence.next().map(OwnerFence::as_u64), Some(2));
/// assert_eq!(OwnerFence::try_new(u64::MAX).and_then(OwnerFence::next), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OwnerFence(NonZeroU64);

impl OwnerFence {
    /// Initial ownership fence value (`1`), assigned to a newly created lease.
    pub const INITIAL: Self = Self(NonZeroU64::MIN);

    /// Wraps a non-zero integer as an [`OwnerFence`], returning `None` when `value == 0`.
    #[must_use]
    pub const fn try_new(value: u64) -> Option<Self> {
        match NonZeroU64::new(value) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Returns the raw non-zero fence epoch.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0.get()
    }

    /// Returns the next monotonic fence epoch, or `None` if incrementing overflows `u64::MAX`.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

impl fmt::Display for OwnerFence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Monotonic durable revision of one session's persisted state for optimistic CAS.
///
/// Callers pass an expected revision on [`crate::session::SessionCommand`] to
/// guard writes against concurrent changes. Starts at `0` ([`Self::INITIAL`])
/// and advances by `1` on each committed step.
///
/// # Examples
///
/// ```rust
/// use allen_types::ids::SessionRevision;
///
/// let rev = SessionRevision::INITIAL;
/// assert_eq!(rev.as_u64(), 0);
/// assert_eq!(rev.next(), Some(SessionRevision::from_u64(1)));
/// assert_eq!(SessionRevision::from_u64(u64::MAX).next(), None);
/// ```
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct SessionRevision(u64);

impl SessionRevision {
    /// Initial revision (`0`) before any durable commit lands on the session.
    pub const INITIAL: Self = Self(0);

    /// Wraps a raw revision counter as a [`SessionRevision`].
    #[must_use]
    pub const fn from_u64(value: u64) -> Self {
        Self(value)
    }

    /// Returns the raw revision counter.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Returns the next monotonic revision, or `None` if incrementing overflows `u64::MAX`.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

impl fmt::Display for SessionRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Pair of counters carried in snapshots and lifecycle events to separate branch
/// switches from normal turn activity.
///
/// UI stream consumers inspect `branch_epoch` to detect session-tree leaf
/// switches (which reset rendered history) without mistaking `activity_epoch`
/// increments (normal turn starts or settlements) for an aborted run.
///
/// # Examples
///
/// ```rust
/// use allen_types::ids::ScopeEpochs;
///
/// let epochs = ScopeEpochs::new(1, 2);
/// assert_eq!(epochs.bump_branch(), ScopeEpochs::new(2, 2));
/// assert_eq!(epochs.bump_activity(), ScopeEpochs::new(1, 3));
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScopeEpochs {
    branch_epoch: u64,
    activity_epoch: u64,
}

impl ScopeEpochs {
    /// Constructs a [`ScopeEpochs`] from explicit branch and activity counters.
    #[must_use]
    pub const fn new(branch_epoch: u64, activity_epoch: u64) -> Self {
        Self {
            branch_epoch,
            activity_epoch,
        }
    }

    /// Returns the branch counter, incremented whenever the active session-tree leaf switches.
    #[must_use]
    pub const fn branch_epoch(self) -> u64 {
        self.branch_epoch
    }

    /// Returns the activity counter, incremented on normal turn lifecycle transitions.
    #[must_use]
    pub const fn activity_epoch(self) -> u64 {
        self.activity_epoch
    }

    /// Returns a copy with `branch_epoch` incremented by `1` (saturating at `u64::MAX`).
    #[must_use]
    pub const fn bump_branch(self) -> Self {
        Self {
            branch_epoch: self.branch_epoch.saturating_add(1),
            activity_epoch: self.activity_epoch,
        }
    }

    /// Returns a copy with `activity_epoch` incremented by `1` (saturating at `u64::MAX`).
    #[must_use]
    pub const fn bump_activity(self) -> Self {
        Self {
            branch_epoch: self.branch_epoch,
            activity_epoch: self.activity_epoch.saturating_add(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_ids_reject_empty_whitespace_and_nul_including_via_serde() {
        assert_eq!(TenantId::try_new(""), Err(InvalidIdError::Empty));
        assert_eq!(SessionId::try_new("   \t\n "), Err(InvalidIdError::Empty));
        assert_eq!(RunId::try_new("run\0id"), Err(InvalidIdError::ContainsNul));
        assert_eq!(CommandId::try_from("cmd-1").unwrap().as_str(), "cmd-1");
        assert_eq!(
            EntryId::try_from("entry-1".to_owned())
                .unwrap()
                .into_inner(),
            "entry-1"
        );
        assert_eq!("eff-1".parse::<EffectId>().unwrap().as_str(), "eff-1");
        assert_eq!(
            ModelId::try_new("claude-sonnet-4-5").unwrap().as_str(),
            "claude-sonnet-4-5"
        );
        assert_eq!(
            "anthropic".parse::<ProviderId>().unwrap().as_str(),
            "anthropic"
        );
        assert_eq!(ModelId::try_new(""), Err(InvalidIdError::Empty));
        assert_eq!(
            ModelId::try_new("model\0id"),
            Err(InvalidIdError::ContainsNul)
        );
        assert_eq!(ProviderId::try_new(" \t "), Err(InvalidIdError::Empty));
        assert_eq!(
            ProviderId::try_new("provider\0id"),
            Err(InvalidIdError::ContainsNul)
        );

        // Serde deserialization enforces the same invariants.
        assert!(serde_json::from_str::<TenantId>("\"\"").is_err());
        assert!(serde_json::from_str::<SessionId>("\"   \"").is_err());
        assert!(serde_json::from_str::<CommandId>("\"cmd\\u00001\"").is_err());
        assert!(serde_json::from_str::<ModelId>("\"\"").is_err());
        assert!(serde_json::from_str::<ProviderId>("\"p\\u00001\"").is_err());
        let valid: SessionId = serde_json::from_str("\"sess-42\"").unwrap();
        assert_eq!(valid.as_str(), "sess-42");
        assert_eq!(serde_json::to_string(&valid).unwrap(), "\"sess-42\"");
        let model: ModelId = serde_json::from_str("\"gpt-5\"").unwrap();
        assert_eq!(model.as_str(), "gpt-5");
        assert_eq!(serde_json::to_string(&model).unwrap(), "\"gpt-5\"");
        let provider: ProviderId = serde_json::from_str("\"openai\"").unwrap();
        assert_eq!(provider.as_str(), "openai");
        assert_eq!(serde_json::to_string(&provider).unwrap(), "\"openai\"");
    }

    #[test]
    fn owner_fence_rejects_zero_and_advances_monotonically() {
        assert_eq!(OwnerFence::INITIAL.as_u64(), 1);
        assert_eq!(OwnerFence::try_new(0), None);
        assert!(serde_json::from_str::<OwnerFence>("0").is_err());

        let fence = OwnerFence::try_new(7).unwrap();
        assert_eq!(fence.next().unwrap().as_u64(), 8);
        assert_eq!(OwnerFence::try_new(u64::MAX).unwrap().next(), None);
    }

    #[test]
    fn session_revision_and_scope_epochs_advance_deterministically() {
        assert_eq!(SessionRevision::INITIAL.as_u64(), 0);
        assert_eq!(SessionRevision::from_u64(4).next().unwrap().as_u64(), 5);
        assert_eq!(SessionRevision::from_u64(u64::MAX).next(), None);

        let epochs = ScopeEpochs::new(1, 2);
        assert_eq!(epochs.branch_epoch(), 1);
        assert_eq!(epochs.activity_epoch(), 2);
        assert_eq!(epochs.bump_branch(), ScopeEpochs::new(2, 2));
        assert_eq!(epochs.bump_activity(), ScopeEpochs::new(1, 3));
    }
}
