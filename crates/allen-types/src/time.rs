//! Validated positive time durations for timeouts, retry backoffs, and lease TTLs.
//!
//! [`PositiveDuration`] wraps [`std::time::Duration`] with a type-level
//! guarantee that the duration is strictly greater than [`Duration::ZERO`].
//! Calling code can pass timeouts and intervals across crate boundaries without
//! re-checking for zero durations that would cause immediate expiration or
//! spin loops.
//!
//! # Examples
//!
//! ```rust
//! use allen_types::time::{DurationError, PositiveDuration};
//! use std::num::NonZeroU64;
//! use std::time::Duration;
//!
//! assert_eq!(
//!     PositiveDuration::try_new(Duration::ZERO),
//!     Err(DurationError::ZeroDuration)
//! );
//!
//! let connect = PositiveDuration::from_secs(NonZeroU64::new(15).unwrap());
//! assert_eq!(connect.as_secs(), 15);
//! assert_eq!(connect.as_millis(), 15_000);
//! assert_eq!(connect.as_duration(), Duration::from_secs(15));
//!
//! let poll = PositiveDuration::from_millis(NonZeroU64::new(250).unwrap());
//! assert_eq!(poll.as_millis(), 250);
//! ```

use serde::{Deserialize, Serialize};
use std::fmt;
use std::num::NonZeroU64;
use std::time::Duration;

/// Error returned when a caller constructs a [`PositiveDuration`] from an invalid duration.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurationError {
    /// The supplied duration was [`Duration::ZERO`].
    ZeroDuration,
}

impl fmt::Display for DurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroDuration => f.write_str("duration must be greater than zero"),
        }
    }
}

impl std::error::Error for DurationError {}

/// Strictly positive [`Duration`] guaranteed to be greater than [`Duration::ZERO`].
///
/// Serializes and deserializes losslessly via [`Duration`] (`{"secs": u64, "nanos": u32}`)
/// so sub-millisecond durations round-trip without truncation while zero durations are
/// rejected during deserialization.
///
/// # Examples
///
/// ```rust
/// use allen_types::time::{DurationError, PositiveDuration};
/// use std::num::NonZeroU64;
/// use std::time::Duration;
///
/// let timeout = PositiveDuration::try_new(Duration::from_millis(500))?;
/// assert_eq!(timeout.as_millis(), 500);
/// assert_eq!(timeout.as_duration(), Duration::from_millis(500));
///
/// let secs = PositiveDuration::from_secs(NonZeroU64::new(30).unwrap());
/// assert_eq!(secs.as_secs(), 30);
/// assert_eq!(Duration::from(secs), Duration::from_secs(30));
/// # Ok::<(), DurationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(try_from = "Duration", into = "Duration")]
pub struct PositiveDuration(Duration);

impl PositiveDuration {
    /// Wraps `duration` when it is strictly greater than [`Duration::ZERO`].
    ///
    /// # Errors
    ///
    /// Returns [`DurationError::ZeroDuration`] when `duration.is_zero()`.
    pub const fn try_new(duration: Duration) -> Result<Self, DurationError> {
        if duration.is_zero() {
            Err(DurationError::ZeroDuration)
        } else {
            Ok(Self(duration))
        }
    }

    /// Constructs a [`PositiveDuration`] infallibly from a non-zero number of seconds.
    #[must_use]
    pub const fn from_secs(secs: NonZeroU64) -> Self {
        Self(Duration::from_secs(secs.get()))
    }

    /// Constructs a [`PositiveDuration`] infallibly from a non-zero number of milliseconds.
    #[must_use]
    pub const fn from_millis(millis: NonZeroU64) -> Self {
        Self(Duration::from_millis(millis.get()))
    }

    /// Returns the underlying [`Duration`].
    #[must_use]
    pub const fn as_duration(self) -> Duration {
        self.0
    }

    /// Returns the underlying [`Duration`].
    ///
    /// Alias for [`Self::as_duration`].
    #[must_use]
    pub const fn get(self) -> Duration {
        self.0
    }

    /// Returns the total number of whole milliseconds in this duration.
    #[must_use]
    pub const fn as_millis(self) -> u128 {
        self.0.as_millis()
    }

    /// Returns the number of whole seconds in this duration.
    #[must_use]
    pub const fn as_secs(self) -> u64 {
        self.0.as_secs()
    }
}

impl TryFrom<Duration> for PositiveDuration {
    type Error = DurationError;

    fn try_from(value: Duration) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl From<PositiveDuration> for Duration {
    fn from(value: PositiveDuration) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_and_accepts_positive_durations() {
        assert_eq!(
            PositiveDuration::try_new(Duration::ZERO),
            Err(DurationError::ZeroDuration)
        );
        assert_eq!(
            PositiveDuration::try_from(Duration::ZERO),
            Err(DurationError::ZeroDuration)
        );

        let nano = PositiveDuration::try_new(Duration::from_nanos(1)).unwrap();
        assert_eq!(nano.as_duration(), Duration::from_nanos(1));
        assert_eq!(nano.get(), Duration::from_nanos(1));
        assert_eq!(nano.as_millis(), 0);
        assert_eq!(nano.as_secs(), 0);

        let secs = PositiveDuration::from_secs(NonZeroU64::new(15).unwrap());
        assert_eq!(secs.as_secs(), 15);
        assert_eq!(secs.as_millis(), 15_000);
        assert_eq!(Duration::from(secs), Duration::from_secs(15));

        let millis = PositiveDuration::from_millis(NonZeroU64::new(250).unwrap());
        assert_eq!(millis.as_millis(), 250);
        assert_eq!(millis.as_secs(), 0);
        assert!(millis < secs);
    }

    #[test]
    fn serde_round_trips_losslessly_and_rejects_zero() {
        let sub_ms = PositiveDuration::try_new(Duration::from_nanos(500)).unwrap();
        let json = serde_json::to_string(&sub_ms).unwrap();
        let decoded: PositiveDuration = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, sub_ms);

        let secs = PositiveDuration::from_secs(NonZeroU64::new(60).unwrap());
        let json = serde_json::to_string(&secs).unwrap();
        let decoded: PositiveDuration = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, secs);

        let zero_json = serde_json::to_string(&Duration::ZERO).unwrap();
        assert!(serde_json::from_str::<PositiveDuration>(&zero_json).is_err());
    }

    #[test]
    fn error_display_describes_zero_duration() {
        assert_eq!(
            DurationError::ZeroDuration.to_string(),
            "duration must be greater than zero"
        );
    }
}
