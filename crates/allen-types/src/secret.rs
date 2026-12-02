//! Validated, redacted secret strings that prevent accidental exposure in logs
//! or serialized payloads.
//!
//! Wrap API keys, bearer tokens, and webhook secrets in [`SecretString`] at the
//! boundary where they enter the process. Both [`std::fmt::Debug`] and
//! [`std::fmt::Display`] always format as `"[REDACTED]"`, and `SecretString`
//! intentionally does not implement [`serde::Serialize`] so credentials cannot
//! leak into JSON responses, traces, or session entries.
//!
//! Call [`SecretString::expose_secret`] only at the final point where the raw
//! credential must be written into an outbound header or TLS payload.
//!
//! # Examples
//!
//! ```rust
//! use allen_types::secret::{SecretError, SecretString};
//!
//! assert_eq!(SecretString::try_new("   "), Err(SecretError::Empty));
//! assert_eq!(SecretString::try_new("sk\0bad"), Err(SecretError::ContainsNul));
//!
//! let key = SecretString::try_new("sk-live-example")?;
//! assert_eq!(format!("{key:?}"), "[REDACTED]");
//! assert_eq!(format!("{key}"), "[REDACTED]");
//! assert_eq!(key.len(), 15);
//! assert!(!key.is_empty());
//! assert_eq!(key.expose_secret(), "sk-live-example");
//! # Ok::<(), SecretError>(())
//! ```

use serde::{Deserialize, Deserializer};
use std::fmt;
use std::str::FromStr;

/// Error returned when a caller constructs a [`SecretString`] from invalid text.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretError {
    /// The supplied string is empty or contains only Unicode whitespace.
    Empty,
    /// The supplied string contains an interior NUL (`'\0'`) byte.
    ContainsNul,
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("secret must not be empty or whitespace-only"),
            Self::ContainsNul => f.write_str("secret must not contain NUL bytes"),
        }
    }
}

impl std::error::Error for SecretError {}

/// Validated non-empty secret string whose [`fmt::Debug`] and [`fmt::Display`]
/// outputs are always `"[REDACTED]"`.
///
/// `SecretString` enforces two invariants at construction and during Serde
/// deserialization: the string contains at least one non-whitespace character
/// and contains no interior NUL (`'\0'`) byte.
///
/// # Serialization Policy
///
/// `SecretString` implements [`serde::Deserialize`] so configuration loaders
/// can validate secrets at input boundaries, and intentionally **never**
/// implements [`serde::Serialize`] so secrets cannot accidentally be emitted
/// into JSON logs, events, or durable session entries:
///
/// ```compile_fail
/// use allen_types::secret::SecretString;
///
/// let key = SecretString::try_new("sk-live-example").unwrap();
/// let _ = serde_json::to_string(&key);
/// ```
///
/// # Examples
///
/// ```rust
/// use allen_types::secret::{SecretError, SecretString};
///
/// let key = SecretString::try_new("sk-ant-demo")?;
/// assert_eq!(format!("{key:?}"), "[REDACTED]");
/// assert_eq!(format!("{key}"), "[REDACTED]");
/// assert_eq!(key.expose_secret(), "sk-ant-demo");
/// # Ok::<(), SecretError>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    /// Validates and wraps a non-empty secret string.
    ///
    /// Preserves the exact input bytes when accepted.
    ///
    /// # Errors
    ///
    /// Returns [`SecretError::Empty`] if `raw` is empty or contains only
    /// Unicode whitespace, or [`SecretError::ContainsNul`] if `raw` contains
    /// an interior `'\0'` byte.
    pub fn try_new(raw: impl Into<String>) -> Result<Self, SecretError> {
        let value = raw.into();
        if value.trim().is_empty() {
            return Err(SecretError::Empty);
        }
        if value.contains('\0') {
            return Err(SecretError::ContainsNul);
        }
        Ok(Self(value))
    }

    /// Borrows the underlying secret string slice.
    ///
    /// Call this only at the final transport or cryptographic boundary where
    /// the raw secret is required.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Returns the length of the underlying secret in UTF-8 bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the underlying secret has zero bytes.
    ///
    /// Always returns `false` for any constructed [`SecretString`], because
    /// [`Self::try_new`] rejects empty strings.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl TryFrom<String> for SecretString {
    type Error = SecretError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl TryFrom<&str> for SecretString {
    type Error = SecretError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl FromStr for SecretString {
    type Err = SecretError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::try_new(raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_whitespace_and_nul() {
        assert_eq!(SecretString::try_new(""), Err(SecretError::Empty));
        assert_eq!(SecretString::try_new("   \t\r\n "), Err(SecretError::Empty));
        assert_eq!(SecretString::try_new("\0"), Err(SecretError::ContainsNul));
        assert_eq!(
            SecretString::try_new("sk-live\0tail"),
            Err(SecretError::ContainsNul)
        );
    }

    #[test]
    fn redacts_debug_and_display_while_exposing_explicitly() {
        let raw = "sk-super-secret-token-999";
        let secret = SecretString::try_new(raw).unwrap();

        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret:#?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert!(!format!("{secret:?}").contains(raw));
        assert!(!format!("{secret}").contains(raw));

        assert_eq!(secret.expose_secret(), raw);
        assert_eq!(secret.len(), raw.len());
        assert!(!secret.is_empty());
    }

    #[test]
    fn conversions_and_deserialization_enforce_invariants() {
        let from_str: SecretString = "tok-1".parse().unwrap();
        let from_ref = SecretString::try_from("tok-1").unwrap();
        let from_owned = SecretString::try_from("tok-1".to_owned()).unwrap();
        assert_eq!(from_str, from_ref);
        assert_eq!(from_ref, from_owned);

        let de: SecretString = serde_json::from_str("\"sk-from-json\"").unwrap();
        assert_eq!(de.expose_secret(), "sk-from-json");

        assert!(serde_json::from_str::<SecretString>("\"\"").is_err());
        assert!(serde_json::from_str::<SecretString>("\"   \"").is_err());
        assert!(serde_json::from_str::<SecretString>("\"sk\\u0000bad\"").is_err());
    }

    #[test]
    fn error_display_messages_never_leak_secrets() {
        assert!(!SecretError::Empty.to_string().is_empty());
        assert!(!SecretError::ContainsNul.to_string().is_empty());
    }
}
