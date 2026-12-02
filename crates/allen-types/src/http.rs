//! Validated HTTP URLs, CRLF/NUL-safe header pairs, and positive network timeout bounds.
//!
//! Pure boundary validation types with zero socket, TLS, or async runtime dependencies.

use crate::time::{DurationError, PositiveDuration};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::num::{NonZeroU64, NonZeroUsize};
use std::str::FromStr;
use std::time::Duration;

// ---------------------------------------------------------------- HttpUrl

/// Validation error returned when constructing or joining an [`HttpUrl`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidUrlError {
    /// The URL contained ASCII control characters (including CR, LF, or NUL).
    ControlCharacters,
    /// The URL did not start with `http://` or `https://`.
    UnsupportedScheme,
    /// The path, query, or fragment portion contained ASCII whitespace or control characters.
    InvalidPath,
    /// An IPv6 literal host started with `[` without a matching closing `]`.
    UnclosedIpv6Bracket,
    /// The host component was empty or contained whitespace, control bytes, `@`, `/`, or `\`.
    InvalidHost,
    /// The explicit port segment could not be parsed as a valid `u16`.
    InvalidPort,
}

impl fmt::Display for InvalidUrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ControlCharacters => f.write_str("URL contains forbidden control characters"),
            Self::UnsupportedScheme => f.write_str("URL must start with http:// or https://"),
            Self::InvalidPath => f.write_str("URL path contains whitespace or control characters"),
            Self::UnclosedIpv6Bracket => f.write_str("unclosed IPv6 bracket in URL"),
            Self::InvalidHost => f.write_str("empty or invalid host in URL"),
            Self::InvalidPort => f.write_str("invalid port in URL"),
        }
    }
}

impl std::error::Error for InvalidUrlError {}

/// Validated `http://` or `https://` URL with a non-empty host, valid port, IPv6 bracket support,
/// and no ASCII control or whitespace characters in the request target.
///
/// # Examples
///
/// ```rust
/// use allen_types::http::{HttpUrl, InvalidUrlError};
///
/// let base = HttpUrl::try_new("https://api.openai.com/v1/").unwrap();
/// assert!(base.is_tls());
/// assert_eq!(base.host(), "api.openai.com");
/// assert_eq!(base.port(), 443);
///
/// let endpoint = base.join_path("/responses").unwrap();
/// assert_eq!(endpoint.as_str(), "https://api.openai.com/v1/responses");
///
/// assert_eq!(
///     HttpUrl::try_new("ftp://example.com"),
///     Err(InvalidUrlError::UnsupportedScheme)
/// );
/// ```
#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HttpUrl {
    raw: String,
    parsed: ParsedUrl,
}

impl HttpUrl {
    /// Parses and validates an `http://` or `https://` URL string.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidUrlError`] if the scheme is not `http://` or `https://`, the host
    /// or port is invalid, an IPv6 bracket is unclosed, or any control/whitespace byte appears
    /// where HTTP/1.1 framing forbids it.
    pub fn try_new(raw: impl Into<String>) -> Result<Self, InvalidUrlError> {
        let value = raw.into();
        let parsed = parse_http_url(&value)?;
        Ok(Self { raw: value, parsed })
    }

    /// Returns the full validated URL string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the URL with any trailing `/` characters removed so callers can append endpoint paths.
    #[must_use]
    pub fn trimmed_base(&self) -> &str {
        self.raw.trim_end_matches('/')
    }

    /// Joins `suffix` (for example `"/chat/completions"` or `"models"`) onto [`Self::trimmed_base`]
    /// and re-validates the resulting URL.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidUrlError`] if `suffix` introduces whitespace, control characters, or
    /// otherwise breaks URL syntax.
    pub fn join_path(&self, suffix: &str) -> Result<Self, InvalidUrlError> {
        let base = self.trimmed_base();
        let combined = if suffix.starts_with('/') {
            format!("{base}{suffix}")
        } else {
            format!("{base}/{suffix}")
        };
        Self::try_new(combined)
    }

    /// Returns `true` when the URL uses the `https://` scheme.
    #[must_use]
    pub fn is_tls(&self) -> bool {
        self.raw.starts_with("https://")
    }

    /// Returns `"https"` or `"http"`.
    #[must_use]
    pub fn scheme(&self) -> &'static str {
        if self.is_tls() { "https" } else { "http" }
    }

    /// Returns the parsed host string (with IPv6 brackets stripped, for example `"::1"`).
    #[must_use]
    pub fn host(&self) -> String {
        self.parsed.host.clone()
    }

    /// Returns the HTTP `Host` header value (`host:port` or `[ipv6]:port`).
    #[must_use]
    pub fn host_header(&self) -> String {
        self.parsed.host_header.clone()
    }

    /// Returns the explicit port, or the scheme default (`443` for `https`, `80` for `http`).
    #[must_use]
    pub fn port(&self) -> u16 {
        self.parsed.port
    }

    /// Returns the request-target path (including any query or fragment, defaulting to `"/"`).
    #[must_use]
    pub fn path(&self) -> String {
        self.parsed.path.clone()
    }
}

impl fmt::Debug for HttpUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("HttpUrl").field(&self.raw).finish()
    }
}

impl PartialEq for HttpUrl {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for HttpUrl {}

impl PartialOrd for HttpUrl {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HttpUrl {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.raw.cmp(&other.raw)
    }
}

impl std::hash::Hash for HttpUrl {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl fmt::Display for HttpUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl AsRef<str> for HttpUrl {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl TryFrom<String> for HttpUrl {
    type Error = InvalidUrlError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl TryFrom<&str> for HttpUrl {
    type Error = InvalidUrlError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl FromStr for HttpUrl {
    type Err = InvalidUrlError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s)
    }
}

impl From<HttpUrl> for String {
    fn from(value: HttpUrl) -> Self {
        value.raw
    }
}

#[derive(Clone)]
struct ParsedUrl {
    host: String,
    host_header: String,
    port: u16,
    path: String,
}

fn parse_http_url(url: &str) -> Result<ParsedUrl, InvalidUrlError> {
    if url.bytes().any(|b| b.is_ascii_control()) {
        return Err(InvalidUrlError::ControlCharacters);
    }
    let (rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (r, 443)
    } else if let Some(r) = url.strip_prefix("http://") {
        (r, 80)
    } else {
        return Err(InvalidUrlError::UnsupportedScheme);
    };
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(idx) => {
            let tail = &rest[idx..];
            let p = if tail.starts_with('/') {
                tail.to_owned()
            } else {
                format!("/{tail}")
            };
            (&rest[..idx], p)
        }
        None => (rest, "/".to_owned()),
    };
    if path
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(InvalidUrlError::InvalidPath);
    }
    let (host, port, host_header) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(InvalidUrlError::UnclosedIpv6Bracket);
        };
        let ipv6 = &after_open[..close_idx];
        let tail = &after_open[close_idx + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| InvalidUrlError::InvalidPort)?
        } else {
            return Err(InvalidUrlError::InvalidHost);
        };
        (ipv6.to_owned(), port, format!("[{ipv6}]:{port}"))
    } else {
        let (h, p) = match authority.rsplit_once(':') {
            Some((h, p)) => {
                let port = p.parse::<u16>().map_err(|_| InvalidUrlError::InvalidPort)?;
                (h.to_owned(), port)
            }
            None => (authority.to_owned(), default_port),
        };
        let hdr = format!("{h}:{p}");
        (h, p, hdr)
    };
    if host.is_empty()
        || host.bytes().any(|b| {
            b.is_ascii_whitespace() || b.is_ascii_control() || b == b'@' || b == b'/' || b == b'\\'
        })
    {
        return Err(InvalidUrlError::InvalidHost);
    }
    Ok(ParsedUrl {
        host,
        host_header,
        port,
        path,
    })
}

// ---------------------------------------------------------------- HeaderPair

/// Validation error returned when constructing an HTTP [`HeaderPair`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderError {
    /// The header name was empty.
    EmptyName,
    /// The header name contained whitespace, `:`, CR, LF, NUL, or another ASCII control byte.
    InvalidName,
    /// The header value contained CR, LF, or NUL bytes.
    InvalidValue,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyName => f.write_str("HTTP header name must not be empty"),
            Self::InvalidName => f.write_str(
                "HTTP header name contains forbidden whitespace, colon, or control characters",
            ),
            Self::InvalidValue => {
                f.write_str("HTTP header value contains forbidden CRLF or NUL characters")
            }
        }
    }
}

impl std::error::Error for HeaderError {}

#[derive(Serialize, Deserialize)]
struct HeaderPairWire {
    name: String,
    value: String,
}

/// Validated HTTP header `(name, value)` pair immune to CRLF and NUL header injection.
///
/// Its [`fmt::Debug`] implementation redacts values for sensitive header names
/// (`Authorization`, `Proxy-Authorization`, `x-api-key`, `x-goog-api-key`, `Cookie`,
/// `Set-Cookie`, and any name containing `token`, `secret`, or `key`).
///
/// # Examples
///
/// ```rust
/// use allen_types::http::{HeaderError, HeaderPair};
///
/// let auth = HeaderPair::try_new("Authorization", "Bearer sk-secret").unwrap();
/// assert_eq!(auth.name(), "Authorization");
/// assert!(!format!("{auth:?}").contains("sk-secret"));
/// assert!(format!("{auth:?}").contains("[REDACTED]"));
///
/// assert_eq!(
///     HeaderPair::try_new("X-Custom", "ok\r\nInjected: 1"),
///     Err(HeaderError::InvalidValue)
/// );
/// ```
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "HeaderPairWire", into = "HeaderPairWire")]
pub struct HeaderPair {
    name: String,
    value: String,
}

impl HeaderPair {
    /// Validates and constructs an HTTP header `(name, value)` pair.
    ///
    /// # Errors
    ///
    /// Returns [`HeaderError::EmptyName`] if `name` is empty, [`HeaderError::InvalidName`]
    /// if `name` contains `:`, whitespace, or ASCII control bytes, or
    /// [`HeaderError::InvalidValue`] if `value` contains `\r`, `\n`, or `\0`.
    pub fn try_new(name: impl Into<String>, value: impl Into<String>) -> Result<Self, HeaderError> {
        let name = name.into();
        let value = value.into();
        if name.is_empty() {
            return Err(HeaderError::EmptyName);
        }
        if name.bytes().any(|b| {
            b == b'\r'
                || b == b'\n'
                || b == b':'
                || b == 0
                || b.is_ascii_whitespace()
                || b.is_ascii_control()
        }) {
            return Err(HeaderError::InvalidName);
        }
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(HeaderError::InvalidValue);
        }
        Ok(Self { name, value })
    }

    /// Returns the validated header name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the validated header value.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    fn is_sensitive_name(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "authorization"
                | "proxy-authorization"
                | "x-api-key"
                | "x-goog-api-key"
                | "cookie"
                | "set-cookie"
        ) || lower.contains("token")
            || lower.contains("secret")
            || lower.contains("key")
    }
}

impl fmt::Debug for HeaderPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("HeaderPair");
        s.field("name", &self.name);
        if Self::is_sensitive_name(&self.name) {
            s.field("value", &"[REDACTED]");
        } else {
            s.field("value", &self.value);
        }
        s.finish()
    }
}

impl TryFrom<HeaderPairWire> for HeaderPair {
    type Error = HeaderError;

    fn try_from(wire: HeaderPairWire) -> Result<Self, Self::Error> {
        Self::try_new(wire.name, wire.value)
    }
}

impl From<HeaderPair> for HeaderPairWire {
    fn from(pair: HeaderPair) -> Self {
        Self {
            name: pair.name,
            value: pair.value,
        }
    }
}

// ---------------------------------------------------------------- HttpTimeouts

/// Validation error returned when constructing [`HttpTimeouts`] from raw values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpTimeoutsError {
    /// One of `connect`, `response_headers`, or `chunk_idle` was zero.
    ZeroTimeout(DurationError),
    /// `max_response_bytes` was zero.
    ZeroMaxResponseBytes,
}

impl fmt::Display for HttpTimeoutsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTimeout(err) => fmt::Display::fmt(err, f),
            Self::ZeroMaxResponseBytes => {
                f.write_str("max_response_bytes must be greater than zero")
            }
        }
    }
}

impl std::error::Error for HttpTimeoutsError {}

impl From<DurationError> for HttpTimeoutsError {
    fn from(err: DurationError) -> Self {
        Self::ZeroTimeout(err)
    }
}

/// Explicit non-zero network timeouts and response size caps for all HTTP/TLS calls.
///
/// [`Default::default`] sets 15 s connect, 60 s response headers, 60 s chunk idle, and
/// a 16 MiB maximum response body size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpTimeouts {
    /// Maximum time to open a TCP connection, finish the TLS handshake, and write request bytes.
    pub connect: PositiveDuration,
    /// Maximum time to wait for the upstream HTTP status line and response headers.
    pub response_headers: PositiveDuration,
    /// Maximum idle gap between consecutive response body or SSE chunks.
    pub chunk_idle: PositiveDuration,
    /// Hard ceiling on decoded response body bytes buffered in memory.
    pub max_response_bytes: NonZeroUsize,
}

impl HttpTimeouts {
    /// Validates raw timeout durations and response byte limit into an [`HttpTimeouts`].
    ///
    /// # Errors
    ///
    /// Returns [`HttpTimeoutsError::ZeroTimeout`] if any duration is zero, or
    /// [`HttpTimeoutsError::ZeroMaxResponseBytes`] if `max_response_bytes == 0`.
    pub fn try_new(
        connect: Duration,
        response_headers: Duration,
        chunk_idle: Duration,
        max_response_bytes: usize,
    ) -> Result<Self, HttpTimeoutsError> {
        Ok(Self {
            connect: PositiveDuration::try_new(connect)?,
            response_headers: PositiveDuration::try_new(response_headers)?,
            chunk_idle: PositiveDuration::try_new(chunk_idle)?,
            max_response_bytes: NonZeroUsize::new(max_response_bytes)
                .ok_or(HttpTimeoutsError::ZeroMaxResponseBytes)?,
        })
    }
}

impl Default for HttpTimeouts {
    fn default() -> Self {
        Self {
            connect: PositiveDuration::from_secs(NonZeroU64::MIN.saturating_add(14)),
            response_headers: PositiveDuration::from_secs(NonZeroU64::MIN.saturating_add(59)),
            chunk_idle: PositiveDuration::from_secs(NonZeroU64::MIN.saturating_add(59)),
            max_response_bytes: NonZeroUsize::MIN.saturating_add(16 * 1024 * 1024 - 1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_http_url_header_pair_and_timeouts() {
        assert!(HttpUrl::try_new("https://api.openai.com/v1").is_ok());
        let ipv6 = HttpUrl::try_new("http://[::1]:8443/v1/chat/completions").unwrap();
        assert_eq!(ipv6.host(), "::1");
        assert_eq!(ipv6.port(), 8443);
        assert_eq!(ipv6.host_header(), "[::1]:8443");
        assert_eq!(
            HttpUrl::try_new("ftp://example.com"),
            Err(InvalidUrlError::UnsupportedScheme)
        );
        assert_eq!(
            HttpUrl::try_new("http:///no-host"),
            Err(InvalidUrlError::InvalidHost)
        );
        assert_eq!(
            HttpUrl::try_new("http://127.0.0.1:80/a\r\nX-Injected: 1"),
            Err(InvalidUrlError::ControlCharacters)
        );

        assert_eq!(HeaderPair::try_new("", "v"), Err(HeaderError::EmptyName));
        assert_eq!(
            HeaderPair::try_new("Bad:Name", "v"),
            Err(HeaderError::InvalidName)
        );
        assert_eq!(
            HeaderPair::try_new("X-Custom", "ok\r\nEvil: 1"),
            Err(HeaderError::InvalidValue)
        );
        assert_eq!(
            HeaderPair::try_new("X-Custom", "ok\0nul"),
            Err(HeaderError::InvalidValue)
        );

        assert_eq!(
            HttpTimeouts::try_new(
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::from_secs(1),
                0
            ),
            Err(HttpTimeoutsError::ZeroMaxResponseBytes)
        );
    }
}
