//! Origin-pinned write-only HTTP credential grants and response secret scrubbing.
//!
//! [`CredentialGrant`] pairs an opaque [`SecretString`] with a validated [`GrantName`],
//! credential injection mode ([`GrantKind`]), exact `https://` origin allowlist
//! (`1..=64` [`OriginPattern`]s), and caller allowlist ([`GrantAllowPolicy`]).
//!
//! [`granted_http_request`] executes requests strictly through [`crate::egress::safe_http_request`]
//! so DNS-pinned SSRF protection remains active, disables HTTP redirects so injected
//! credentials never leak cross-origin, and scrubs echoed secrets (raw, `%XX` URL-encoded,
//! and standard/URL-safe Base64 forms) from response headers, body, and final URL.

use crate::egress::{HttpMethod, SafeHttpConfig, SafeHttpError, safe_http_request};
use allen_types::http::{HeaderError, HeaderPair, HttpUrl, InvalidUrlError};
use allen_types::secret::SecretString;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use thiserror::Error;

/// Maximum length in ASCII characters for a validated [`GrantName`].
pub const MAX_GRANT_NAME_LEN: usize = 128;

/// Maximum number of [`OriginPattern`] entries permitted on a single [`CredentialGrant`].
pub const MAX_GRANT_ORIGINS: usize = 64;

/// Maximum length in ASCII characters for a validated caller identifier.
pub const MAX_CALLER_ID_LEN: usize = 128;

/// Minimum byte length permitted for a [`CredentialGrant`] secret so common short tokens
/// cannot trigger false-positive redactions in HTTP headers or bodies.
pub const MIN_GRANT_SECRET_LEN: usize = 4;

/// Boxed `Send` future returned by [`CredentialGrantStore`] methods.
pub type GrantFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Typed error returned by [`GrantName`], [`OriginPattern`], [`GrantAllowPolicy`],
/// [`CredentialGrant`], [`CredentialGrantStore`], and [`granted_http_request`].
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum GrantError {
    /// Grant name violated `^[a-z0-9][a-z0-9._-]{0,127}$`.
    #[error("invalid credential grant name: {0}")]
    InvalidName(String),
    /// Credential injection kind or header/query/username metadata was invalid.
    #[error("invalid credential grant kind: {0}")]
    InvalidKind(String),
    /// Secret contained characters forbidden by the chosen [`GrantKind`] (such as CR or LF in headers).
    #[error("credential secret violates transport framing rules for grant kind")]
    InvalidSecretFraming,
    /// Secret length was below [`MIN_GRANT_SECRET_LEN`] bytes.
    #[error("credential secret must be at least {min} bytes (got {len})")]
    SecretTooShort {
        /// Byte length of the supplied secret.
        len: usize,
        /// Minimum required byte length ([`MIN_GRANT_SECRET_LEN`]).
        min: usize,
    },
    /// Origin string was not a valid `https://` origin without paths, queries, or userinfo.
    #[error("invalid grant origin: {0}")]
    InvalidOrigin(String),
    /// Grant supplied zero allowed origins.
    #[error("credential grant must specify at least one origin")]
    EmptyOrigins,
    /// Grant supplied more than [`MAX_GRANT_ORIGINS`] origins.
    #[error("credential grant exceeds maximum of {max} origins (got {count})")]
    TooManyOrigins {
        /// Number of origins supplied.
        count: usize,
        /// Configured upper bound ([`MAX_GRANT_ORIGINS`]).
        max: usize,
    },
    /// Caller identifier was empty, too long, or contained whitespace/control bytes.
    #[error("invalid caller identifier: {0}")]
    InvalidCaller(String),
    /// Requested grant name was not found in the store.
    #[error("credential grant '{0}' not found")]
    NotFound(GrantName),
    /// Caller is not authorized by the grant's [`GrantAllowPolicy`].
    #[error("caller '{caller}' is not authorized to use credential grant '{grant}'")]
    UnauthorizedCaller {
        /// Name of the requested grant.
        grant: GrantName,
        /// Caller identifier that was refused.
        caller: String,
    },
    /// Target URL scheme, host, or port did not match any [`OriginPattern`] on the grant.
    #[error("target origin '{target_origin}' is not allowed for credential grant '{grant}'")]
    OriginNotAllowed {
        /// Name of the requested grant.
        grant: GrantName,
        /// Normalized `scheme://host:port` of the rejected target URL.
        target_origin: String,
    },
    /// Target URL used plaintext `http://` in a non-test build.
    #[error("credential grant requests require https:// targets")]
    InsecureTargetUrl,
    /// Target responded with an HTTP redirect; redirects are blocked to prevent credential leakage.
    #[error("HTTP redirect blocked for credential grant request")]
    RedirectBlocked,
    /// Upstream response specified a non-identity `Content-Encoding` (such as `gzip` or `br`),
    /// which cannot be inspected safely by the secret scrubber.
    #[error("unsupported compressed response content-encoding '{0}' for credential grant request")]
    UnsupportedContentEncoding(String),
    /// Request header validation failed.
    #[error("invalid HTTP header: {0}")]
    InvalidHeader(#[from] HeaderError),
    /// Target URL validation failed after credential query injection.
    #[error("invalid target URL: {0}")]
    InvalidUrl(#[from] InvalidUrlError),
    /// Underlying [`safe_http_request`] transport, DNS, TLS, or SSRF guard error.
    #[error(transparent)]
    Http(SafeHttpError),
    /// Backing [`CredentialGrantStore`] lock or persistence error.
    #[error("credential grant store error: {0}")]
    Store(String),
}

impl From<SafeHttpError> for GrantError {
    fn from(err: SafeHttpError) -> Self {
        match err {
            SafeHttpError::TooManyRedirects { .. } => Self::RedirectBlocked,
            other => Self::Http(other),
        }
    }
}

/// Validated credential grant identifier (`a-z0-9._-`, `1..=128` chars, starts with `[a-z0-9]`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantName(String);

impl GrantName {
    /// Validates and constructs a [`GrantName`].
    ///
    /// Requires `1..=128` ASCII characters, starting with `[a-z0-9]`, with all remaining
    /// characters in `[a-z0-9._-]`.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::InvalidName`] if `raw` violates length or character bounds.
    pub fn try_new(raw: impl Into<String>) -> Result<Self, GrantError> {
        let value = raw.into();
        if value.is_empty() || value.len() > MAX_GRANT_NAME_LEN {
            return Err(GrantError::InvalidName(format!(
                "length must be 1..={MAX_GRANT_NAME_LEN}, got {}",
                value.len()
            )));
        }
        let bytes = value.as_bytes();
        if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
            return Err(GrantError::InvalidName(
                "must start with [a-z0-9]".to_owned(),
            ));
        }
        if !bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        }) {
            return Err(GrantError::InvalidName(
                "allowed characters are [a-z0-9._-]".to_owned(),
            ));
        }
        Ok(Self(value))
    }

    /// Borrows the validated grant name string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GrantName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for GrantName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for GrantName {
    type Error = GrantError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl TryFrom<&str> for GrantName {
    type Error = GrantError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl FromStr for GrantName {
    type Err = GrantError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s)
    }
}

impl From<GrantName> for String {
    fn from(value: GrantName) -> Self {
        value.0
    }
}

/// Specifies where [`granted_http_request`] injects a grant's secret on the outbound request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantKind {
    /// Injects `Authorization: Bearer <secret>`.
    Bearer,
    /// Injects `<name>: <secret>` as an HTTP request header.
    Header {
        /// HTTP header name (for example `"x-api-key"`).
        name: String,
    },
    /// Appends `<param>=<secret>` as a URL-encoded query parameter.
    Query {
        /// Query parameter name (for example `"api_key"`).
        param: String,
    },
    /// Injects `Authorization: Basic base64(<username>:<secret>)`.
    Basic {
        /// HTTP Basic username paired with the grant's secret password.
        username: String,
    },
}

impl GrantKind {
    /// Creates [`GrantKind::Bearer`].
    #[must_use]
    pub const fn bearer() -> Self {
        Self::Bearer
    }

    /// Validates `name` and constructs [`GrantKind::Header`].
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::InvalidKind`] if `name` is not a valid non-framing header name.
    pub fn header(name: impl Into<String>) -> Result<Self, GrantError> {
        let kind = Self::Header { name: name.into() };
        kind.validate()?;
        Ok(kind)
    }

    /// Validates `param` and constructs [`GrantKind::Query`].
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::InvalidKind`] if `param` is empty or contains delimiters/control bytes.
    pub fn query(param: impl Into<String>) -> Result<Self, GrantError> {
        let kind = Self::Query {
            param: param.into(),
        };
        kind.validate()?;
        Ok(kind)
    }

    /// Validates `username` and constructs [`GrantKind::Basic`].
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::InvalidKind`] if `username` contains `:` or ASCII control characters.
    pub fn basic(username: impl Into<String>) -> Result<Self, GrantError> {
        let kind = Self::Basic {
            username: username.into(),
        };
        kind.validate()?;
        Ok(kind)
    }

    /// Validates that the grant kind's header name, query parameter, or username cannot smuggle
    /// HTTP framing or credential fields.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::InvalidKind`] if any field is malformed.
    pub fn validate(&self) -> Result<(), GrantError> {
        match self {
            Self::Bearer => Ok(()),
            Self::Header { name } => {
                HeaderPair::try_new(name.as_str(), "placeholder")
                    .map_err(|e| GrantError::InvalidKind(e.to_string()))?;
                if name.eq_ignore_ascii_case("host")
                    || name.eq_ignore_ascii_case("content-length")
                    || name.eq_ignore_ascii_case("transfer-encoding")
                    || name.eq_ignore_ascii_case("connection")
                {
                    return Err(GrantError::InvalidKind(format!(
                        "header '{name}' cannot hold credential grants"
                    )));
                }
                Ok(())
            }
            Self::Query { param } => {
                if param.is_empty()
                    || param.bytes().any(|b| {
                        b.is_ascii_whitespace()
                            || b.is_ascii_control()
                            || matches!(b, b'=' | b'&' | b'?' | b'#')
                    })
                {
                    return Err(GrantError::InvalidKind(
                        "query parameter name must be non-empty without whitespace, control chars, or =/&/?/#"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
            Self::Basic { username } => {
                if username.contains(':') || username.bytes().any(|b| b.is_ascii_control()) {
                    return Err(GrantError::InvalidKind(
                        "Basic auth username must not contain ':' or ASCII control characters"
                            .to_owned(),
                    ));
                }
                Ok(())
            }
        }
    }

    fn target_header_name(&self) -> Option<&str> {
        match self {
            Self::Bearer | Self::Basic { .. } => Some("authorization"),
            Self::Header { name } => Some(name.as_str()),
            Self::Query { .. } => None,
        }
    }
}

/// Validated `https://` origin (`scheme + host + port`) with `:443` normalized cleanly.
///
/// Matches target [`HttpUrl`]s strictly by exact `(scheme, host, port)` without wildcard
/// matching or path prefixes.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OriginPattern {
    scheme: String,
    host: String,
    port: u16,
    canonical: String,
}

impl OriginPattern {
    /// Parses and normalizes an exact `https://` origin (`https://host[:port]`).
    ///
    /// Rejects non-`https://` schemes, wildcards (`*`), userinfo (`user:pass@`), paths other
    /// than optional trailing `/`, query strings, fragments, whitespace, control characters,
    /// and port `0`. Explicit `:443` normalizes to the canonical `https://host` form.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::InvalidOrigin`] if `raw` is not a valid `https://` origin.
    pub fn try_new(raw: impl Into<String>) -> Result<Self, GrantError> {
        let value = raw.into();
        if value.is_empty()
            || value
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(GrantError::InvalidOrigin(
                "origin must be non-empty without whitespace or control characters".to_owned(),
            ));
        }
        if value.contains('*') || value.contains('@') || value.contains('?') || value.contains('#')
        {
            return Err(GrantError::InvalidOrigin(
                "origin must not contain wildcards, userinfo, queries, or fragments".to_owned(),
            ));
        }
        if !value
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        {
            return Err(GrantError::InvalidOrigin(
                "origin must use https:// scheme".to_owned(),
            ));
        }
        let after_scheme = &value[8..];
        if after_scheme.trim_end_matches('/').contains('/') {
            return Err(GrantError::InvalidOrigin(
                "origin must not include a path".to_owned(),
            ));
        }

        let parsed = url::Url::parse(&value)
            .map_err(|e| GrantError::InvalidOrigin(format!("malformed origin URL: {e}")))?;
        if parsed.scheme() != "https" {
            return Err(GrantError::InvalidOrigin(
                "origin must use https:// scheme".to_owned(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(GrantError::InvalidOrigin(
                "origin must not include userinfo".to_owned(),
            ));
        }
        if !matches!(parsed.path(), "" | "/")
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(GrantError::InvalidOrigin(
                "origin must not include path, query, or fragment".to_owned(),
            ));
        }
        let port = match parsed.port() {
            Some(0) => {
                return Err(GrantError::InvalidOrigin(
                    "origin port must be non-zero".to_owned(),
                ));
            }
            Some(p) => p,
            None => 443,
        };
        let host = match parsed.host() {
            Some(url::Host::Domain(d)) if !d.is_empty() => d.to_ascii_lowercase(),
            Some(url::Host::Ipv4(v4)) => v4.to_string(),
            Some(url::Host::Ipv6(v6)) => v6.to_string(),
            _ => {
                return Err(GrantError::InvalidOrigin(
                    "origin must include a valid host".to_owned(),
                ));
            }
        };

        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let canonical = if port == 443 {
            format!("https://{host_fmt}")
        } else {
            format!("https://{host_fmt}:{port}")
        };

        // Ensure `HttpUrl` accepts the normalized origin as well.
        HttpUrl::try_new(&canonical)
            .map_err(|e| GrantError::InvalidOrigin(format!("invalid normalized origin: {e}")))?;

        Ok(Self {
            scheme: "https".to_owned(),
            host,
            port,
            canonical,
        })
    }

    #[cfg(test)]
    pub(crate) fn http_loopback_for_test(url: &HttpUrl) -> Self {
        let host = url.host().to_ascii_lowercase();
        let port = url.port();
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        Self {
            scheme: url.scheme().to_owned(),
            host,
            port,
            canonical: format!("{}://{host_fmt}:{port}", url.scheme()),
        }
    }

    /// Returns the normalized origin string (`https://host` or `https://host:port`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Returns the normalized origin scheme (`"https"`).
    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Returns the lowercased host string (without IPv6 brackets).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the normalized TCP port (`443` when omitted).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns `true` when `url` matches this origin's exact scheme, host, and port.
    #[must_use]
    pub fn matches(&self, url: &HttpUrl) -> bool {
        if url.scheme() != self.scheme || url.port() != self.port {
            return false;
        }
        let target_host = url.host();
        if let (Ok(ip_a), Ok(ip_b)) = (target_host.parse::<IpAddr>(), self.host.parse::<IpAddr>()) {
            return ip_a == ip_b;
        }
        target_host.eq_ignore_ascii_case(&self.host)
    }
}

impl fmt::Debug for OriginPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OriginPattern")
            .field(&self.canonical)
            .finish()
    }
}

impl fmt::Display for OriginPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl AsRef<str> for OriginPattern {
    fn as_ref(&self) -> &str {
        &self.canonical
    }
}

impl TryFrom<String> for OriginPattern {
    type Error = GrantError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl TryFrom<&str> for OriginPattern {
    type Error = GrantError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl FromStr for OriginPattern {
    type Err = GrantError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s)
    }
}

fn validate_caller_id(caller: &str) -> Result<(), GrantError> {
    if caller.is_empty()
        || caller.len() > MAX_CALLER_ID_LEN
        || caller
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(GrantError::InvalidCaller(
            "caller ID must be 1..=128 characters with no whitespace or control bytes".to_owned(),
        ));
    }
    Ok(())
}

/// Fail-closed caller allowlist controlling which callers may invoke a [`CredentialGrant`].
///
/// [`Default::default`] constructs [`Self::deny_all`], refusing every caller.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GrantAllowPolicy {
    allowed_callers: BTreeSet<String>,
}

impl GrantAllowPolicy {
    /// Creates an empty allowlist that refuses every caller.
    #[must_use]
    pub const fn deny_all() -> Self {
        Self {
            allowed_callers: BTreeSet::new(),
        }
    }

    /// Creates an allowlist permitting exactly one validated caller identifier.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::InvalidCaller`] if `caller` is empty or contains whitespace or
    /// control bytes.
    pub fn single(caller: impl Into<String>) -> Result<Self, GrantError> {
        let caller = caller.into();
        validate_caller_id(&caller)?;
        let mut allowed_callers = BTreeSet::new();
        allowed_callers.insert(caller);
        Ok(Self { allowed_callers })
    }

    /// Creates an allowlist permitting the specified validated caller identifiers.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::InvalidCaller`] if any entry is empty, exceeds
    /// [`MAX_CALLER_ID_LEN`], or contains whitespace or control bytes.
    pub fn only<I, S>(callers: I) -> Result<Self, GrantError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut allowed_callers = BTreeSet::new();
        for caller in callers {
            let caller = caller.into();
            validate_caller_id(&caller)?;
            allowed_callers.insert(caller);
        }
        Ok(Self { allowed_callers })
    }

    /// Returns `true` when `caller` is valid and present in the allowlist.
    #[must_use]
    pub fn allows(&self, caller: &str) -> bool {
        validate_caller_id(caller).is_ok() && self.allowed_callers.contains(caller)
    }

    /// Borrows the sorted set of allowed caller identifiers.
    #[must_use]
    pub const fn callers(&self) -> &BTreeSet<String> {
        &self.allowed_callers
    }

    /// Returns `true` when no callers are permitted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allowed_callers.is_empty()
    }

    /// Returns the number of allowed caller identifiers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.allowed_callers.len()
    }
}

/// Non-secret metadata projection of a [`CredentialGrant`] returned by
/// [`CredentialGrantStore::list_policies`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantPolicy {
    /// Validated grant identifier.
    pub name: GrantName,
    /// Where the credential is injected on outbound requests.
    pub kind: GrantKind,
    /// Validated `https://` origin allowlist (`1..=64` entries).
    pub origins: Vec<OriginPattern>,
    /// Caller authorization policy.
    pub allow: GrantAllowPolicy,
}

/// Write-only origin-pinned HTTP credential grant wrapping an opaque [`SecretString`].
///
/// Both [`fmt::Debug`] and [`fmt::Display`] completely redact the secret, and no public
/// accessor exposes the underlying [`SecretString`] outside [`crate::grants`].
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialGrant {
    name: GrantName,
    kind: GrantKind,
    origins: Vec<OriginPattern>,
    allow: GrantAllowPolicy,
    secret: SecretString,
}

impl CredentialGrant {
    /// Requires `1..=64` [`OriginPattern`]s, valid [`GrantKind`] parameters, a secret at least
    /// [`MIN_GRANT_SECRET_LEN`] bytes long, and framing-safe secret bytes for header-based
    /// injection kinds.
    ///
    /// # Errors
    ///
    /// Returns [`GrantError::EmptyOrigins`] if `origins` is empty,
    /// [`GrantError::TooManyOrigins`] if `origins.len() > MAX_GRANT_ORIGINS`,
    /// [`GrantError::InvalidKind`] if `kind` fails validation,
    /// [`GrantError::SecretTooShort`] if `secret` is shorter than [`MIN_GRANT_SECRET_LEN`], or
    /// [`GrantError::InvalidSecretFraming`] if a header/Basic secret contains CR or LF.
    pub fn try_new(
        name: GrantName,
        kind: GrantKind,
        origins: Vec<OriginPattern>,
        allow: GrantAllowPolicy,
        secret: SecretString,
    ) -> Result<Self, GrantError> {
        kind.validate()?;
        if origins.is_empty() {
            return Err(GrantError::EmptyOrigins);
        }
        if origins.len() > MAX_GRANT_ORIGINS {
            return Err(GrantError::TooManyOrigins {
                count: origins.len(),
                max: MAX_GRANT_ORIGINS,
            });
        }
        let secret_len = secret.expose_secret().len();
        if secret_len < MIN_GRANT_SECRET_LEN {
            return Err(GrantError::SecretTooShort {
                len: secret_len,
                min: MIN_GRANT_SECRET_LEN,
            });
        }
        let mut deduped = Vec::with_capacity(origins.len());
        let mut seen = BTreeSet::new();
        for origin in origins {
            if seen.insert(origin.clone()) {
                deduped.push(origin);
            }
        }
        if matches!(
            kind,
            GrantKind::Bearer | GrantKind::Header { .. } | GrantKind::Basic { .. }
        ) && secret
            .expose_secret()
            .bytes()
            .any(|b| b == b'\r' || b == b'\n')
        {
            return Err(GrantError::InvalidSecretFraming);
        }
        Ok(Self {
            name,
            kind,
            origins: deduped,
            allow,
            secret,
        })
    }

    /// Returns the grant's validated [`GrantName`].
    #[must_use]
    pub const fn name(&self) -> &GrantName {
        &self.name
    }

    /// Returns the credential injection [`GrantKind`].
    #[must_use]
    pub const fn kind(&self) -> &GrantKind {
        &self.kind
    }

    /// Returns the slice of allowed [`OriginPattern`]s (`1..=64` items).
    #[must_use]
    pub fn origins(&self) -> &[OriginPattern] {
        &self.origins
    }

    /// Returns the caller allowlist policy.
    #[must_use]
    pub const fn allow(&self) -> &GrantAllowPolicy {
        &self.allow
    }

    /// Returns a secret-free [`GrantPolicy`] snapshot describing this grant.
    #[must_use]
    pub fn policy(&self) -> GrantPolicy {
        GrantPolicy {
            name: self.name.clone(),
            kind: self.kind.clone(),
            origins: self.origins.clone(),
            allow: self.allow.clone(),
        }
    }

    pub(crate) fn secret(&self) -> &SecretString {
        &self.secret
    }
}

impl fmt::Debug for CredentialGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialGrant")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("origins", &self.origins)
            .field("allow", &self.allow)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Display for CredentialGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CredentialGrant(name={}, origins={}, callers={}, secret=[REDACTED])",
            self.name,
            self.origins.len(),
            self.allow.len()
        )
    }
}

/// Asynchronous write-only store for [`CredentialGrant`]s.
///
/// External callers can insert grants ([`Self::put`]), inspect secret-free policy metadata
/// ([`Self::list_policies`]), and remove grants ([`Self::delete`]). [`Self::resolve`] returns
/// an opaque [`CredentialGrant`] handle whose raw secret stays private to [`crate::grants`].
pub trait CredentialGrantStore: Send + Sync {
    /// Stores or replaces `grant` keyed by its [`GrantName`].
    fn put(&self, grant: CredentialGrant) -> GrantFuture<'_, Result<(), GrantError>>;

    /// Lists all stored grant policies without exposing any secret values.
    fn list_policies(&self) -> GrantFuture<'_, Result<Vec<GrantPolicy>, GrantError>>;

    /// Deletes the grant named `name`, returning `true` when an entry was removed.
    fn delete<'a>(&'a self, name: &'a GrantName) -> GrantFuture<'a, Result<bool, GrantError>>;

    /// Resolves `name` for internal request injection inside [`granted_http_request`].
    fn resolve<'a>(
        &'a self,
        name: &'a GrantName,
    ) -> GrantFuture<'a, Result<Option<CredentialGrant>, GrantError>>;
}

impl<T: CredentialGrantStore + ?Sized> CredentialGrantStore for Arc<T> {
    fn put(&self, grant: CredentialGrant) -> GrantFuture<'_, Result<(), GrantError>> {
        (**self).put(grant)
    }

    fn list_policies(&self) -> GrantFuture<'_, Result<Vec<GrantPolicy>, GrantError>> {
        (**self).list_policies()
    }

    fn delete<'a>(&'a self, name: &'a GrantName) -> GrantFuture<'a, Result<bool, GrantError>> {
        (**self).delete(name)
    }

    fn resolve<'a>(
        &'a self,
        name: &'a GrantName,
    ) -> GrantFuture<'a, Result<Option<CredentialGrant>, GrantError>> {
        (**self).resolve(name)
    }
}

/// Thread-safe in-memory [`CredentialGrantStore`] backed by a deterministic sorted map.
#[derive(Clone, Default)]
pub struct InMemoryGrantStore {
    grants: Arc<RwLock<BTreeMap<GrantName, CredentialGrant>>>,
}

impl InMemoryGrantStore {
    /// Creates an empty [`InMemoryGrantStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `grant` and returns `self` for fluent setup.
    #[must_use]
    pub fn with_grant(self, grant: CredentialGrant) -> Self {
        self.insert_sync(grant);
        self
    }

    /// Inserts or replaces `grant` synchronously in memory.
    pub fn insert_sync(&self, grant: CredentialGrant) {
        let mut guard = self
            .grants
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(grant.name().clone(), grant);
    }

    /// Returns the number of stored grants.
    #[must_use]
    pub fn len(&self) -> usize {
        self.grants
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns `true` when the store holds no grants.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for InMemoryGrantStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<GrantName> = self
            .grants
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        f.debug_struct("InMemoryGrantStore")
            .field("grant_names", &names)
            .finish()
    }
}

impl CredentialGrantStore for InMemoryGrantStore {
    fn put(&self, grant: CredentialGrant) -> GrantFuture<'_, Result<(), GrantError>> {
        Box::pin(async move {
            self.insert_sync(grant);
            Ok(())
        })
    }

    fn list_policies(&self) -> GrantFuture<'_, Result<Vec<GrantPolicy>, GrantError>> {
        Box::pin(async move {
            let guard = self
                .grants
                .read()
                .map_err(|_| GrantError::Store("grant store lock poisoned".to_owned()))?;
            Ok(guard.values().map(CredentialGrant::policy).collect())
        })
    }

    fn delete<'a>(&'a self, name: &'a GrantName) -> GrantFuture<'a, Result<bool, GrantError>> {
        Box::pin(async move {
            let mut guard = self
                .grants
                .write()
                .map_err(|_| GrantError::Store("grant store lock poisoned".to_owned()))?;
            Ok(guard.remove(name).is_some())
        })
    }

    fn resolve<'a>(
        &'a self,
        name: &'a GrantName,
    ) -> GrantFuture<'a, Result<Option<CredentialGrant>, GrantError>> {
        Box::pin(async move {
            let guard = self
                .grants
                .read()
                .map_err(|_| GrantError::Store("grant store lock poisoned".to_owned()))?;
            Ok(guard.get(name).cloned())
        })
    }
}

/// Outbound HTTP request passed to [`granted_http_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantedHttpRequest {
    /// Target URL whose origin (`scheme + host + port`) must match the grant's allowlist.
    pub url: HttpUrl,
    /// HTTP request method (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, or `DELETE`).
    pub method: HttpMethod,
    /// Caller-supplied headers (any header colliding with the grant's credential header is replaced).
    pub headers: Vec<HeaderPair>,
    /// Optional request body bytes.
    pub body: Vec<u8>,
}

impl GrantedHttpRequest {
    /// Creates an empty [`GrantedHttpRequest`] with `method` and `url`.
    #[must_use]
    pub const fn new(method: HttpMethod, url: HttpUrl) -> Self {
        Self {
            url,
            method,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Creates a `GET` request targeting `url`.
    #[must_use]
    pub const fn get(url: HttpUrl) -> Self {
        Self::new(HttpMethod::Get, url)
    }

    /// Creates a `POST` request targeting `url` with `body`.
    #[must_use]
    pub fn post(url: HttpUrl, body: impl Into<Vec<u8>>) -> Self {
        Self {
            url,
            method: HttpMethod::Post,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    /// Appends one validated [`HeaderPair`] to [`Self::headers`].
    #[must_use]
    pub fn with_header(mut self, header: HeaderPair) -> Self {
        self.headers.push(header);
        self
    }

    /// Appends multiple [`HeaderPair`] entries to [`Self::headers`].
    #[must_use]
    pub fn with_headers(mut self, headers: impl IntoIterator<Item = HeaderPair>) -> Self {
        self.headers.extend(headers);
        self
    }

    /// Replaces the request body bytes.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }
}

#[derive(Clone, PartialEq, Eq)]
enum ScrubPattern {
    Exact(Vec<u8>),
    PercentEncoded(Vec<u8>),
}

impl ScrubPattern {
    fn len(&self) -> usize {
        match self {
            Self::Exact(b) | Self::PercentEncoded(b) => b.len(),
        }
    }

    fn matches_at(&self, haystack: &[u8], pos: usize) -> bool {
        match self {
            Self::Exact(pat) => haystack.get(pos..pos + pat.len()) == Some(pat.as_slice()),
            Self::PercentEncoded(pat) => {
                if pos + pat.len() > haystack.len() {
                    return false;
                }
                let slice = &haystack[pos..pos + pat.len()];
                let mut i = 0;
                while i < pat.len() {
                    if pat[i] == b'%'
                        && i + 2 < pat.len()
                        && pat[i + 1].is_ascii_hexdigit()
                        && pat[i + 2].is_ascii_hexdigit()
                    {
                        if slice[i] != b'%'
                            || !slice[i + 1].eq_ignore_ascii_case(&pat[i + 1])
                            || !slice[i + 2].eq_ignore_ascii_case(&pat[i + 2])
                        {
                            return false;
                        }
                        i += 3;
                    } else {
                        if slice[i] != pat[i] {
                            return false;
                        }
                        i += 1;
                    }
                }
                true
            }
        }
    }
}

struct SecretScrubber {
    patterns: Vec<ScrubPattern>,
}

fn percent_encode_with(bytes: &[u8], keep: impl Fn(u8) -> bool) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        if keep(b) {
            out.push(b);
        } else {
            out.push(b'%');
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        }
    }
    out
}

fn rfc3986_percent_encode(bytes: &[u8]) -> Vec<u8> {
    percent_encode_with(bytes, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
    })
}

fn percent_encode_unreserved_no_tilde(bytes: &[u8]) -> Vec<u8> {
    percent_encode_with(bytes, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')
    })
}

fn percent_encode_alnum_only(bytes: &[u8]) -> Vec<u8> {
    percent_encode_with(bytes, |b| b.is_ascii_alphanumeric())
}

fn json_escape_string_contents(s: &str, escape_slash: bool) -> Vec<u8> {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r"\\"),
            '/' if escape_slash => out.push_str(r"\/"),
            '\x08' => out.push_str(r"\b"),
            '\x0c' => out.push_str(r"\f"),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.into_bytes()
}

impl SecretScrubber {
    fn push_exact(patterns: &mut Vec<ScrubPattern>, bytes: Vec<u8>) {
        if !bytes.is_empty() {
            patterns.push(ScrubPattern::Exact(bytes));
        }
    }

    fn push_pct(patterns: &mut Vec<ScrubPattern>, bytes: Vec<u8>) {
        if !bytes.is_empty() {
            patterns.push(ScrubPattern::PercentEncoded(bytes));
        }
    }

    fn push_b64_and_json_variants(patterns: &mut Vec<ScrubPattern>, bytes: &[u8]) {
        let std_b64 = STANDARD.encode(bytes);
        Self::push_pct(patterns, rfc3986_percent_encode(std_b64.as_bytes()));
        if std_b64.contains('/') {
            Self::push_exact(patterns, std_b64.replace('/', r"\/").into_bytes());
        }
        Self::push_exact(patterns, std_b64.into_bytes());

        let std_nopad = STANDARD_NO_PAD.encode(bytes);
        if std_nopad.contains('/') {
            Self::push_exact(patterns, std_nopad.replace('/', r"\/").into_bytes());
        }
        Self::push_exact(patterns, std_nopad.into_bytes());
        Self::push_exact(patterns, URL_SAFE.encode(bytes).into_bytes());
        Self::push_exact(patterns, URL_SAFE_NO_PAD.encode(bytes).into_bytes());
    }

    fn new(secret: &SecretString, kind: &GrantKind) -> Self {
        let raw_str = secret.expose_secret();
        let raw = raw_str.as_bytes();
        let mut patterns = Vec::new();

        // 1. Raw secret bytes and JSON-escaped variants (including `\/` slash escapes)
        Self::push_exact(&mut patterns, raw.to_vec());
        let json_plain = json_escape_string_contents(raw_str, false);
        if json_plain != raw {
            Self::push_exact(&mut patterns, json_plain);
        }
        let json_slash = json_escape_string_contents(raw_str, true);
        if json_slash != raw {
            Self::push_exact(&mut patterns, json_slash);
        }

        // 2. Percent-encoded variants (RFC 3986, `%20` + `%7E`, alnum-only, and form-urlencoded)
        Self::push_pct(&mut patterns, rfc3986_percent_encode(raw));
        Self::push_pct(&mut patterns, percent_encode_unreserved_no_tilde(raw));
        Self::push_pct(&mut patterns, percent_encode_alnum_only(raw));
        let form_encoded: String = url::form_urlencoded::byte_serialize(raw).collect();
        Self::push_pct(&mut patterns, form_encoded.into_bytes());

        // 3. Base64 variants (standard + URL-safe, padded + unpadded, %XX, and JSON `\/`)
        Self::push_b64_and_json_variants(&mut patterns, raw);

        // 4. HTTP Basic `base64(username:secret)` variants
        if let GrantKind::Basic { username } = kind {
            let basic_pair = format!("{username}:{raw_str}");
            Self::push_b64_and_json_variants(&mut patterns, basic_pair.as_bytes());
        }

        // Longest patterns first; deduplicate exact duplicates while preferring PercentEncoded
        // over Exact when bytes match identically so %XX matches case-insensitively.
        patterns.sort_by_key(|pat| std::cmp::Reverse(pat.len()));
        let mut deduped: Vec<ScrubPattern> = Vec::with_capacity(patterns.len());
        for pat in patterns {
            let bytes = match &pat {
                ScrubPattern::Exact(v) | ScrubPattern::PercentEncoded(v) => v,
            };
            let existing = deduped.iter_mut().find(|prev| match prev {
                ScrubPattern::Exact(v) | ScrubPattern::PercentEncoded(v) => v == bytes,
            });
            match existing {
                Some(slot) => {
                    if matches!(pat, ScrubPattern::PercentEncoded(_)) {
                        *slot = pat;
                    }
                }
                None => deduped.push(pat),
            }
        }

        Self { patterns: deduped }
    }

    fn scrub_bytes(&self, input: &[u8]) -> Vec<u8> {
        if input.is_empty() || self.patterns.is_empty() {
            return input.to_vec();
        }
        const REPLACEMENT: &[u8] = b"[REDACTED]";
        let mut out = Vec::with_capacity(input.len());
        let mut i = 0usize;
        while i < input.len() {
            if let Some(pat) = self.patterns.iter().find(|p| p.matches_at(input, i)) {
                out.extend_from_slice(REPLACEMENT);
                i += pat.len();
            } else {
                out.push(input[i]);
                i += 1;
            }
        }
        out
    }

    fn scrub_str(&self, input: &str) -> String {
        let scrubbed = self.scrub_bytes(input.as_bytes());
        String::from_utf8(scrubbed)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
    }

    fn contains_secret(&self, input: &[u8]) -> bool {
        (0..input.len()).any(|i| self.patterns.iter().any(|p| p.matches_at(input, i)))
    }
}

fn inject_query_param(
    url: &HttpUrl,
    param: &str,
    secret: &SecretString,
) -> Result<HttpUrl, GrantError> {
    let mut parsed = url::Url::parse(url.as_str())
        .map_err(|e| GrantError::InvalidOrigin(format!("invalid request URL: {e}")))?;
    let retained: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| k.as_ref() != param)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    {
        let mut pairs = parsed.query_pairs_mut();
        pairs.clear();
        for (k, v) in retained {
            pairs.append_pair(&k, &v);
        }
        pairs.append_pair(param, secret.expose_secret());
    }
    Ok(HttpUrl::try_new(parsed.as_str())?)
}

/// Executes an outbound HTTP request using a named write-only [`CredentialGrant`].
///
/// Enforces:
/// 1. Caller authorization against [`CredentialGrant::allow`] before looking up origins or secrets.
/// 2. Target URL origin (`scheme + host + port`) matching [`CredentialGrant::origins`].
/// 3. DNS-pinned SSRF egress rules (`is_public_ip`) via [`safe_http_request`].
/// 4. Zero HTTP redirects (`max_redirects = 0`) so injected credentials never leak to redirected
///    hosts.
/// 5. `Accept-Encoding: identity` on outbound requests and fail-closed rejection of any
///    non-`identity` response `Content-Encoding` (`gzip`, `br`, `deflate`, `zstd`, etc.) so
///    compressed responses cannot bypass secret scrubbing.
/// 6. Credential injection per [`GrantKind`] (stripping colliding caller headers/query keys).
/// 7. Single-pass scrubbing of raw, `%XX` URL-encoded, Base64, JSON-`\/`, and `Basic` secret
///    variants from response headers, response body, and `final_url`.
///
/// # Errors
///
/// Returns [`GrantError`] on invalid caller/grant names, unauthorized callers, origin
/// mismatches, blocked redirects, SSRF/DNS/TLS/HTTP failures, or backing store errors.
#[tracing::instrument(
    name = "allen_http.granted_request",
    skip_all,
    fields(caller = %caller, grant = %grant_name, host = %request.url.host(), port = request.url.port())
)]
pub async fn granted_http_request<S: CredentialGrantStore + ?Sized>(
    store: &S,
    caller: &str,
    grant_name: &GrantName,
    request: GrantedHttpRequest,
    config: SafeHttpConfig,
) -> Result<crate::egress::SafeHttpResponse, GrantError> {
    validate_caller_id(caller)?;
    let grant = store
        .resolve(grant_name)
        .await?
        .ok_or_else(|| GrantError::NotFound(grant_name.clone()))?;

    if !grant.allow().allows(caller) {
        return Err(GrantError::UnauthorizedCaller {
            grant: grant_name.clone(),
            caller: caller.to_owned(),
        });
    }

    #[cfg(not(test))]
    if !request.url.is_tls() {
        return Err(GrantError::InsecureTargetUrl);
    }

    if !grant.origins().iter().any(|o| o.matches(&request.url)) {
        let host = request.url.host();
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        return Err(GrantError::OriginNotAllowed {
            grant: grant_name.clone(),
            target_origin: format!(
                "{}://{host_fmt}:{}",
                request.url.scheme(),
                request.url.port()
            ),
        });
    }

    grant.kind().validate()?;

    let original_url = request.url.clone();
    let mut headers = request.headers;
    if let Some(cred_hdr) = grant.kind().target_header_name() {
        headers.retain(|h| !h.name().eq_ignore_ascii_case(cred_hdr));
    }
    headers.retain(|h| !h.name().eq_ignore_ascii_case("accept-encoding"));
    headers.push(HeaderPair::try_new("Accept-Encoding", "identity")?);

    let target_url = match grant.kind() {
        GrantKind::Bearer => {
            headers.push(HeaderPair::try_new(
                "Authorization",
                format!("Bearer {}", grant.secret().expose_secret()),
            )?);
            request.url
        }
        GrantKind::Header { name } => {
            headers.push(HeaderPair::try_new(
                name.as_str(),
                grant.secret().expose_secret(),
            )?);
            request.url
        }
        GrantKind::Basic { username } => {
            let pair = format!("{username}:{}", grant.secret().expose_secret());
            let encoded = STANDARD.encode(pair.as_bytes());
            headers.push(HeaderPair::try_new(
                "Authorization",
                format!("Basic {encoded}"),
            )?);
            request.url
        }
        GrantKind::Query { param } => {
            inject_query_param(&request.url, param.as_str(), grant.secret())?
        }
    };

    // Disable redirects so injected credentials can never follow 3xx responses to another host.
    let no_redirect_config = SafeHttpConfig {
        max_redirects: 0,
        ..config
    };

    let mut resp = safe_http_request(
        &target_url,
        request.method,
        &headers,
        &request.body,
        no_redirect_config,
    )
    .await?;

    let scrubber = SecretScrubber::new(grant.secret(), grant.kind());
    for (name, val) in &resp.headers {
        if name.eq_ignore_ascii_case("content-encoding") {
            for token in val.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                if !token.eq_ignore_ascii_case("identity") {
                    return Err(GrantError::UnsupportedContentEncoding(
                        scrubber.scrub_str(token),
                    ));
                }
            }
        }
    }

    resp.body = scrubber.scrub_bytes(&resp.body);
    for (name, val) in &mut resp.headers {
        *name = scrubber.scrub_str(name);
        *val = scrubber.scrub_str(val);
    }
    if scrubber.contains_secret(resp.final_url.as_str().as_bytes()) {
        resp.final_url = original_url;
    }

    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::EgressPolicy;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn grant_name(s: &str) -> GrantName {
        GrantName::try_new(s).unwrap()
    }

    #[test]
    fn grant_name_origin_and_allow_policy_validation() {
        // GrantName valid and invalid cases
        assert!(GrantName::try_new("github-api_1.v2").is_ok());
        assert!(GrantName::try_new("a").is_ok());
        assert!(GrantName::try_new("a".repeat(128)).is_ok());
        assert!(GrantName::try_new("").is_err());
        assert!(GrantName::try_new("a".repeat(129)).is_err());
        assert!(GrantName::try_new(".dotstart").is_err());
        assert!(GrantName::try_new("-dashstart").is_err());
        assert!(GrantName::try_new("_understart").is_err());
        assert!(GrantName::try_new("Upper").is_err());
        assert!(GrantName::try_new("bad/name").is_err());
        assert!(GrantName::try_new("bad name").is_err());

        // OriginPattern requires https://, rejects paths/queries/wildcards/userinfo, normalizes :443
        let o1 = OriginPattern::try_new("HTTPS://Api.GitHub.com:443").unwrap();
        let o2 = OriginPattern::try_new("https://api.github.com/").unwrap();
        assert_eq!(o1, o2);
        assert_eq!(o1.as_str(), "https://api.github.com");
        assert_eq!(o1.port(), 443);

        let url_default = HttpUrl::try_new("https://api.github.com/user").unwrap();
        let url_explicit_443 = HttpUrl::try_new("https://api.github.com:443/user").unwrap();
        let url_wrong_port = HttpUrl::try_new("https://api.github.com:8443/user").unwrap();
        let url_wrong_scheme = HttpUrl::try_new("http://api.github.com/user").unwrap();
        assert!(o1.matches(&url_default));
        assert!(o1.matches(&url_explicit_443));
        assert!(!o1.matches(&url_wrong_port));
        assert!(!o1.matches(&url_wrong_scheme));

        assert!(OriginPattern::try_new("http://api.github.com").is_err());
        assert!(OriginPattern::try_new("https://*.github.com").is_err());
        assert!(OriginPattern::try_new("https://api.github.com/v1").is_err());
        assert!(OriginPattern::try_new("https://api.github.com?x=1").is_err());
        assert!(OriginPattern::try_new("https://user:pw@api.github.com").is_err());
        assert!(OriginPattern::try_new("https://api.github.com:0").is_err());

        // 1..=64 origins constraint
        let too_many: Vec<OriginPattern> = (1..=65)
            .map(|i| OriginPattern::try_new(format!("https://host{i}.example.com")).unwrap())
            .collect();
        let allow = GrantAllowPolicy::single("worker-1").unwrap();
        let secret = SecretString::try_new("demo-grant-secret-value").unwrap();
        assert!(matches!(
            CredentialGrant::try_new(
                grant_name("empty"),
                GrantKind::Bearer,
                vec![],
                allow.clone(),
                secret.clone(),
            ),
            Err(GrantError::EmptyOrigins)
        ));
        assert!(matches!(
            CredentialGrant::try_new(
                grant_name("many"),
                GrantKind::Bearer,
                too_many,
                allow.clone(),
                secret,
            ),
            Err(GrantError::TooManyOrigins { count: 65, max: 64 })
        ));

        // GrantAllowPolicy fail-closed
        assert!(!GrantAllowPolicy::deny_all().allows("worker-1"));
        assert!(allow.allows("worker-1"));
        assert!(!allow.allows("worker-2"));
        assert!(!allow.allows(""));
    }

    #[tokio::test]
    async fn write_only_store_and_debug_never_expose_secret() {
        let raw_secret = "demo-opaque-secret-value-42";
        let secret = SecretString::try_new(raw_secret).unwrap();
        let grant = CredentialGrant::try_new(
            grant_name("svc.token"),
            GrantKind::bearer(),
            vec![OriginPattern::try_new("https://api.example.com").unwrap()],
            GrantAllowPolicy::single("agent-a").unwrap(),
            secret,
        )
        .unwrap();

        let dbg = format!("{grant:?}");
        let disp = format!("{grant}");
        assert!(!dbg.contains(raw_secret), "Debug leaked secret: {dbg}");
        assert!(!disp.contains(raw_secret), "Display leaked secret: {disp}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(disp.contains("[REDACTED]"));

        let store = InMemoryGrantStore::new();
        store.put(grant).await.unwrap();
        let store_dbg = format!("{store:?}");
        assert!(!store_dbg.contains(raw_secret));

        let policies = store.list_policies().await.unwrap();
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].name, grant_name("svc.token"));
        assert!(!format!("{policies:?}").contains(raw_secret));

        assert!(store.delete(&grant_name("svc.token")).await.unwrap());
        assert!(!store.delete(&grant_name("svc.token")).await.unwrap());
        assert!(store.list_policies().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn unauthorized_caller_and_wrong_origin_scheme_port_rejected() {
        let raw_secret = "demo-caller-guard-secret";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let allowed_url = HttpUrl::try_new(format!("http://{addr}/data")).unwrap();

        let store = InMemoryGrantStore::new().with_grant(
            CredentialGrant::try_new(
                grant_name("internal-svc"),
                GrantKind::header("X-Service-Key").unwrap(),
                vec![OriginPattern::http_loopback_for_test(&allowed_url)],
                GrantAllowPolicy::single("worker-allowed").unwrap(),
                SecretString::try_new(raw_secret).unwrap(),
            )
            .unwrap(),
        );

        let cfg = SafeHttpConfig {
            egress: EgressPolicy::AllowPrivateLoopback,
            ..SafeHttpConfig::default()
        };

        // Unauthorized caller rejected before touching network
        let err = granted_http_request(
            &store,
            "worker-intruder",
            &grant_name("internal-svc"),
            GrantedHttpRequest::get(allowed_url.clone()),
            cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, GrantError::UnauthorizedCaller { .. }));
        assert!(!err.to_string().contains(raw_secret));
        assert!(!format!("{err:?}").contains(raw_secret));

        // Wrong port rejected
        let wrong_port_url =
            HttpUrl::try_new(format!("http://127.0.0.1:{}/data", addr.port() + 1)).unwrap();
        let err = granted_http_request(
            &store,
            "worker-allowed",
            &grant_name("internal-svc"),
            GrantedHttpRequest::get(wrong_port_url),
            cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, GrantError::OriginNotAllowed { .. }));
        assert!(!err.to_string().contains(raw_secret));

        // Wrong scheme rejected (grant allows http://127.0.0.1:port in test, request uses https://)
        let wrong_scheme_url = HttpUrl::try_new(format!("https://{addr}/data")).unwrap();
        let err = granted_http_request(
            &store,
            "worker-allowed",
            &grant_name("internal-svc"),
            GrantedHttpRequest::get(wrong_scheme_url),
            cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, GrantError::OriginNotAllowed { .. }));

        // Wrong host rejected (PublicOnly HTTPS grant checked against https://wrong.example)
        let https_store = InMemoryGrantStore::new().with_grant(
            CredentialGrant::try_new(
                grant_name("public-api"),
                GrantKind::Bearer,
                vec![OriginPattern::try_new("https://allowed.example.com").unwrap()],
                GrantAllowPolicy::single("worker-allowed").unwrap(),
                SecretString::try_new(raw_secret).unwrap(),
            )
            .unwrap(),
        );
        let wrong_host = HttpUrl::try_new("https://evil.example.com/steal").unwrap();
        let err = granted_http_request(
            &https_store,
            "worker-allowed",
            &grant_name("public-api"),
            GrantedHttpRequest::get(wrong_host),
            SafeHttpConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, GrantError::OriginNotAllowed { .. }));

        // SSRF check preserved when origin allows a public domain that resolves/points to loopback
        let loopback_ip_grant = InMemoryGrantStore::new().with_grant(
            CredentialGrant::try_new(
                grant_name("loopback-blocked"),
                GrantKind::Bearer,
                vec![OriginPattern::try_new("https://127.0.0.1:8443").unwrap()],
                GrantAllowPolicy::single("worker-allowed").unwrap(),
                SecretString::try_new(raw_secret).unwrap(),
            )
            .unwrap(),
        );
        let ssrf_err = granted_http_request(
            &loopback_ip_grant,
            "worker-allowed",
            &grant_name("loopback-blocked"),
            GrantedHttpRequest::get(HttpUrl::try_new("https://127.0.0.1:8443/meta").unwrap()),
            SafeHttpConfig::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            ssrf_err,
            GrantError::Http(SafeHttpError::NonPublicIpRefused { .. })
        ));
    }

    #[tokio::test]
    async fn cross_origin_redirect_is_blocked_without_contacting_target() {
        let evil_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let evil_addr = evil_listener.local_addr().unwrap();
        let (hit_tx, mut hit_rx) = tokio::sync::oneshot::channel::<()>();
        let evil_task = tokio::spawn(async move {
            if let Ok((_s, _)) = evil_listener.accept().await {
                let _ = hit_tx.send(());
            }
        });

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut s, _) = origin_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{evil_addr}/capture\r\nContent-Length: 0\r\n\r\n"
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let start_url = HttpUrl::try_new(format!("http://{origin_addr}/start")).unwrap();
        let store = InMemoryGrantStore::new().with_grant(
            CredentialGrant::try_new(
                grant_name("redir-test"),
                GrantKind::header("X-Custom-Secret").unwrap(),
                vec![OriginPattern::http_loopback_for_test(&start_url)],
                GrantAllowPolicy::single("worker-1").unwrap(),
                SecretString::try_new("demo-redirect-secret-99").unwrap(),
            )
            .unwrap(),
        );

        let cfg = SafeHttpConfig {
            egress: EgressPolicy::AllowPrivateLoopback,
            max_redirects: 5,
            ..SafeHttpConfig::default()
        };
        let err = granted_http_request(
            &store,
            "worker-1",
            &grant_name("redir-test"),
            GrantedHttpRequest::get(start_url),
            cfg,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, GrantError::RedirectBlocked), "got {err:?}");
        origin_task.await.unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            hit_rx.try_recv().is_err(),
            "redirect target server must never be contacted"
        );
        evil_task.abort();
    }

    #[tokio::test]
    async fn injects_credentials_and_scrubs_raw_percent_and_base64_echoes() {
        let raw_secret = "alpha+beta/gamma=99!";
        let b64_std = STANDARD.encode(raw_secret.as_bytes());
        let b64_std_nopad = STANDARD_NO_PAD.encode(raw_secret.as_bytes());
        let b64_url = URL_SAFE.encode(raw_secret.as_bytes());
        let b64_url_nopad = URL_SAFE_NO_PAD.encode(raw_secret.as_bytes());
        let pct_upper = String::from_utf8(rfc3986_percent_encode(raw_secret.as_bytes())).unwrap();
        let pct_lower = pct_upper.to_ascii_lowercase();

        let basic_user = "svc-user";
        let basic_pair = format!("{basic_user}:{raw_secret}");
        let basic_b64 = STANDARD.encode(basic_pair.as_bytes());
        let basic_url_nopad = URL_SAFE_NO_PAD.encode(basic_pair.as_bytes());

        // Test Bearer + Header + Query + Basic against a multi-request local server
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let captured_srv = Arc::clone(&captured);
        let b64_std_c = b64_std.clone();
        let b64_std_nopad_c = b64_std_nopad.clone();
        let b64_url_c = b64_url.clone();
        let b64_url_nopad_c = b64_url_nopad.clone();
        let pct_upper_c = pct_upper.clone();
        let pct_lower_c = pct_lower.clone();
        let basic_b64_c = basic_b64.clone();
        let basic_url_nopad_c = basic_url_nopad.clone();

        let srv = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req_txt = String::from_utf8_lossy(&buf[..n]).into_owned();
                captured_srv.lock().unwrap().push(req_txt);

                let body = format!(
                    "raw={raw_secret} pct_u={pct_upper_c} pct_l={pct_lower_c} \
                     b64={b64_std_c} nopad={b64_std_nopad_c} url={b64_url_c} url_np={b64_url_nopad_c} \
                     basic={basic_b64_c} basic_unp={basic_url_nopad_c}"
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     X-Echo-Raw: Bearer {raw_secret}\r\n\
                     X-Echo-Pct: {pct_lower_c}\r\n\
                     X-Echo-B64: {b64_url_c}\r\n\
                     X-Echo-Basic: Basic {basic_b64_c}\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let base_url = HttpUrl::try_new(format!("http://{addr}/echo?keep=1")).unwrap();
        let origin = OriginPattern::http_loopback_for_test(&base_url);
        let allow = GrantAllowPolicy::single("worker-1").unwrap();
        let secret = SecretString::try_new(raw_secret).unwrap();

        let store = InMemoryGrantStore::new()
            .with_grant(
                CredentialGrant::try_new(
                    grant_name("g-bearer"),
                    GrantKind::Bearer,
                    vec![origin.clone()],
                    allow.clone(),
                    secret.clone(),
                )
                .unwrap(),
            )
            .with_grant(
                CredentialGrant::try_new(
                    grant_name("g-header"),
                    GrantKind::header("X-Api-Token").unwrap(),
                    vec![origin.clone()],
                    allow.clone(),
                    secret.clone(),
                )
                .unwrap(),
            )
            .with_grant(
                CredentialGrant::try_new(
                    grant_name("g-query"),
                    GrantKind::query("api_key").unwrap(),
                    vec![origin.clone()],
                    allow.clone(),
                    secret.clone(),
                )
                .unwrap(),
            )
            .with_grant(
                CredentialGrant::try_new(
                    grant_name("g-basic"),
                    GrantKind::basic(basic_user).unwrap(),
                    vec![origin],
                    allow,
                    secret,
                )
                .unwrap(),
            );

        let cfg = SafeHttpConfig {
            egress: EgressPolicy::AllowPrivateLoopback,
            ..SafeHttpConfig::default()
        };

        let forbidden_fragments = [
            raw_secret,
            &pct_upper,
            &pct_lower,
            &b64_std,
            &b64_std_nopad,
            &b64_url,
            &b64_url_nopad,
            &basic_b64,
            &basic_url_nopad,
        ];

        for gname in ["g-bearer", "g-header", "g-query", "g-basic"] {
            let mut req = GrantedHttpRequest::get(base_url.clone());
            if gname == "g-bearer" {
                // Caller-supplied colliding header must be stripped and replaced cleanly.
                req = req.with_header(HeaderPair::try_new("Authorization", "Bearer fake").unwrap());
            }
            let resp = granted_http_request(&store, "worker-1", &grant_name(gname), req, cfg)
                .await
                .unwrap();
            assert_eq!(resp.status, 200);
            let body_text = String::from_utf8(resp.body.clone()).unwrap();
            for frag in &forbidden_fragments {
                assert!(
                    !body_text.contains(frag),
                    "body leaked {frag:?} for grant {gname}: {body_text}"
                );
                assert!(
                    !resp.final_url.as_str().contains(frag),
                    "final_url leaked {frag:?} for grant {gname}: {}",
                    resp.final_url
                );
                for (k, v) in &resp.headers {
                    assert!(
                        !k.contains(frag) && !v.contains(frag),
                        "header {k}={v} leaked {frag:?} for grant {gname}"
                    );
                }
            }
            assert!(body_text.contains("[REDACTED]"));
        }

        srv.await.unwrap();
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 4);
        assert!(reqs[0].contains(&format!("authorization: Bearer {raw_secret}")));
        assert!(!reqs[0].contains("Bearer fake"));
        assert!(reqs[1].contains(&format!("x-api-token: {raw_secret}")));
        assert!(reqs[2].contains(&format!("keep=1&api_key={pct_upper}")));
        assert!(reqs[3].contains(&format!("authorization: Basic {basic_b64}")));
    }

    #[test]
    fn rejects_crlf_secrets_and_scrubs_space_form_urlencoded() {
        let origin = OriginPattern::try_new("https://api.example.com").unwrap();
        let allow = GrantAllowPolicy::single("worker-1").unwrap();
        let crlf_secret = SecretString::try_new("tok\r\nX-Injected: 1").unwrap();
        assert!(matches!(
            CredentialGrant::try_new(
                grant_name("crlf"),
                GrantKind::Bearer,
                vec![origin.clone()],
                allow.clone(),
                crlf_secret,
            ),
            Err(GrantError::InvalidSecretFraming)
        ));
        assert!(GrantKind::header("Host").is_err());
        assert!(GrantKind::query("a=b").is_err());
        assert!(GrantKind::basic("user:bad").is_err());

        let space_secret = SecretString::try_new("part one/two").unwrap();
        let scrubber = SecretScrubber::new(&space_secret, &GrantKind::Bearer);
        let scrubbed = scrubber.scrub_str("form=part+one%2ftwo rfc=part%20one%2Ftwo");
        assert!(!scrubbed.contains("part+one"));
        assert!(!scrubbed.contains("part%20one"));
        assert_eq!(scrubbed, "form=[REDACTED] rfc=[REDACTED]");
    }

    #[test]
    fn rejects_short_secrets_and_scrubs_tilde_percent_and_json_escaped_slashes() {
        let origin = OriginPattern::try_new("https://api.example.com").unwrap();
        let allow = GrantAllowPolicy::single("worker-1").unwrap();

        for short in ["a", "ab", "abc"] {
            let err = CredentialGrant::try_new(
                grant_name("short"),
                GrantKind::Bearer,
                vec![origin.clone()],
                allow.clone(),
                SecretString::try_new(short).unwrap(),
            )
            .unwrap_err();
            assert!(matches!(
                err,
                GrantError::SecretTooShort {
                    min: MIN_GRANT_SECRET_LEN,
                    ..
                }
            ));
        }

        // Regression: percent-encoded `%20` + `%7E` (`urllib.parse.quote(..., safe='')` style)
        // and JSON-escaped `\/` inside Base64 (`/`) + raw secrets must be scrubbed cleanly.
        let tilde_slash_secret = SecretString::try_new("tok ~????/c").unwrap();
        let b64_std = STANDARD.encode(tilde_slash_secret.expose_secret().as_bytes());
        assert!(b64_std.contains('/'), "test secret base64 must contain '/'");
        let b64_json_escaped = b64_std.replace('/', r"\/");
        let raw_json_escaped = r"tok ~????\/c";

        let scrubber = SecretScrubber::new(&tilde_slash_secret, &GrantKind::basic("svc").unwrap());
        let basic_b64 =
            STANDARD.encode(format!("svc:{}", tilde_slash_secret.expose_secret()).as_bytes());
        assert!(
            basic_b64.contains('/'),
            "test basic base64 must contain '/'"
        );
        let basic_b64_escaped = basic_b64.replace('/', r"\/");
        let payload = format!(
            "q=tok%20%7E%3F%3F%3F%3F%2Fc json_raw=\"{raw_json_escaped}\" json_b64=\"{b64_json_escaped}\" json_basic=\"{basic_b64_escaped}\""
        );
        let cleaned = scrubber.scrub_str(&payload);
        assert_eq!(
            cleaned,
            "q=[REDACTED] json_raw=\"[REDACTED]\" json_b64=\"[REDACTED]\" json_basic=\"[REDACTED]\""
        );
        // Common HTTP headers like `date` are never touched by short-secret rejection.
        assert_eq!(scrubber.scrub_str("date"), "date");
    }

    #[tokio::test]
    async fn overrides_accept_encoding_to_identity_and_rejects_compressed_responses() {
        let raw_secret = "demo-encoding-secret-77";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = HttpUrl::try_new(format!("http://{addr}")).unwrap();

        let store = InMemoryGrantStore::new().with_grant(
            CredentialGrant::try_new(
                grant_name("enc-check"),
                GrantKind::bearer(),
                vec![OriginPattern::http_loopback_for_test(&base_url)],
                GrantAllowPolicy::single("worker-enc").unwrap(),
                SecretString::try_new(raw_secret).unwrap(),
            )
            .unwrap(),
        );

        let seen_accept_enc = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_clone = Arc::clone(&seen_accept_enc);
        let srv = tokio::spawn(async move {
            let body1 = format!("ok {raw_secret}");
            let responses = [
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: Identity, identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body1}",
                    body1.len()
                ),
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngzip".to_owned(),
                "HTTP/1.1 200 OK\r\nContent-Encoding: identity, br\r\nContent-Length: 2\r\nConnection: close\r\n\r\nbr".to_owned(),
            ];
            for raw_resp in responses {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
                let ae_lines: String = req_text
                    .lines()
                    .filter(|l| l.to_ascii_lowercase().starts_with("accept-encoding:"))
                    .collect::<Vec<_>>()
                    .join(";");
                seen_clone.lock().unwrap().push(ae_lines);
                sock.write_all(raw_resp.as_bytes()).await.unwrap();
            }
        });

        let cfg = SafeHttpConfig {
            egress: EgressPolicy::AllowPrivateLoopback,
            ..SafeHttpConfig::default()
        };

        // 1. Caller's `Accept-Encoding: gzip, br` is stripped & replaced with `identity`;
        //    `Content-Encoding: Identity, identity` passes and scrubs secret.
        let req1 = GrantedHttpRequest::get(HttpUrl::try_new(format!("http://{addr}/1")).unwrap())
            .with_header(HeaderPair::try_new("Accept-Encoding", "gzip, br").unwrap());
        let ok_resp =
            granted_http_request(&store, "worker-enc", &grant_name("enc-check"), req1, cfg)
                .await
                .unwrap();
        assert_eq!(String::from_utf8(ok_resp.body).unwrap(), "ok [REDACTED]");

        // 2. `Content-Encoding: gzip` fails closed.
        let req2 = GrantedHttpRequest::get(HttpUrl::try_new(format!("http://{addr}/2")).unwrap());
        let err_gzip =
            granted_http_request(&store, "worker-enc", &grant_name("enc-check"), req2, cfg)
                .await
                .unwrap_err();
        assert!(matches!(
            err_gzip,
            GrantError::UnsupportedContentEncoding(ref enc) if enc == "gzip"
        ));

        // 3. `Content-Encoding: identity, br` fails closed.
        let req3 = GrantedHttpRequest::get(HttpUrl::try_new(format!("http://{addr}/3")).unwrap());
        let err_br =
            granted_http_request(&store, "worker-enc", &grant_name("enc-check"), req3, cfg)
                .await
                .unwrap_err();
        assert!(matches!(
            err_br,
            GrantError::UnsupportedContentEncoding(ref enc) if enc == "br"
        ));

        srv.await.unwrap();
        let captured = seen_accept_enc.lock().unwrap();
        assert_eq!(captured.len(), 3);
        for ae in captured.iter() {
            assert_eq!(ae.to_ascii_lowercase(), "accept-encoding: identity");
        }
    }

    #[test]
    fn origin_pattern_rejects_non_ascii_spanning_byte_8_without_panicking() {
        for bad in ["aéééé", "éééééééé", "🚀日本語test", "ht🚀ps://example.com"]
        {
            let err = OriginPattern::try_new(bad).expect_err("non-https origin must be rejected");
            assert!(matches!(err, GrantError::InvalidOrigin(_)));
        }
        let ok = OriginPattern::try_new("HTTPS://api.example.com").expect("valid https origin");
        assert_eq!(ok.as_str(), "https://api.example.com");
    }
}
