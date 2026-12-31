//! SSRF-guarded HTTP/1.1 + HTTP/2 + TLS client for outbound web fetches and model catalog
//! discovery.
//!
//! [`safe_http_request`] resolves DNS before connecting, rejects private, loopback,
//! link-local, CGNAT, multicast, and cloud metadata IP addresses under
//! [`EgressPolicy::PublicOnly`], pins the validated [`std::net::SocketAddr`] to prevent
//! DNS rebinding (including in connection pool keys), validates every redirect hop manually,
//! strips sensitive headers on cross-origin redirects, and enforces explicit timeouts and
//! response size limits.

use crate::client::HttpBodyError;
use crate::pool::{
    RequestTimings, TransportError, TransportMode, TransportRequest, execute_http_request,
};
use allen_types::http::{HeaderPair, HttpTimeouts, HttpUrl, InvalidUrlError};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::str::FromStr;
use std::time::Instant;
use strum::VariantArray as _;
use thiserror::Error;

const MAX_REDIRECTS: usize = 5;

/// Egress network policy controlling whether loopback and private IP targets are permitted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum EgressPolicy {
    /// Rejects loopback, RFC1918, link-local, CGNAT, multicast, documentation, and metadata targets.
    #[default]
    PublicOnly,
    /// Permits loopback and private IP targets, such as local model servers or integration test fixtures.
    AllowPrivateLoopback,
}

/// HTTP request methods supported by [`safe_http_request`].
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    strum::IntoStaticStr,
    strum::Display,
    strum::VariantArray,
)]
#[strum(serialize_all = "UPPERCASE")]
pub enum HttpMethod {
    /// HTTP `GET` request.
    Get,
    /// HTTP `HEAD` request; discards any response body.
    Head,
    /// HTTP `POST` request.
    Post,
    /// HTTP `PUT` request.
    Put,
    /// HTTP `PATCH` request.
    Patch,
    /// HTTP `DELETE` request.
    Delete,
}

impl HttpMethod {
    /// Returns the uppercase HTTP method token (for example `"GET"` or `"POST"`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// Returns `true` when `Content-Length: 0` should be sent even for an empty body
    /// (`POST`, `PUT`, and `PATCH`).
    #[must_use]
    pub const fn sends_content_length_when_empty(self) -> bool {
        matches!(self, Self::Post | Self::Put | Self::Patch)
    }
}

/// Error returned when parsing an unsupported HTTP method string with [`HttpMethod::from_str`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("unsupported HTTP method {0:?}")]
pub struct InvalidHttpMethodError(
    /// The unrecognized method string supplied by the caller.
    pub String,
);

impl FromStr for HttpMethod {
    type Err = InvalidHttpMethodError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        Self::VARIANTS
            .iter()
            .copied()
            .find(|m| m.as_str().eq_ignore_ascii_case(trimmed))
            .ok_or_else(|| InvalidHttpMethodError(s.to_owned()))
    }
}

/// Typed failure returned by [`safe_http_request`].
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum SafeHttpError {
    /// A redirect `Location` header could not be resolved into a valid [`HttpUrl`].
    #[error("invalid redirect URL: {0}")]
    InvalidRedirectUrl(#[from] InvalidUrlError),
    /// A hostname matching a forbidden local or internal suffix (`localhost`, `.local`, `.internal`) was refused under [`EgressPolicy::PublicOnly`].
    #[error("refused private/internal hostname: {host}")]
    PrivateHostRefused {
        /// The rejected hostname.
        host: String,
    },
    /// A literal non-public IP address was refused under [`EgressPolicy::PublicOnly`].
    #[error("refused non-public IP address: {ip}")]
    NonPublicIpRefused {
        /// The rejected IP address.
        ip: IpAddr,
    },
    /// DNS resolution for `host` yielded at least one non-public IP address under [`EgressPolicy::PublicOnly`].
    #[error("refused DNS target {host} resolving to non-public IP {ip}")]
    DnsNonPublicIpRefused {
        /// The hostname whose DNS answer contained a non-public address.
        host: String,
        /// The non-public IP address returned by DNS.
        ip: IpAddr,
    },
    /// DNS lookup failed for `host`.
    #[error("DNS resolution failed for {host}: {source}")]
    DnsFailed {
        /// The hostname that failed to resolve.
        host: String,
        /// The underlying OS resolver error.
        source: std::io::Error,
    },
    /// DNS lookup succeeded but returned zero socket addresses for `host`.
    #[error("DNS resolution returned no addresses for {host}")]
    DnsNoAddresses {
        /// The hostname with an empty DNS result.
        host: String,
    },
    /// Establishing the TCP connection exceeded [`HttpTimeouts::connect`].
    #[error("connect timed out")]
    ConnectTimeout,
    /// Establishing the TCP connection failed with an I/O error.
    #[error("connect failed: {0}")]
    ConnectFailed(#[source] std::io::Error),
    /// Building the process `rustls` client configuration failed.
    #[error("TLS configuration failed: {0}")]
    TlsConfig(String),
    /// The target hostname is not a valid TLS SNI server name.
    #[error("invalid TLS server name: {host}")]
    InvalidTlsServerName {
        /// The invalid SNI hostname.
        host: String,
    },
    /// Completing the TLS handshake exceeded [`HttpTimeouts::connect`].
    #[error("TLS handshake timed out")]
    TlsHandshakeTimeout,
    /// Completing the TLS handshake failed with an I/O or TLS error.
    #[error("TLS handshake failed: {0}")]
    TlsHandshakeFailed(#[source] std::io::Error),
    /// Writing the HTTP request exceeded [`HttpTimeouts::connect`].
    #[error("write request timed out")]
    WriteTimeout,
    /// Writing or flushing the HTTP request failed with an I/O error.
    #[error("write request failed: {0}")]
    WriteFailed(#[source] std::io::Error),
    /// Waiting for response headers or the next body chunk exceeded the configured timeout.
    #[error("response timed out")]
    ReadTimeout,
    /// Reading from the response socket failed with an I/O error.
    #[error("read response failed: {0}")]
    ReadFailed(#[source] std::io::Error),
    /// The response header block exceeded the 64 KiB safety cap.
    #[error("response headers exceed 64 KiB")]
    HeadersTooLarge,
    /// The server returned syntactically invalid, truncated, or conflicting HTTP/1.1 framing.
    #[error("{0}")]
    MalformedResponse(String),
    /// The decoded response body exceeded [`HttpTimeouts::max_response_bytes`].
    #[error("response body exceeds max_response_bytes {max_bytes}")]
    ResponseTooLarge {
        /// The configured byte limit that was exceeded.
        max_bytes: usize,
    },
    /// The response chain exceeded [`SafeHttpConfig::max_redirects`] hops.
    #[error("exceeded maximum redirect hops ({max_redirects})")]
    TooManyRedirects {
        /// The configured redirect hop limit.
        max_redirects: usize,
    },
}

/// Configuration for [`safe_http_request`], including timeouts, redirect bounds, and SSRF egress policy.
///
/// [`Default::default`] sets a 512 KiB response size cap, at most 5 redirects,
/// [`EgressPolicy::PublicOnly`], and [`TransportMode::PooledHttp2`].
#[derive(Clone, Copy, Debug)]
pub struct SafeHttpConfig {
    /// Network timeouts and maximum decoded response body size.
    pub timeouts: HttpTimeouts,
    /// Maximum number of HTTP `301`/`302`/`303`/`307`/`308` redirect hops to follow.
    pub max_redirects: usize,
    /// Controls whether non-public and loopback IP targets are refused or allowed.
    pub egress: EgressPolicy,
    /// Connection pooling and HTTP/2 negotiation policy.
    pub transport: TransportMode,
}

impl Default for SafeHttpConfig {
    fn default() -> Self {
        Self {
            timeouts: HttpTimeouts {
                max_response_bytes: NonZeroUsize::MIN.saturating_add(512 * 1024 - 1),
                ..HttpTimeouts::default()
            },
            max_redirects: MAX_REDIRECTS,
            egress: EgressPolicy::PublicOnly,
            transport: TransportMode::PooledHttp2,
        }
    }
}

/// Completed HTTP response returned by [`safe_http_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafeHttpResponse {
    /// Final URL after following any redirects.
    pub final_url: HttpUrl,
    /// Numeric HTTP status code (for example `200` or `404`).
    pub status: u16,
    /// Raw response headers as `(name, value)` pairs in wire order.
    pub headers: Vec<(String, String)>,
    /// Decoded response body bytes (always empty for [`HttpMethod::Head`]).
    pub body: Vec<u8>,
    /// Per-phase transport timings and negotiated HTTP/TLS metadata for the final hop.
    pub timings: RequestTimings,
}

impl SafeHttpResponse {
    /// Returns the first response header value whose name matches `name` ASCII case-insensitively.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Returns `true` when `ip` is a globally routable public unicast address safe for outbound web fetches.
///
/// Rejects IPv4 unspecified (`0.0.0.0/8`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`),
/// CGNAT (`100.64/10`), loopback (`127/8`), link-local and cloud metadata (`169.254/16`),
/// documentation/benchmark ranges, multicast, and reserved ranges. For IPv6, accepts only
/// global unicast (`2000::/3`) without its special-purpose blocks (`2001::/23`,
/// `2001:db8::/32`, `2002::/16`, `3fff::/20`), and inspects the embedded IPv4 address for
/// IPv4-mapped (`::ffff:0:0/96`) and NAT64 (`64:ff9b::/96`) forms.
///
/// # Examples
///
/// ```rust
/// use allen_http::is_public_ip;
/// use std::net::IpAddr;
///
/// assert!(is_public_ip("1.1.1.1".parse::<IpAddr>().unwrap()));
/// assert!(!is_public_ip("127.0.0.1".parse::<IpAddr>().unwrap()));
/// assert!(!is_public_ip("169.254.169.254".parse::<IpAddr>().unwrap()));
/// assert!(!is_public_ip("::ffff:169.254.169.254".parse::<IpAddr>().unwrap()));
/// ```
#[must_use]
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 (unspecified / this network)
    if o[0] == 0 {
        return false;
    }
    // 10.0.0.0/8 (RFC1918)
    if o[0] == 10 {
        return false;
    }
    // 100.64.0.0/10 (CGNAT / Tailscale / shared address space)
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return false;
    }
    // 127.0.0.0/8 (loopback)
    if o[0] == 127 {
        return false;
    }
    // 169.254.0.0/16 (link-local + AWS/GCP/Azure IMDS 169.254.169.254)
    if o[0] == 169 && o[1] == 254 {
        return false;
    }
    // 172.16.0.0/12 (RFC1918)
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return false;
    }
    // 192.0.0.0/24, 192.0.2.0/24 (TEST-NET-1), 192.168.0.0/16 (RFC1918)
    if o[0] == 192 && (o[1] == 0 && (o[2] == 0 || o[2] == 2) || o[1] == 168) {
        return false;
    }
    // 198.18.0.0/15 (benchmarking), 198.51.100.0/24 (TEST-NET-2)
    if o[0] == 198 && ((18..=19).contains(&o[1]) || (o[1] == 51 && o[2] == 100)) {
        return false;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return false;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / broadcast)
    if o[0] >= 224 {
        return false;
    }
    true
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let segs = ip.segments();
    // NAT64 well-known prefix 64:ff9b::/96 (check embedded IPv4)
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_public_ipv4(embedded);
    }
    // Only 2000::/3 is assigned for global unicast. Inside it, these blocks are special-purpose:
    // 2001::/23 (Teredo, benchmarking, ORCHID), 2001:db8::/32 and 3fff::/20 (documentation),
    // and 2002::/16 (6to4, which carries an arbitrary IPv4 address).
    (segs[0] & 0xe000) == 0x2000
        && !(segs[0] == 0x2001 && (segs[1] < 0x0200 || segs[1] == 0x0db8))
        && segs[0] != 0x2002
        && !(segs[0] == 0x3fff && segs[1] < 0x1000)
}

/// Returns `true` when `host` names a local or internal domain (`localhost`, `.localhost`,
/// `.local`, `.internal`, or `metadata.google.internal`).
#[must_use]
pub fn is_forbidden_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower == "metadata.google.internal"
}

/// Parses a literal IP host. A trailing dot is the DNS root, so `127.0.0.1.` is an address too.
fn parse_ip_host(host: &str) -> Option<IpAddr> {
    host.trim_end_matches('.').parse().ok()
}

fn is_obfuscated_numeric_ipv4(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    !trimmed.is_empty()
        && trimmed.split('.').all(|seg| {
            !seg.is_empty()
                && (seg.bytes().all(|b| b.is_ascii_digit())
                    || seg.starts_with("0x")
                    || seg.starts_with("0X"))
        })
        && trimmed.parse::<std::net::Ipv4Addr>().is_err()
}

/// Validation error returned by [`validate_public_http_url`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PublicUrlError {
    /// Input URL failed syntactic or scheme validation.
    #[error(transparent)]
    InvalidUrl(#[from] InvalidUrlError),
    /// Hostname targets a local or internal domain (`localhost`, `.local`, `.internal`).
    #[error("refused private or internal host '{host}'")]
    PrivateHost {
        /// The rejected hostname.
        host: String,
    },
    /// Literal IP address falls outside globally routable public unicast ranges.
    #[error("refused non-public IP address '{ip}'")]
    NonPublicIp {
        /// The rejected IP address.
        ip: IpAddr,
    },
    /// Hostname matches an obfuscated numeric IPv4 encoding (decimal, hex, or octal).
    #[error("refused obfuscated numeric IP host '{host}'")]
    ObfuscatedNumericIp {
        /// The rejected host string.
        host: String,
    },
}

/// Validates that `raw` is a syntactically well-formed `http://` or `https://` [`HttpUrl`]
/// whose host is not an internal hostname, obfuscated numeric IP, or literal non-public IP.
///
/// The host must be ASCII without percent-encoding; write international names in Punycode.
///
/// # Errors
///
/// Returns [`PublicUrlError`] if `raw` violates any scheme, host, or SSRF guard.
pub fn validate_public_http_url(raw: &str) -> Result<HttpUrl, PublicUrlError> {
    let url = HttpUrl::try_new(raw)?;
    let host = url.host();
    // Other clients decode or normalize such hosts, for example `%3127.0.0.1` to `127.0.0.1`.
    if !host.is_ascii() || host.contains('%') {
        return Err(InvalidUrlError::InvalidHost.into());
    }
    if is_forbidden_hostname(&host) {
        return Err(PublicUrlError::PrivateHost { host });
    }
    if let Some(ip) = parse_ip_host(&host) {
        if !is_public_ip(ip) {
            return Err(PublicUrlError::NonPublicIp { ip });
        }
    } else if is_obfuscated_numeric_ipv4(&host) {
        return Err(PublicUrlError::ObfuscatedNumericIp { host });
    }
    Ok(url)
}

fn resolve_redirect(base_url: &HttpUrl, location: &str) -> Result<HttpUrl, InvalidUrlError> {
    if location.bytes().any(|b| b.is_ascii_control()) {
        return Err(InvalidUrlError::ControlCharacters);
    }
    let base = url::Url::parse(base_url.as_str()).map_err(|_| InvalidUrlError::InvalidHost)?;
    let joined = base
        .join(location)
        .map_err(|_| InvalidUrlError::InvalidPath)?;
    if !matches!(joined.scheme(), "http" | "https") {
        return Err(InvalidUrlError::UnsupportedScheme);
    }
    HttpUrl::try_new(joined.as_str())
}

#[tracing::instrument(name = "allen_http.resolve_ssrf", skip_all, fields(host, port, egress = ?egress))]
async fn resolve_and_check_addr(
    host: &str,
    port: u16,
    egress: EgressPolicy,
) -> Result<SocketAddr, SafeHttpError> {
    let public_only = egress == EgressPolicy::PublicOnly;
    if public_only && is_forbidden_hostname(host) {
        return Err(SafeHttpError::PrivateHostRefused {
            host: host.to_owned(),
        });
    }
    if let Some(ip) = parse_ip_host(host) {
        if public_only && !is_public_ip(ip) {
            return Err(SafeHttpError::NonPublicIpRefused { ip });
        }
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|source| SafeHttpError::DnsFailed {
            host: host.to_owned(),
            source,
        })?
        .collect();
    if addrs.is_empty() {
        return Err(SafeHttpError::DnsNoAddresses {
            host: host.to_owned(),
        });
    }
    if public_only {
        for addr in &addrs {
            if !is_public_ip(addr.ip()) {
                return Err(SafeHttpError::DnsNonPublicIpRefused {
                    host: host.to_owned(),
                    ip: addr.ip(),
                });
            }
        }
    }
    Ok(addrs[0])
}

fn map_transport_err_to_safe_http(host: &str, err: TransportError) -> SafeHttpError {
    match err {
        TransportError::InvalidRequest(msg) => {
            SafeHttpError::WriteFailed(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))
        }
        TransportError::DnsFailed(source) => SafeHttpError::DnsFailed {
            host: host.to_owned(),
            source,
        },
        TransportError::DnsNoAddresses => SafeHttpError::DnsNoAddresses {
            host: host.to_owned(),
        },
        TransportError::ConnectTimeout | TransportError::ProxyConnectTimeout => {
            SafeHttpError::ConnectTimeout
        }
        TransportError::ConnectFailed(e) => SafeHttpError::ConnectFailed(e),
        TransportError::ProxyConnectFailed(msg) => {
            SafeHttpError::WriteFailed(std::io::Error::other(msg))
        }
        TransportError::TlsConfig(msg) => SafeHttpError::TlsConfig(msg),
        TransportError::InvalidTlsServerName => SafeHttpError::InvalidTlsServerName {
            host: host.to_owned(),
        },
        TransportError::TlsHandshakeTimeout => SafeHttpError::TlsHandshakeTimeout,
        TransportError::TlsHandshakeFailed(e) => SafeHttpError::TlsHandshakeFailed(e),
        TransportError::HttpHandshakeFailed(e) => {
            SafeHttpError::WriteFailed(std::io::Error::other(e))
        }
        TransportError::ResponseTimeout => SafeHttpError::ReadTimeout,
        TransportError::HeadersTooLarge => SafeHttpError::HeadersTooLarge,
        TransportError::Malformed(msg) => SafeHttpError::MalformedResponse(msg),
        TransportError::Io(e) => SafeHttpError::ReadFailed(e),
    }
}

struct PinnedResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    timings: RequestTimings,
}

#[tracing::instrument(
    name = "allen_http.pinned_request",
    skip_all,
    fields(method = %method.as_str(), host = %url.host(), port = url.port())
)]
async fn single_pinned_request(
    url: &HttpUrl,
    method: HttpMethod,
    headers: &[HeaderPair],
    body: &[u8],
    config: SafeHttpConfig,
) -> Result<PinnedResponse, SafeHttpError> {
    let host = url.host();
    let port = url.port();
    let path = url.path();
    let host_header = url.host_header();
    let use_tls = url.is_tls();
    let dns_start = Instant::now();
    let addr = resolve_and_check_addr(&host, port, config.egress).await?;
    let dns_elapsed = dns_start.elapsed();

    let stream = execute_http_request(TransportRequest {
        url,
        host: &host,
        port,
        host_header: &host_header,
        path: &path,
        scheme_is_tls: use_tls,
        method: method.as_str(),
        headers,
        body,
        send_content_length_when_empty: method.sends_content_length_when_empty(),
        default_user_agent: Some("allen-agent/0.1"),
        default_accept_encoding: None,
        proxy: None,
        pre_resolved_addr: Some((addr, dns_elapsed)),
        timeouts: config.timeouts,
        mode: config.transport,
    })
    .await
    .map_err(|err| map_transport_err_to_safe_http(&host, err))?;

    let status = stream.status;
    let resp_headers = stream.headers.clone();
    let mut timings = stream.timings.clone();
    if timings.dns.is_zero() {
        timings.dns = dns_elapsed;
    }
    if method == HttpMethod::Head {
        return Ok(PinnedResponse {
            status,
            headers: resp_headers,
            body: Vec::new(),
            timings,
        });
    }

    let decoded = stream.read_all().await.map_err(|err| match err {
        HttpBodyError::Timeout => SafeHttpError::ReadTimeout,
        HttpBodyError::TooLarge { max_bytes, .. } => SafeHttpError::ResponseTooLarge { max_bytes },
        HttpBodyError::Malformed(msg) => SafeHttpError::MalformedResponse(msg),
        HttpBodyError::Io(e) => SafeHttpError::ReadFailed(e),
    })?;
    Ok(PinnedResponse {
        status,
        headers: resp_headers,
        body: decoded,
        timings,
    })
}

/// Executes an SSRF-guarded HTTP/1.1 + TLS request with manual redirect validation.
///
/// Resolves DNS and checks every address against `config.egress` before opening a TCP socket,
/// connects directly to the validated [`SocketAddr`], validates redirect targets hop by hop,
/// strips `Authorization`, `x-api-key`, `x-goog-api-key`, and `Cookie` headers when a redirect
/// changes `(scheme, host, port)`, and enforces [`HttpTimeouts`] and
/// [`HttpTimeouts::max_response_bytes`].
///
/// # Errors
///
/// Returns [`SafeHttpError`] if the initial target or any redirect hop fails egress checks,
/// DNS resolution, TCP/TLS setup, timeout limits, response size limits, framing validation,
/// or redirect hop limits.
///
/// # Examples
///
/// ```rust,no_run
/// use allen_http::{HttpMethod, SafeHttpConfig, safe_http_request};
/// use allen_types::http::{HeaderPair, HttpUrl};
///
/// # async fn fetch() -> Result<(), Box<dyn std::error::Error>> {
/// let url = HttpUrl::try_new("https://openrouter.ai/api/v1/models")?;
/// let accept = HeaderPair::try_new("Accept", "application/json")?;
/// let resp = safe_http_request(&url, HttpMethod::Get, &[accept], &[], SafeHttpConfig::default())
///     .await?;
/// assert_eq!(resp.status, 200);
/// # Ok(())
/// # }
/// ```
#[tracing::instrument(
    name = "allen_http.safe_request",
    skip_all,
    fields(method = %method.as_str(), host = %url.host(), port = url.port(), egress = ?config.egress)
)]
pub async fn safe_http_request(
    url: &HttpUrl,
    method: HttpMethod,
    headers: &[HeaderPair],
    body: &[u8],
    config: SafeHttpConfig,
) -> Result<SafeHttpResponse, SafeHttpError> {
    let mut current_url = url.clone();
    let mut current_method = method;
    let mut current_body = body.to_vec();
    let mut current_headers = headers.to_vec();

    for hop in 0..=config.max_redirects {
        let PinnedResponse {
            status,
            headers: resp_headers,
            body: resp_body,
            timings,
        } = single_pinned_request(
            &current_url,
            current_method,
            &current_headers,
            &current_body,
            config,
        )
        .await?;

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == config.max_redirects {
                return Err(SafeHttpError::TooManyRedirects {
                    max_redirects: config.max_redirects,
                });
            }
            let Some((_, location)) = resp_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            else {
                return Ok(SafeHttpResponse {
                    final_url: current_url,
                    status,
                    headers: resp_headers,
                    body: resp_body,
                    timings,
                });
            };
            let next_url = resolve_redirect(&current_url, location.trim())?;
            if current_url.host() != next_url.host()
                || current_url.port() != next_url.port()
                || current_url.is_tls() != next_url.is_tls()
            {
                current_headers.retain(|hdr| {
                    let k = hdr.name();
                    !k.eq_ignore_ascii_case("authorization")
                        && !k.eq_ignore_ascii_case("x-api-key")
                        && !k.eq_ignore_ascii_case("x-goog-api-key")
                        && !k.eq_ignore_ascii_case("cookie")
                });
            }
            if status == 303
                || ((status == 301 || status == 302) && current_method == HttpMethod::Post)
            {
                current_method = HttpMethod::Get;
                current_body.clear();
            }
            current_url = next_url;
            continue;
        }

        return Ok(SafeHttpResponse {
            final_url: current_url,
            status,
            headers: resp_headers,
            body: resp_body,
            timings,
        });
    }

    Err(SafeHttpError::TooManyRedirects {
        max_redirects: config.max_redirects,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn ssrf_ip_classifier_blocks_private_loopback_metadata_and_v4_mapped() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::a9fe:a9fe",
            "::ffff:0:127.0.0.1",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "2002:a9fe:a9fe::1",
            "3fff:fff::1",
            "5f00::1",
            "fec0::1",
            "ff02::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_public_ip(ip), "expected {blocked} to be blocked");
        }
        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:2800:220:1::",
            "2001:4860:4860::8888",
            "2a00:1450:4001::1",
            "64:ff9b::8.8.8.8",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_public_ip(ip), "expected {allowed} to be public");
        }
    }

    #[test]
    fn public_url_check_refuses_disguised_ip_hosts() {
        for raw in [
            "http://127.0.0.1./",
            "http://169.254.169.254./latest/meta-data/",
        ] {
            assert!(
                matches!(
                    validate_public_http_url(raw),
                    Err(PublicUrlError::NonPublicIp { .. })
                ),
                "{raw}"
            );
        }
        for raw in [
            "http://%3127.0.0.1/",
            "http://\u{2460}27.0.0.1/",
            "http://127\u{3002}0\u{3002}0\u{3002}1/",
            "http://[fe80::1%25en0]/",
        ] {
            assert!(validate_public_http_url(raw).is_err(), "{raw}");
        }
        assert!(validate_public_http_url("https://xn--bcher-kva.example/").is_ok());
        assert!(validate_public_http_url("http://1.1.1.1./").is_ok());
        assert!(validate_public_http_url("https://example.com./").is_ok());
    }

    #[tokio::test]
    async fn safe_http_blocks_loopback_and_metadata_by_default() {
        let cfg = SafeHttpConfig::default();
        for raw in [
            "http://127.0.0.1:8080/secret",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254./latest/meta-data/",
            "http://[::1]:9000/",
            "http://[::ffff:127.0.0.1]/",
        ] {
            let url = HttpUrl::try_new(raw).unwrap();
            let err = safe_http_request(&url, HttpMethod::Get, &[], &[], cfg)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    SafeHttpError::PrivateHostRefused { .. }
                        | SafeHttpError::NonPublicIpRefused { .. }
                ),
                "unexpected error for {raw}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn safe_http_follows_redirect_and_strips_auth_cross_origin() {
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();

        let target_task = tokio::spawn(async move {
            let (mut s, _) = target.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
            s.write_all(resp.as_bytes()).await.unwrap();
            req
        });
        let origin_task = tokio::spawn(async move {
            let (mut s, _) = origin.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/final\r\nContent-Length: 0\r\n\r\n"
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let cfg = SafeHttpConfig {
            egress: EgressPolicy::AllowPrivateLoopback,
            ..SafeHttpConfig::default()
        };
        let url = HttpUrl::try_new(format!("http://{origin_addr}/start")).unwrap();
        let auth = HeaderPair::try_new("Authorization", "Bearer top-secret").unwrap();
        let resp = safe_http_request(&url, HttpMethod::Get, &[auth], &[], cfg)
            .await
            .unwrap();
        let target_req = target_task.await.unwrap();
        origin_task.await.unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"ok");
        assert!(
            !target_req.to_ascii_lowercase().contains("authorization"),
            "cross-origin redirect must strip Authorization header: {target_req}"
        );
    }

    #[test]
    fn resolve_redirect_handles_relative_forms_and_rejects_unsafe_targets() {
        let base = HttpUrl::try_new("https://example.com/v1/docs/page?foo=1").unwrap();

        assert_eq!(
            resolve_redirect(&base, "http://other.example/next")
                .unwrap()
                .as_str(),
            "http://other.example/next"
        );
        assert_eq!(
            resolve_redirect(&base, "//other.example/p")
                .unwrap()
                .as_str(),
            "https://other.example/p"
        );
        assert_eq!(
            resolve_redirect(&base, "/v2").unwrap().as_str(),
            "https://example.com/v2"
        );
        assert_eq!(
            resolve_redirect(&base, "../sibling").unwrap().as_str(),
            "https://example.com/v1/sibling"
        );
        assert_eq!(
            resolve_redirect(&base, "?page=2").unwrap().as_str(),
            "https://example.com/v1/docs/page?page=2"
        );
        assert_eq!(
            resolve_redirect(&base, "ftp://example.com/file"),
            Err(InvalidUrlError::UnsupportedScheme)
        );
        assert_eq!(
            resolve_redirect(&base, "/next\r\nEvil: 1"),
            Err(InvalidUrlError::ControlCharacters)
        );
    }

    #[tokio::test]
    async fn safe_http_decodes_chunked_and_rejects_oversized_chunked_response() {
        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        let ok_srv = tokio::spawn(async move {
            let (mut s, _) = ok_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await.unwrap();
            let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let cfg = SafeHttpConfig {
            egress: EgressPolicy::AllowPrivateLoopback,
            timeouts: HttpTimeouts::try_new(
                std::time::Duration::from_secs(2),
                std::time::Duration::from_secs(2),
                std::time::Duration::from_secs(2),
                16,
            )
            .unwrap(),
            ..SafeHttpConfig::default()
        };
        let ok_url = HttpUrl::try_new(format!("http://{ok_addr}/chunked")).unwrap();
        let ok_resp = safe_http_request(&ok_url, HttpMethod::Get, &[], &[], cfg)
            .await
            .unwrap();
        ok_srv.await.unwrap();
        assert_eq!(ok_resp.status, 200);
        assert_eq!(ok_resp.body, b"hello world");

        let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let big_addr = big_listener.local_addr().unwrap();
        let big_srv = tokio::spawn(async move {
            let (mut s, _) = big_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await.unwrap();
            let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n14\r\n01234567890123456789\r\n0\r\n\r\n";
            let _ = s.write_all(resp.as_bytes()).await;
        });

        let big_url = HttpUrl::try_new(format!("http://{big_addr}/too-big")).unwrap();
        let err = safe_http_request(&big_url, HttpMethod::Get, &[], &[], cfg)
            .await
            .unwrap_err();
        big_srv.await.unwrap();
        assert!(
            matches!(err, SafeHttpError::ResponseTooLarge { max_bytes: 16 }),
            "expected ResponseTooLarge, got {err:?}"
        );
    }
}
