//! SSRF-guarded HTTP/1.1 + TLS client for outbound web fetches and model catalog discovery.
//!
//! [`safe_http_request`] resolves DNS before connecting, rejects private, loopback,
//! link-local, CGNAT, multicast, and cloud metadata IP addresses under
//! [`EgressPolicy::PublicOnly`], pins the validated [`std::net::SocketAddr`] to prevent
//! DNS rebinding, validates every redirect hop manually, strips sensitive headers on
//! cross-origin redirects, and enforces explicit timeouts and response size limits.

use crate::client::{ResponseHeadError, build_tls_client_config, read_response_head};
use allen_types::http::{HeaderPair, HttpTimeouts, HttpUrl, InvalidUrlError};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::str::FromStr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }

    /// Returns `true` when `Content-Length: 0` should be sent even for an empty body
    /// (`POST`, `PUT`, and `PATCH`).
    #[must_use]
    pub const fn sends_content_length_when_empty(self) -> bool {
        matches!(self, Self::Post | Self::Put | Self::Patch)
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unsupported HTTP method string with [`HttpMethod::from_str`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidHttpMethodError(
    /// The unrecognized method string supplied by the caller.
    pub String,
);

impl fmt::Display for InvalidHttpMethodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unsupported HTTP method {:?}", self.0)
    }
}

impl std::error::Error for InvalidHttpMethodError {}

impl FromStr for HttpMethod {
    type Err = InvalidHttpMethodError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "GET" => Ok(Self::Get),
            "HEAD" => Ok(Self::Head),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            "PATCH" => Ok(Self::Patch),
            "DELETE" => Ok(Self::Delete),
            _ => Err(InvalidHttpMethodError(s.to_owned())),
        }
    }
}

/// Typed failure returned by [`safe_http_request`].
#[non_exhaustive]
#[derive(Debug)]
pub enum SafeHttpError {
    /// A redirect `Location` header could not be resolved into a valid [`HttpUrl`].
    InvalidRedirectUrl(InvalidUrlError),
    /// A hostname matching a forbidden local or internal suffix (`localhost`, `.local`, `.internal`) was refused under [`EgressPolicy::PublicOnly`].
    PrivateHostRefused {
        /// The rejected hostname.
        host: String,
    },
    /// A literal non-public IP address was refused under [`EgressPolicy::PublicOnly`].
    NonPublicIpRefused {
        /// The rejected IP address.
        ip: IpAddr,
    },
    /// DNS resolution for `host` yielded at least one non-public IP address under [`EgressPolicy::PublicOnly`].
    DnsNonPublicIpRefused {
        /// The hostname whose DNS answer contained a non-public address.
        host: String,
        /// The non-public IP address returned by DNS.
        ip: IpAddr,
    },
    /// DNS lookup failed for `host`.
    DnsFailed {
        /// The hostname that failed to resolve.
        host: String,
        /// The underlying OS resolver error.
        source: std::io::Error,
    },
    /// DNS lookup succeeded but returned zero socket addresses for `host`.
    DnsNoAddresses {
        /// The hostname with an empty DNS result.
        host: String,
    },
    /// Establishing the TCP connection exceeded [`HttpTimeouts::connect`].
    ConnectTimeout,
    /// Establishing the TCP connection failed with an I/O error.
    ConnectFailed(std::io::Error),
    /// Building the process `rustls` client configuration failed.
    TlsConfig(String),
    /// The target hostname is not a valid TLS SNI server name.
    InvalidTlsServerName {
        /// The invalid SNI hostname.
        host: String,
    },
    /// Completing the TLS handshake exceeded [`HttpTimeouts::connect`].
    TlsHandshakeTimeout,
    /// Completing the TLS handshake failed with an I/O or TLS error.
    TlsHandshakeFailed(std::io::Error),
    /// Writing the HTTP request exceeded [`HttpTimeouts::connect`].
    WriteTimeout,
    /// Writing or flushing the HTTP request failed with an I/O error.
    WriteFailed(std::io::Error),
    /// Waiting for response headers or the next body chunk exceeded the configured timeout.
    ReadTimeout,
    /// Reading from the response socket failed with an I/O error.
    ReadFailed(std::io::Error),
    /// The response header block exceeded the 64 KiB safety cap.
    HeadersTooLarge,
    /// The server returned syntactically invalid, truncated, or conflicting HTTP/1.1 framing.
    MalformedResponse(String),
    /// The decoded response body exceeded [`HttpTimeouts::max_response_bytes`].
    ResponseTooLarge {
        /// The configured byte limit that was exceeded.
        max_bytes: usize,
    },
    /// The response chain exceeded [`SafeHttpConfig::max_redirects`] hops.
    TooManyRedirects {
        /// The configured redirect hop limit.
        max_redirects: usize,
    },
}

impl fmt::Display for SafeHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRedirectUrl(err) => write!(f, "invalid redirect URL: {err}"),
            Self::PrivateHostRefused { host } => {
                write!(f, "refused private/internal hostname: {host}")
            }
            Self::NonPublicIpRefused { ip } => {
                write!(f, "refused non-public IP address: {ip}")
            }
            Self::DnsNonPublicIpRefused { host, ip } => {
                write!(
                    f,
                    "refused DNS target {host} resolving to non-public IP {ip}"
                )
            }
            Self::DnsFailed { host, source } => {
                write!(f, "DNS resolution failed for {host}: {source}")
            }
            Self::DnsNoAddresses { host } => {
                write!(f, "DNS resolution returned no addresses for {host}")
            }
            Self::ConnectTimeout => f.write_str("connect timed out"),
            Self::ConnectFailed(err) => write!(f, "connect failed: {err}"),
            Self::TlsConfig(msg) => write!(f, "TLS configuration failed: {msg}"),
            Self::InvalidTlsServerName { host } => write!(f, "invalid TLS server name: {host}"),
            Self::TlsHandshakeTimeout => f.write_str("TLS handshake timed out"),
            Self::TlsHandshakeFailed(err) => write!(f, "TLS handshake failed: {err}"),
            Self::WriteTimeout => f.write_str("write request timed out"),
            Self::WriteFailed(err) => write!(f, "write request failed: {err}"),
            Self::ReadTimeout => f.write_str("response timed out"),
            Self::ReadFailed(err) => write!(f, "read response failed: {err}"),
            Self::HeadersTooLarge => f.write_str("response headers exceed 64 KiB"),
            Self::MalformedResponse(msg) => f.write_str(msg),
            Self::ResponseTooLarge { max_bytes } => {
                write!(f, "response body exceeds max_response_bytes {max_bytes}")
            }
            Self::TooManyRedirects { max_redirects } => {
                write!(f, "exceeded maximum redirect hops ({max_redirects})")
            }
        }
    }
}

impl std::error::Error for SafeHttpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidRedirectUrl(err) => Some(err),
            Self::DnsFailed { source, .. }
            | Self::ConnectFailed(source)
            | Self::TlsHandshakeFailed(source)
            | Self::WriteFailed(source)
            | Self::ReadFailed(source) => Some(source),
            _ => None,
        }
    }
}

impl From<InvalidUrlError> for SafeHttpError {
    fn from(err: InvalidUrlError) -> Self {
        Self::InvalidRedirectUrl(err)
    }
}

/// Configuration for [`safe_http_request`], including timeouts, redirect bounds, and SSRF egress policy.
///
/// [`Default::default`] sets a 512 KiB response size cap, at most 5 redirects, and
/// [`EgressPolicy::PublicOnly`].
#[derive(Clone, Copy, Debug)]
pub struct SafeHttpConfig {
    /// Network timeouts and maximum decoded response body size.
    pub timeouts: HttpTimeouts,
    /// Maximum number of HTTP `301`/`302`/`303`/`307`/`308` redirect hops to follow.
    pub max_redirects: usize,
    /// Controls whether non-public and loopback IP targets are refused or allowed.
    pub egress: EgressPolicy,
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
/// documentation/benchmark ranges, multicast, and reserved ranges. For IPv6, rejects
/// loopback, unspecified, multicast, unique-local (`fc00::/7`), link-local (`fe80::/10`),
/// documentation (`2001:db8::/32`), deprecated IPv4-compatible (`::/96`), and inspects the
/// embedded IPv4 address for IPv4-mapped (`::ffff:0:0/96`) and NAT64 (`64:ff9b::/96`) forms.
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
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let segs = ip.segments();
    // Unique local fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Documentation 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    // IPv4-compatible deprecated ::/96
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return false;
    }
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
    true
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

/// Validates that `raw` is a syntactically well-formed `http://` or `https://` [`HttpUrl`]
/// whose host is not an internal hostname, obfuscated numeric IP, or literal non-public IP.
///
/// # Errors
///
/// Returns a human-readable validation error if `raw` violates any scheme, host, or SSRF guard.
pub fn validate_public_http_url(raw: &str) -> Result<HttpUrl, String> {
    let url = HttpUrl::try_new(raw).map_err(|e| e.to_string())?;
    let host = url.host();
    if is_forbidden_hostname(&host) {
        return Err(format!("refused private or internal host '{host}'"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return Err(format!("refused non-public IP address '{ip}'"));
        }
    } else if is_obfuscated_numeric_ipv4(&host) {
        return Err(format!("refused obfuscated numeric IP host '{host}'"));
    }
    Ok(url)
}

fn resolve_redirect(base_url: &HttpUrl, location: &str) -> Result<HttpUrl, InvalidUrlError> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return HttpUrl::try_new(location);
    }
    let scheme = base_url.scheme();
    if let Some(rest) = location.strip_prefix("//") {
        return HttpUrl::try_new(format!("{scheme}://{rest}"));
    }
    let authority = base_url.host_header();
    if location.starts_with('/') {
        return HttpUrl::try_new(format!("{scheme}://{authority}{location}"));
    }
    let base_path = base_url.path();
    let base_dir = match base_path.rfind('/') {
        Some(idx) => &base_path[..=idx],
        None => "/",
    };
    HttpUrl::try_new(format!("{scheme}://{authority}{base_dir}{location}"))
}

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
    if let Ok(ip) = host.parse::<IpAddr>() {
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

async fn single_pinned_request(
    url: &HttpUrl,
    method: HttpMethod,
    headers: &[HeaderPair],
    body: &[u8],
    config: SafeHttpConfig,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), SafeHttpError> {
    let host = url.host();
    let port = url.port();
    let path = url.path();
    let host_header = url.host_header();
    let use_tls = url.is_tls();
    let addr = resolve_and_check_addr(&host, port, config.egress).await?;

    let mut req = format!(
        "{} {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nUser-Agent: allen-agent/0.1\r\n",
        method.as_str(),
    );
    if !body.is_empty() || method.sends_content_length_when_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for hdr in headers {
        req.push_str(hdr.name());
        req.push_str(": ");
        req.push_str(hdr.value());
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    let mut req_bytes = Vec::with_capacity(req.len() + body.len());
    req_bytes.extend_from_slice(req.as_bytes());
    req_bytes.extend_from_slice(body);

    let connect_timeout = config.timeouts.connect.get();
    let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| SafeHttpError::ConnectTimeout)?
        .map_err(SafeHttpError::ConnectFailed)?;

    let mut reader: Box<dyn AsyncRead + Unpin + Send> = if use_tls {
        let tls_cfg = build_tls_client_config().map_err(SafeHttpError::TlsConfig)?;
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let server_name = rustls_pki_types::ServerName::try_from(host.clone())
            .map_err(|_| SafeHttpError::InvalidTlsServerName { host: host.clone() })?;
        let mut tls = tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| SafeHttpError::TlsHandshakeTimeout)?
            .map_err(SafeHttpError::TlsHandshakeFailed)?;
        tokio::time::timeout(connect_timeout, tls.write_all(&req_bytes))
            .await
            .map_err(|_| SafeHttpError::WriteTimeout)?
            .map_err(SafeHttpError::WriteFailed)?;
        tls.flush().await.map_err(SafeHttpError::WriteFailed)?;
        Box::new(tls)
    } else {
        let mut tcp = tcp;
        tokio::time::timeout(connect_timeout, tcp.write_all(&req_bytes))
            .await
            .map_err(|_| SafeHttpError::WriteTimeout)?
            .map_err(SafeHttpError::WriteFailed)?;
        tcp.flush().await.map_err(SafeHttpError::WriteFailed)?;
        Box::new(tcp)
    };

    let head = read_response_head(&mut *reader, config.timeouts.response_headers.get())
        .await
        .map_err(|err| match err {
            ResponseHeadError::Timeout => SafeHttpError::ReadTimeout,
            ResponseHeadError::HeadersTooLarge => SafeHttpError::HeadersTooLarge,
            ResponseHeadError::Io(e) => SafeHttpError::ReadFailed(e),
            ResponseHeadError::Truncated => {
                SafeHttpError::MalformedResponse("truncated HTTP response headers".to_owned())
            }
            ResponseHeadError::Malformed(msg) => SafeHttpError::MalformedResponse(msg),
        })?;
    let status = head.status;
    let resp_headers = head.headers;
    let is_chunked = head.is_chunked;
    let content_length = head.content_length;

    let max_bytes = config.timeouts.max_response_bytes.get();
    let chunk_idle = config.timeouts.chunk_idle.get();
    let mut tail = head.tail;
    let mut tmp = [0u8; 8192];
    if method == HttpMethod::Head {
        return Ok((status, resp_headers, Vec::new()));
    }
    if is_chunked {
        let mut decoded = Vec::new();
        loop {
            let pos = loop {
                if let Some(pos) = tail.windows(2).position(|w| w == b"\r\n") {
                    break pos;
                }
                if tail.len() > 4096 {
                    return Err(SafeHttpError::MalformedResponse(
                        "malformed chunked size line".to_owned(),
                    ));
                }
                let n = tokio::time::timeout(chunk_idle, reader.read(&mut tmp))
                    .await
                    .map_err(|_| SafeHttpError::ReadTimeout)?
                    .map_err(SafeHttpError::ReadFailed)?;
                if n == 0 {
                    return Err(SafeHttpError::MalformedResponse(
                        "truncated chunked response".to_owned(),
                    ));
                }
                tail.extend_from_slice(&tmp[..n]);
            };
            let size_str = std::str::from_utf8(&tail[..pos])
                .map_err(|_| SafeHttpError::MalformedResponse("non-UTF8 chunk size".to_owned()))?
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_owned();
            tail.drain(..pos + 2);
            let chunk_size = usize::from_str_radix(&size_str, 16).map_err(|_| {
                SafeHttpError::MalformedResponse("invalid hex chunk size".to_owned())
            })?;
            if chunk_size == 0 {
                break;
            }
            if decoded.len().saturating_add(chunk_size) > max_bytes {
                return Err(SafeHttpError::ResponseTooLarge { max_bytes });
            }
            while tail.len() < chunk_size + 2 {
                let n = tokio::time::timeout(chunk_idle, reader.read(&mut tmp))
                    .await
                    .map_err(|_| SafeHttpError::ReadTimeout)?
                    .map_err(SafeHttpError::ReadFailed)?;
                if n == 0 {
                    return Err(SafeHttpError::MalformedResponse(
                        "truncated chunk payload".to_owned(),
                    ));
                }
                tail.extend_from_slice(&tmp[..n]);
            }
            decoded.extend_from_slice(&tail[..chunk_size]);
            tail.drain(..chunk_size + 2);
        }
        return Ok((status, resp_headers, decoded));
    }

    if let Some(cl) = content_length {
        if cl > max_bytes {
            return Err(SafeHttpError::ResponseTooLarge { max_bytes });
        }
        while tail.len() < cl {
            let n = tokio::time::timeout(chunk_idle, reader.read(&mut tmp))
                .await
                .map_err(|_| SafeHttpError::ReadTimeout)?
                .map_err(SafeHttpError::ReadFailed)?;
            if n == 0 {
                break;
            }
            tail.extend_from_slice(&tmp[..n]);
        }
        tail.truncate(cl);
        return Ok((status, resp_headers, tail));
    }

    while tail.len() <= max_bytes {
        let n = tokio::time::timeout(chunk_idle, reader.read(&mut tmp))
            .await
            .map_err(|_| SafeHttpError::ReadTimeout)?
            .map_err(SafeHttpError::ReadFailed)?;
        if n == 0 {
            break;
        }
        if tail.len().saturating_add(n) > max_bytes {
            return Err(SafeHttpError::ResponseTooLarge { max_bytes });
        }
        tail.extend_from_slice(&tmp[..n]);
    }
    Ok((status, resp_headers, tail))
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
        let (status, resp_headers, resp_body) = single_pinned_request(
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
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_public_ip(ip), "expected {blocked} to be blocked");
        }
        for allowed in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:2800:220:1::"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_public_ip(ip), "expected {allowed} to be public");
        }
    }

    #[tokio::test]
    async fn safe_http_blocks_loopback_and_metadata_by_default() {
        let cfg = SafeHttpConfig::default();
        for raw in [
            "http://127.0.0.1:8080/secret",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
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
}
