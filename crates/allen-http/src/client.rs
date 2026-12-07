//! HTTP/1.1 + HTTP/2 + `rustls` (TLS 1.3-only, `aws-lc-rs`) transport stream client,
//! connection pool, `CONNECT` proxy tunnel support, and process-wide `aws-lc-rs` TLS setup.

use crate::pool::{
    H1ReturnHandle, RequestTimings, TlsMeta, TransportError, TransportMode, TransportRequest,
    execute_http_request,
};
use allen_types::http::{HeaderPair, HttpTimeouts, HttpUrl, InvalidUrlError};
use allen_types::secret::SecretString;
use base64::Engine as _;
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Body as _;
use std::collections::hash_map::DefaultHasher;
use std::error::Error as _;
use std::fmt;
use std::hash::{Hash as _, Hasher as _};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Installs `aws-lc-rs` (with post-quantum `X25519MLKEM768` preference over TLS 1.3) as the
/// process-level `rustls` `CryptoProvider` (idempotent).
///
/// Prevents panics when workspace feature unification enables multiple crypto providers on
/// `rustls 0.23`.
pub fn install_default_tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn init_tls_config(alpn_protocols: Vec<Vec<u8>>) -> Result<Arc<rustls::ClientConfig>, String> {
    install_default_tls_provider();
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("configure tls protocol versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols;
    Ok(Arc::new(config))
}

pub(crate) fn build_tls_client_config(
    enable_http2: bool,
) -> Result<Arc<rustls::ClientConfig>, String> {
    static TLS_H2_CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    static TLS_H1_CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    if enable_http2 {
        TLS_H2_CONFIG
            .get_or_init(|| init_tls_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()]))
            .clone()
    } else {
        TLS_H1_CONFIG
            .get_or_init(|| init_tls_config(vec![b"http/1.1".to_vec()]))
            .clone()
    }
}

pub(crate) fn extract_tls_meta(
    tls: &tokio_rustls::client::TlsStream<TcpStream>,
) -> (TlsMeta, bool) {
    let (_, conn) = tls.get_ref();
    let meta = TlsMeta {
        version: conn.protocol_version().map(|v| format!("{v:?}")),
        kx_group: conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name())),
        cipher_suite: conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite())),
    };
    let is_h2 = conn.alpn_protocol() == Some(b"h2");
    (meta, is_h2)
}

/// Decoded HTTP response tuple `(status_code, response_headers, body_bytes)`.
pub type HttpResponseParts = (u16, Vec<(String, String)>, Vec<u8>);

/// Incremental HTTP/1.1 or HTTP/2 response stream supporting `Transfer-Encoding: chunked`,
/// fixed `Content-Length`, HTTP/2 DATA frames, and EOF-delimited bodies.
///
/// On HTTP/1.1 keep-alive connections, reaching clean end-of-body returns the socket to the
/// process connection pool; dropping the stream earlier aborts and closes the socket immediately.
pub struct HttpResponseStream {
    /// Upstream HTTP status code.
    pub status: u16,
    /// Upstream response headers preserved in lowercase `http::HeaderName` wire order.
    pub headers: Vec<(String, String)>,
    /// Per-phase setup timings and negotiated protocol/TLS metadata.
    pub timings: RequestTimings,
    body: hyper::body::Incoming,
    h1_handle: Option<H1ReturnHandle>,
    content_length: Option<u64>,
    body_read: usize,
    eof: bool,
    chunk_idle_timeout: Duration,
    max_response_bytes: usize,
}

impl Drop for HttpResponseStream {
    fn drop(&mut self) {
        if let Some(handle) = self.h1_handle.take() {
            handle.abort();
        }
    }
}

impl fmt::Debug for HttpResponseStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponseStream")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("timings", &self.timings)
            .field("content_length", &self.content_length)
            .field("body_read", &self.body_read)
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}

fn format_too_large(max_bytes: usize, content_length: Option<u64>) -> String {
    match content_length {
        Some(cl) => {
            format!("upstream response Content-Length {cl} exceeds max_response_bytes {max_bytes}")
        }
        None => format!("upstream response body exceeds max_response_bytes {max_bytes}"),
    }
}

/// Failure reading or decoding an HTTP response body stream.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum HttpBodyError {
    /// Waiting for the next body chunk exceeded `chunk_idle_timeout`.
    #[error("upstream response body timed out")]
    Timeout,
    /// Declared `Content-Length` or decoded body bytes exceeded `max_response_bytes`.
    #[error("{}", format_too_large(*max_bytes, *content_length))]
    TooLarge {
        /// Configured byte cap (`HttpTimeouts::max_response_bytes`).
        max_bytes: usize,
        /// Upstream `Content-Length`, if declared upfront.
        content_length: Option<u64>,
    },
    /// Upstream returned truncated, closed, or malformed HTTP framing.
    #[error("{0}")]
    Malformed(String),
    /// Underlying transport read error.
    #[error("read response failed: {0}")]
    Io(#[source] std::io::Error),
}

fn classify_hyper_body_error(err: hyper::Error) -> HttpBodyError {
    if err.is_parse()
        || err.is_parse_status()
        || err.is_incomplete_message()
        || err.is_closed()
        || err.is_canceled()
    {
        return HttpBodyError::Malformed(err.to_string());
    }
    if let Some(io_err) = err
        .source()
        .and_then(|s| s.downcast_ref::<std::io::Error>())
    {
        return match io_err.kind() {
            std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof => {
                HttpBodyError::Malformed(format!("{err}: {io_err}"))
            }
            _ => HttpBodyError::Io(std::io::Error::new(io_err.kind(), io_err.to_string())),
        };
    }
    HttpBodyError::Io(std::io::Error::other(err))
}

impl HttpResponseStream {
    pub(crate) fn from_hyper(
        resp: http::Response<hyper::body::Incoming>,
        h1_handle: Option<H1ReturnHandle>,
        timeouts: HttpTimeouts,
        timings: RequestTimings,
    ) -> Self {
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_owned(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        let body = resp.into_body();
        let content_length = body.size_hint().exact();
        Self {
            status,
            headers,
            timings,
            body,
            h1_handle,
            content_length,
            body_read: 0,
            eof: false,
            chunk_idle_timeout: timeouts.chunk_idle.get(),
            max_response_bytes: timeouts.max_response_bytes.get(),
        }
    }

    pub(crate) fn body_is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    pub(crate) fn finish_h1_return(&mut self) {
        self.eof = true;
        if let Some(handle) = self.h1_handle.take() {
            let server_closed = self.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("connection")
                    && v.split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
            });
            handle.complete(server_closed);
        }
    }

    /// Returns the first response header value whose name matches `name` case-insensitively.
    #[must_use]
    pub fn header_value(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns `true` when the response `Content-Type` header indicates `text/event-stream`.
    #[must_use]
    pub fn is_sse(&self) -> bool {
        self.header_value("content-type")
            .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"))
    }

    async fn next_frame_data(&mut self) -> Result<Option<Bytes>, HttpBodyError> {
        loop {
            if self.eof {
                return Ok(None);
            }
            let frame_res = tokio::time::timeout(self.chunk_idle_timeout, self.body.frame())
                .await
                .map_err(|_| HttpBodyError::Timeout)?;
            match frame_res {
                None => {
                    self.finish_h1_return();
                    return Ok(None);
                }
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        if data.is_empty() {
                            continue;
                        }
                        self.body_read = self.body_read.saturating_add(data.len());
                        return Ok(Some(data));
                    }
                    // Ignore HTTP/1.1 or HTTP/2 trailer frames and wait for EOF.
                }
                Some(Err(err)) => {
                    return Err(classify_hyper_body_error(err));
                }
            }
        }
    }

    /// Reads the next decoded body chunk as bytes arrive on the socket, bounded by `chunk_idle_timeout`.
    ///
    /// Returns `Ok(None)` cleanly at end-of-body.
    ///
    /// # Errors
    ///
    /// Returns [`HttpBodyError`] on idle timeout, I/O error, premature truncation, or malformed
    /// chunked transfer framing.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, HttpBodyError> {
        self.next_frame_data()
            .await
            .map(|opt| opt.map(|bytes| bytes.to_vec()))
    }

    /// Reads the entire remaining response body into memory, enforcing `max_response_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`HttpBodyError::TooLarge`] if the declared or decoded body exceeds
    /// `max_response_bytes`, or [`HttpBodyError`] on timeout, framing error, or I/O error.
    #[tracing::instrument(name = "allen_http.read_all", skip_all, fields(status = self.status, http_version = ?self.timings.http_version))]
    pub async fn read_all(mut self) -> Result<Vec<u8>, HttpBodyError> {
        if let Some(cl) = self.content_length
            && cl > self.max_response_bytes as u64
        {
            return Err(HttpBodyError::TooLarge {
                max_bytes: self.max_response_bytes,
                content_length: Some(cl),
            });
        }
        let mut out = Vec::new();
        while let Some(chunk) = self.next_frame_data().await? {
            if out.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(HttpBodyError::TooLarge {
                    max_bytes: self.max_response_bytes,
                    content_length: None,
                });
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

/// Transport failure classified by whether any request bytes reached upstream.
///
/// Callers that reserve spend budgets before sending a request (such as `allen-gateway`)
/// use [`Self::is_post_send`] to distinguish zero-cost pre-connect failures from post-send
/// failures where upstream may have already billed the request.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum HttpStreamError {
    /// Failure occurred before any request bytes were flushed to upstream.
    #[error("{0}")]
    PreSend(String),
    /// Failure occurred after the request was written to upstream (cost may have been incurred).
    #[error("{0}")]
    PostSend(String),
}

impl From<HttpBodyError> for HttpStreamError {
    fn from(err: HttpBodyError) -> Self {
        Self::PostSend(err.to_string())
    }
}

impl HttpStreamError {
    /// Consumes the error and returns its human-readable diagnostic message.
    #[must_use]
    pub fn into_message(self) -> String {
        match self {
            Self::PreSend(msg) | Self::PostSend(msg) => msg,
        }
    }

    /// Returns `true` when the failure happened after request bytes began writing to upstream.
    #[must_use]
    pub const fn is_post_send(&self) -> bool {
        matches!(self, Self::PostSend(_))
    }
}

/// Validated outbound HTTP proxy endpoint parsed from `HTTP_PROXY` or `HTTPS_PROXY`.
///
/// Supports `http://[user[:pass]@]host[:port]` endpoints and redacts proxy credentials in
/// [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct HttpProxyConfig {
    host: String,
    port: u16,
    basic_auth_header: Option<SecretString>,
}

impl fmt::Debug for HttpProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpProxyConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("has_auth", &self.basic_auth_header.is_some())
            .finish()
    }
}

impl HttpProxyConfig {
    /// Parses an `http://[user[:pass]@]host[:port]` proxy URL.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidUrlError`] if the scheme is not `http://`, the host or port is
    /// invalid, or the string contains ASCII control characters.
    pub fn parse(raw: &str) -> Result<Self, InvalidUrlError> {
        let trimmed = raw.trim();
        if trimmed.bytes().any(|b| b.is_ascii_control()) {
            return Err(InvalidUrlError::ControlCharacters);
        }
        if !trimmed.starts_with("http://") {
            return Err(InvalidUrlError::UnsupportedScheme);
        }
        let parsed = url::Url::parse(trimmed).map_err(|err| match err {
            url::ParseError::InvalidPort => InvalidUrlError::InvalidPort,
            url::ParseError::InvalidIpv6Address => {
                if trimmed.contains('[') && !trimmed.contains(']') {
                    InvalidUrlError::UnclosedIpv6Bracket
                } else {
                    InvalidUrlError::InvalidHost
                }
            }
            _ => InvalidUrlError::InvalidHost,
        })?;
        let host = match parsed.host() {
            Some(url::Host::Domain(d)) if !d.is_empty() => d.to_owned(),
            Some(url::Host::Ipv4(ip)) => ip.to_string(),
            Some(url::Host::Ipv6(ip)) => ip.to_string(),
            _ => return Err(InvalidUrlError::InvalidHost),
        };
        let port = parsed.port_or_known_default().unwrap_or(80);
        let creds = if let Some(pw) = parsed.password() {
            Some(format!("{}:{pw}", parsed.username()))
        } else if !parsed.username().is_empty() {
            Some(parsed.username().to_owned())
        } else {
            None
        };
        let basic_auth_header = match creds {
            Some(creds) if !creds.is_empty() => {
                let encoded = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
                Some(
                    SecretString::try_new(format!("Basic {encoded}"))
                        .map_err(|_| InvalidUrlError::InvalidHost)?,
                )
            }
            _ => None,
        };
        Ok(Self {
            host,
            port,
            basic_auth_header,
        })
    }

    /// Returns the validated proxy host (IPv6 brackets stripped).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the proxy TCP port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn basic_auth_secret(&self) -> Option<&SecretString> {
        self.basic_auth_header.as_ref()
    }

    pub(crate) fn auth_fingerprint(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.basic_auth_header
            .as_ref()
            .map(SecretString::expose_secret)
            .hash(&mut hasher);
        hasher.finish()
    }
}

/// Snapshot of standard proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProxyEnv {
    /// Proxy URL applied to `http://` targets (`HTTP_PROXY` / `http_proxy`).
    pub http_proxy: Option<String>,
    /// Proxy URL applied to `https://` targets (`HTTPS_PROXY` / `https_proxy`).
    pub https_proxy: Option<String>,
    /// Comma-separated host/domain bypass list (`NO_PROXY` / `no_proxy`).
    pub no_proxy: Option<String>,
}

fn redact_proxy_url_for_debug(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let suffix = &rest[authority_end..];
        if let Some((_, host_port)) = authority.rsplit_once('@') {
            return format!("{scheme}://[REDACTED]@{host_port}{suffix}");
        }
        return trimmed.to_owned();
    }
    if trimmed.contains('@') {
        "[REDACTED]".to_owned()
    } else {
        trimmed.to_owned()
    }
}

impl std::fmt::Debug for ProxyEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyEnv")
            .field(
                "http_proxy",
                &self.http_proxy.as_deref().map(redact_proxy_url_for_debug),
            )
            .field(
                "https_proxy",
                &self.https_proxy.as_deref().map(redact_proxy_url_for_debug),
            )
            .field("no_proxy", &self.no_proxy)
            .finish()
    }
}

impl ProxyEnv {
    /// Reads `HTTP_PROXY`/`http_proxy`, `HTTPS_PROXY`/`https_proxy`, and `NO_PROXY`/`no_proxy`
    /// from the current process environment.
    #[must_use]
    pub fn from_process_env() -> Self {
        let first_non_empty = |a: &str, b: &str| {
            std::env::var(a)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| std::env::var(b).ok().filter(|v| !v.trim().is_empty()))
        };
        Self {
            http_proxy: first_non_empty("HTTP_PROXY", "http_proxy"),
            https_proxy: first_non_empty("HTTPS_PROXY", "https_proxy"),
            no_proxy: first_non_empty("NO_PROXY", "no_proxy"),
        }
    }

    /// Resolves the [`HttpProxyConfig`] to use for `url`, returning `Ok(None)` when no proxy
    /// is configured for `url`'s scheme or when `url` matches `no_proxy`.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidUrlError`] if a matching proxy environment variable contains an
    /// invalid proxy URL.
    pub fn resolve_for_url(
        &self,
        url: &HttpUrl,
    ) -> Result<Option<HttpProxyConfig>, InvalidUrlError> {
        let target_host = url.host();
        let target_port = url.port();
        if let Some(ref rules) = self.no_proxy
            && host_matches_no_proxy(&target_host, target_port, rules)
        {
            return Ok(None);
        }
        let raw_proxy = if url.is_tls() {
            self.https_proxy.as_deref()
        } else {
            self.http_proxy.as_deref()
        };
        match raw_proxy.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Ok(Some(HttpProxyConfig::parse(raw)?)),
            None => Ok(None),
        }
    }
}

fn host_matches_no_proxy(target_host: &str, target_port: u16, no_proxy: &str) -> bool {
    let target = target_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    for raw_entry in no_proxy.split(',') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        let (rule_host_raw, rule_port) = if let Some(after_open) = entry.strip_prefix('[') {
            if let Some(close_idx) = after_open.find(']') {
                let h = &after_open[..close_idx];
                let port = after_open[close_idx + 1..]
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok());
                (h, port)
            } else {
                (entry, None)
            }
        } else if entry.matches(':').count() == 1 {
            match entry.rsplit_once(':') {
                Some((h, p)) => (h, p.parse::<u16>().ok()),
                None => (entry, None),
            }
        } else {
            (entry, None)
        };
        if let Some(port) = rule_port
            && port != target_port
        {
            continue;
        }
        let rule_host = rule_host_raw.trim().to_ascii_lowercase();
        if rule_host.is_empty() {
            continue;
        }
        if let Some(suffix) = rule_host.strip_prefix('.') {
            if target == suffix || target.ends_with(&rule_host) {
                return true;
            }
        } else if target == rule_host || target.ends_with(&format!(".{rule_host}")) {
            return true;
        }
    }
    false
}

pub(crate) struct HttpRequestSpec<'a> {
    pub(crate) method: &'a str,
    pub(crate) url: &'a HttpUrl,
    pub(crate) host_header: &'a str,
    pub(crate) path: &'a str,
    pub(crate) headers: &'a [HeaderPair],
    pub(crate) body: &'a [u8],
    pub(crate) send_content_length_when_empty: bool,
    pub(crate) default_user_agent: Option<&'a str>,
    pub(crate) default_accept_encoding: Option<&'a str>,
    pub(crate) proxy_basic_auth: Option<&'a SecretString>,
    pub(crate) proxy_connection_close: bool,
}

fn has_header_ci(headers: &[HeaderPair], target: &str) -> bool {
    headers
        .iter()
        .any(|h| h.name().eq_ignore_ascii_case(target))
}

fn is_h2_disallowed_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("upgrade")
}

pub(crate) fn server_requested_close(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        })
}

pub(crate) fn build_http_request(
    spec: &HttpRequestSpec<'_>,
    is_http2: bool,
    keep_alive: bool,
) -> Result<Request<Full<Bytes>>, String> {
    if spec.method.is_empty() || !spec.method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err("invalid HTTP method".to_owned());
    }
    let method =
        Method::from_bytes(spec.method.as_bytes()).map_err(|_| "invalid HTTP method".to_owned())?;
    let target_buf: String;
    let target_str = if is_http2 {
        spec.url.as_str()
    } else if spec.proxy_connection_close {
        target_buf = format!("http://{}{}", spec.host_header, spec.path);
        &target_buf
    } else {
        spec.path
    };
    let uri: Uri = target_str
        .parse()
        .map_err(|e| format!("invalid request target: {e}"))?;

    let mut req = Request::builder().method(method).uri(uri);
    let headers = req
        .headers_mut()
        .ok_or_else(|| "failed to build HTTP request headers".to_owned())?;

    if !is_http2 {
        if !has_header_ci(spec.headers, "host") {
            let val = HeaderValue::from_str(spec.host_header)
                .map_err(|e| format!("invalid Host header: {e}"))?;
            headers.insert(http::header::HOST, val);
        }
        if !keep_alive && !has_header_ci(spec.headers, "connection") {
            headers.insert(http::header::CONNECTION, HeaderValue::from_static("close"));
        }
        if spec.proxy_connection_close && !has_header_ci(spec.headers, "proxy-connection") {
            headers.insert(
                HeaderName::from_static("proxy-connection"),
                HeaderValue::from_static("close"),
            );
        }
        if let Some(auth) = spec.proxy_basic_auth
            && !has_header_ci(spec.headers, "proxy-authorization")
        {
            let val = HeaderValue::from_str(auth.expose_secret())
                .map_err(|e| format!("invalid Proxy-Authorization header: {e}"))?;
            headers.insert(http::header::PROXY_AUTHORIZATION, val);
        }
    }
    if let Some(ua) = spec.default_user_agent
        && !has_header_ci(spec.headers, "user-agent")
    {
        let val = HeaderValue::from_str(ua).map_err(|e| format!("invalid User-Agent: {e}"))?;
        headers.insert(http::header::USER_AGENT, val);
    }
    if let Some(ae) = spec.default_accept_encoding
        && !has_header_ci(spec.headers, "accept-encoding")
    {
        let val = HeaderValue::from_str(ae).map_err(|e| format!("invalid Accept-Encoding: {e}"))?;
        headers.insert(http::header::ACCEPT_ENCODING, val);
    }
    if spec.send_content_length_when_empty
        && spec.body.is_empty()
        && !has_header_ci(spec.headers, "content-length")
    {
        headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    }

    for hdr in spec.headers {
        if is_http2 && is_h2_disallowed_header(hdr.name()) {
            continue;
        }
        let name = HeaderName::from_bytes(hdr.name().as_bytes())
            .map_err(|e| format!("invalid header name {}: {e}", hdr.name()))?;
        let val = HeaderValue::from_str(hdr.value())
            .map_err(|e| format!("invalid header value for {}: {e}", hdr.name()))?;
        headers.append(name, val);
    }

    req.body(Full::new(Bytes::copy_from_slice(spec.body)))
        .map_err(|e| format!("failed to build HTTP request: {e}"))
}

pub(crate) async fn connect_proxy_tunnel(
    tcp: &mut TcpStream,
    target_host_header: &str,
    proxy: &HttpProxyConfig,
    connect_timeout: Duration,
) -> Result<(), TransportError> {
    let mut connect_req =
        format!("CONNECT {target_host_header} HTTP/1.1\r\nHost: {target_host_header}\r\n");
    if let Some(auth) = proxy.basic_auth_header.as_ref() {
        connect_req.push_str("Proxy-Authorization: ");
        connect_req.push_str(auth.expose_secret());
        connect_req.push_str("\r\n");
    }
    connect_req.push_str("\r\n");

    tokio::time::timeout(connect_timeout, async {
        tcp.write_all(connect_req.as_bytes())
            .await
            .map_err(|e| format!("proxy CONNECT write failed: {e}"))?;
        tcp.flush()
            .await
            .map_err(|e| format!("proxy CONNECT flush failed: {e}"))?;
        let mut resp_buf = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        loop {
            let n = tcp
                .read(&mut byte)
                .await
                .map_err(|e| format!("proxy CONNECT read failed: {e}"))?;
            if n == 0 {
                return Err("proxy closed connection during CONNECT handshake".to_owned());
            }
            resp_buf.push(byte[0]);
            if resp_buf.ends_with(b"\r\n\r\n") {
                break;
            }
            if resp_buf.len() > 16_384 {
                return Err("proxy CONNECT response headers exceed 16 KiB".to_owned());
            }
        }
        let mut hdr_slots = [httparse::EMPTY_HEADER; 32];
        let mut resp = httparse::Response::new(&mut hdr_slots);
        match resp
            .parse(&resp_buf)
            .map_err(|e| format!("malformed proxy CONNECT response: {e}"))?
        {
            httparse::Status::Complete(_) => {}
            httparse::Status::Partial => return Err("truncated proxy CONNECT response".to_owned()),
        }
        let code = resp
            .code
            .ok_or_else(|| "missing status code in proxy CONNECT response".to_owned())?;
        if !(200..300).contains(&code) {
            return Err(format!("HTTP proxy CONNECT refused with HTTP {code}"));
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| TransportError::ProxyConnectTimeout)?
    .map_err(TransportError::ProxyConnectFailed)
}

fn map_transport_err_to_stream_err(err: TransportError) -> HttpStreamError {
    match err {
        TransportError::InvalidRequest(msg) | TransportError::TlsConfig(msg) => {
            HttpStreamError::PreSend(msg)
        }
        TransportError::DnsFailed(e) => {
            HttpStreamError::PreSend(format!("DNS resolution failed: {e}"))
        }
        TransportError::DnsNoAddresses => {
            HttpStreamError::PreSend("DNS resolution returned no addresses".to_owned())
        }
        TransportError::ConnectTimeout => {
            HttpStreamError::PreSend("upstream connect timed out".to_owned())
        }
        TransportError::ConnectFailed(e) => {
            HttpStreamError::PreSend(format!("upstream connect failed: {e}"))
        }
        TransportError::ProxyConnectTimeout => {
            HttpStreamError::PreSend("proxy CONNECT handshake timed out".to_owned())
        }
        TransportError::ProxyConnectFailed(msg) => HttpStreamError::PreSend(msg),
        TransportError::InvalidTlsServerName => {
            HttpStreamError::PreSend("invalid TLS server name".to_owned())
        }
        TransportError::TlsHandshakeTimeout => {
            HttpStreamError::PreSend("TLS handshake timed out".to_owned())
        }
        TransportError::TlsHandshakeFailed(e) => {
            HttpStreamError::PreSend(format!("TLS handshake failed: {e}"))
        }
        TransportError::HttpHandshakeFailed(e) => {
            HttpStreamError::PreSend(format!("HTTP client handshake failed: {e}"))
        }
        TransportError::ResponseTimeout => {
            HttpStreamError::PostSend("upstream response headers timed out".to_owned())
        }
        TransportError::HeadersTooLarge => {
            HttpStreamError::PostSend("upstream response headers exceed 64 KiB".to_owned())
        }
        TransportError::Malformed(msg) => HttpStreamError::PostSend(msg),
        TransportError::Io(e) => HttpStreamError::PostSend(format!("read response failed: {e}")),
    }
}

/// Opens an HTTP/2 or HTTP/1.1 (+ optional `rustls` TLS) request stream directly without using
/// any proxy environment variables, classifying transport errors into
/// [`HttpStreamError::PreSend`] versus [`HttpStreamError::PostSend`].
///
/// Reuses pooled HTTP/2 (`ALPN: h2`) and HTTP/1.1 keep-alive connections via
/// [`TransportMode::PooledHttp2`], uses `aws-lc-rs` with post-quantum `X25519MLKEM768` key
/// exchange preference, and records per-phase [`RequestTimings`] on [`HttpResponseStream`].
///
/// # Errors
///
/// Returns [`HttpStreamError::PreSend`] if the method or headers are invalid, TCP connect fails,
/// or TLS handshake fails; returns [`HttpStreamError::PostSend`] if request write, response
/// header read, or HTTP header parsing fails.
pub async fn open_http_stream_classified(
    url: &HttpUrl,
    method: &str,
    headers: &[HeaderPair],
    body: &[u8],
    timeouts: HttpTimeouts,
) -> Result<HttpResponseStream, HttpStreamError> {
    open_http_stream_classified_with_proxy(url, method, headers, body, timeouts, None).await
}

/// Opens an HTTP/2 or HTTP/1.1 (+ optional `rustls` TLS) request stream through an optional
/// outbound [`HttpProxyConfig`] using [`TransportMode::PooledHttp2`], classifying transport
/// errors into [`HttpStreamError::PreSend`] versus [`HttpStreamError::PostSend`].
///
/// When `proxy` is `Some` and `url` uses `https://`, this function establishes an HTTP
/// `CONNECT` tunnel before running the `rustls` TLS handshake using `url.host()` for SNI.
/// When `proxy` is `Some` and `url` uses `http://`, it sends an absolute-URI forward-proxy
/// request with `Proxy-Connection: close`. Proxy connect and `CONNECT` handshake failures return
/// [`HttpStreamError::PreSend`].
///
/// # Errors
///
/// Returns [`HttpStreamError::PreSend`] if the method or headers are invalid, TCP connect fails,
/// proxy `CONNECT` tunneling fails, or TLS handshake fails; returns [`HttpStreamError::PostSend`]
/// if request write, response header read, or HTTP header parsing fails.
pub async fn open_http_stream_classified_with_proxy(
    url: &HttpUrl,
    method: &str,
    headers: &[HeaderPair],
    body: &[u8],
    timeouts: HttpTimeouts,
    proxy: Option<&HttpProxyConfig>,
) -> Result<HttpResponseStream, HttpStreamError> {
    open_http_stream_with_mode(
        url,
        method,
        headers,
        body,
        timeouts,
        proxy,
        TransportMode::PooledHttp2,
    )
    .await
}

/// Opens an HTTP request stream with an explicit [`TransportMode`] (`PooledHttp2`,
/// `PooledHttp1`, or `ColdHttp1`) and classifies transport errors into
/// [`HttpStreamError::PreSend`] versus [`HttpStreamError::PostSend`].
///
/// # Errors
///
/// Returns [`HttpStreamError::PreSend`] if request setup, connect, proxy `CONNECT`, or TLS
/// handshake fails; returns [`HttpStreamError::PostSend`] if request write or response head
/// parsing fails.
#[tracing::instrument(
    name = "allen_http.open_stream",
    skip_all,
    fields(method, host = %url.host(), port = url.port(), tls = url.is_tls(), mode = ?mode, proxied = proxy.is_some())
)]
pub async fn open_http_stream_with_mode(
    url: &HttpUrl,
    method: &str,
    headers: &[HeaderPair],
    body: &[u8],
    timeouts: HttpTimeouts,
    proxy: Option<&HttpProxyConfig>,
    mode: TransportMode,
) -> Result<HttpResponseStream, HttpStreamError> {
    let target_host = url.host();
    let target_port = url.port();
    let target_host_header = url.host_header();
    let target_path = url.path();
    let scheme_is_tls = url.is_tls();
    execute_http_request(TransportRequest {
        url,
        host: &target_host,
        port: target_port,
        host_header: &target_host_header,
        path: &target_path,
        scheme_is_tls,
        method,
        headers,
        body,
        send_content_length_when_empty: true,
        default_user_agent: None,
        default_accept_encoding: Some("identity"),
        proxy,
        pre_resolved_addr: None,
        timeouts,
        mode,
    })
    .await
    .map_err(map_transport_err_to_stream_err)
}

/// Opens an HTTP/1.1 (+ optional `rustls` TLS) request stream directly with explicit [`HttpTimeouts`].
///
/// # Errors
///
/// Returns [`HttpStreamError`] if request setup, connect, TLS, write, or header parsing fails.
pub async fn open_http_stream_with_timeouts(
    url: &HttpUrl,
    method: &str,
    headers: &[HeaderPair],
    body: &[u8],
    timeouts: HttpTimeouts,
) -> Result<HttpResponseStream, HttpStreamError> {
    open_http_stream_classified(url, method, headers, body, timeouts).await
}

/// Sends an HTTP/1.1 (+ optional `rustls` TLS) request with default [`HttpTimeouts`] and
/// collects the full response body into memory.
///
/// # Errors
///
/// Returns [`HttpStreamError`] on connection, TLS, timeout, framing, or size-limit errors.
#[tracing::instrument(
    name = "allen_http.send_request",
    skip_all,
    fields(method, host = %url.host(), port = url.port())
)]
pub async fn send_http_request(
    url: &HttpUrl,
    method: &str,
    headers: &[HeaderPair],
    body: &[u8],
) -> Result<HttpResponseParts, HttpStreamError> {
    let stream =
        open_http_stream_with_timeouts(url, method, headers, body, HttpTimeouts::default()).await?;
    let status = stream.status;
    let resp_headers = stream.headers.clone();
    let resp_body = stream.read_all().await?;
    Ok((status, resp_headers, resp_body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[tokio::test]
    async fn http_client_parses_ipv6_enforces_timeouts_and_max_response_bytes() {
        // Stalled upstream server triggers response_headers timeout promptly
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = listener.local_addr().unwrap();
        let stall_task = tokio::spawn(async move {
            if let Ok((_sock, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let started = std::time::Instant::now();
        let stall_url = HttpUrl::try_new(format!("http://{stall_addr}/stall")).unwrap();
        let to_err = open_http_stream_with_timeouts(
            &stall_url,
            "POST",
            &[],
            b"{}",
            HttpTimeouts::try_new(
                Duration::from_secs(2),
                Duration::from_millis(60),
                Duration::from_millis(60),
                1024,
            )
            .unwrap(),
        )
        .await
        .expect_err("stalled upstream must time out");
        assert!(to_err.to_string().contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(2));
        stall_task.abort();

        // Oversized response body is rejected against max_response_bytes
        let big_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let big_addr = big_listener.local_addr().unwrap();
        let big_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = big_listener.accept().await {
                let mut tmp = [0u8; 1024];
                let _ = sock.read(&mut tmp).await;
                let body = "A".repeat(4096);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let big_url = HttpUrl::try_new(format!("http://{big_addr}/big")).unwrap();
        let stream = open_http_stream_with_timeouts(
            &big_url,
            "POST",
            &[],
            b"{}",
            HttpTimeouts::try_new(
                Duration::from_secs(2),
                Duration::from_secs(2),
                Duration::from_secs(2),
                512,
            )
            .unwrap(),
        )
        .await
        .unwrap();
        let size_err = stream.read_all().await.unwrap_err();
        assert!(size_err.to_string().contains("max_response_bytes"));
        big_task.abort();
    }

    #[test]
    fn tls_client_config_builds_with_aws_lc_and_post_quantum_kx() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(rustls::DEFAULT_VERSIONS, [&rustls::version::TLS13]);

        let h2_cfg = build_tls_client_config(true).expect("TLS H2 client config must build");
        assert!(Arc::strong_count(&h2_cfg) >= 1);
        assert_eq!(
            h2_cfg.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        let h1_cfg = build_tls_client_config(false).expect("TLS H1 client config must build");
        assert!(Arc::strong_count(&h1_cfg) >= 1);
        assert_eq!(h1_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[tokio::test]
    async fn tls_client_config_enforces_tls13_only_and_rejects_tls12_server() {
        let h2_cfg = build_tls_client_config(true).expect("TLS H2 client config must build");
        let server_name = rustls_pki_types::ServerName::try_from("example.com".to_owned()).unwrap();
        let mut conn = rustls::ClientConnection::new(Arc::clone(&h2_cfg), server_name).unwrap();
        let mut client_hello = Vec::new();
        conn.write_tls(&mut client_hello).unwrap();
        assert!(
            !client_hello.is_empty(),
            "ClientHello must be emitted immediately"
        );
        // X25519MLKEM768 named group codepoint (0x11ec) must be present in the ClientHello.
        assert!(
            client_hello.windows(2).any(|w| w == [0x11, 0xec]),
            "ClientHello must offer X25519MLKEM768 key exchange"
        );
        // Supported versions extension (0x002b) must advertise only TLS 1.3 (0x0304):
        // ext_type(0x002b) + ext_len(0x0003) + list_len(0x02) + TLS 1.3(0x0304).
        assert!(
            client_hello
                .windows(7)
                .any(|w| w == [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]),
            "ClientHello supported_versions extension must contain only TLS 1.3 (0x0304)"
        );

        // Connect against a mock server returning a TLS 1.2 ServerHello (legacy 0x0303,
        // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xc02f, no TLS 1.3 supported_versions).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            // Handshake body: ServerHello (type=0x02, len=38), version=0x0303 (TLS 1.2),
            // 32 random bytes, session_id_len=0, cipher=0xc02f, compression=0x00.
            let mut body = Vec::with_capacity(42);
            body.extend_from_slice(&[0x02, 0x00, 0x00, 0x26]);
            body.extend_from_slice(&[0x03, 0x03]);
            body.extend_from_slice(&[0x42; 32]);
            body.push(0x00);
            body.extend_from_slice(&[0xc0, 0x2f]);
            body.push(0x00);
            let mut record = Vec::with_capacity(5 + body.len());
            record.push(0x16);
            record.extend_from_slice(&[0x03, 0x03]);
            record.extend_from_slice(&(body.len() as u16).to_be_bytes());
            record.extend_from_slice(&body);
            let _ = sock.write_all(&record).await;
            let _ = sock.flush().await;
            let mut drain = [0u8; 256];
            let _ = sock.read(&mut drain).await;
        });

        let url = HttpUrl::try_new(format!("https://{addr}/tls12-only")).unwrap();
        let err = open_http_stream_with_mode(
            &url,
            "GET",
            &[],
            &[],
            HttpTimeouts::default(),
            None,
            TransportMode::ColdHttp1,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, HttpStreamError::PreSend(ref msg) if msg.starts_with("TLS handshake failed:")),
            "expected TLS handshake rejection against TLS 1.2 server, got: {err:?}"
        );
        let _ = srv.await;
    }

    #[test]
    fn proxy_env_resolves_http_https_no_proxy_and_redacts_auth() {
        let env = ProxyEnv {
            http_proxy: Some("http://user:s3cr3t@proxy.local:3128".to_owned()),
            https_proxy: Some("http://127.0.0.1:8888".to_owned()),
            no_proxy: Some("localhost, .internal.corp, 10.0.0.5:8080".to_owned()),
        };

        let env_debug = format!("{env:?}");
        assert!(
            !env_debug.contains("s3cr3t") && !env_debug.contains("user:"),
            "ProxyEnv Debug must redact credentials, got: {env_debug}"
        );
        assert!(env_debug.contains("http://[REDACTED]@proxy.local:3128"));

        let http_target = HttpUrl::try_new("http://api.example.com/v1").unwrap();
        let http_proxy = env.resolve_for_url(&http_target).unwrap().unwrap();
        assert_eq!(http_proxy.host(), "proxy.local");
        assert_eq!(http_proxy.port(), 3128);
        assert!(!format!("{http_proxy:?}").contains("s3cr3t"));

        let https_target = HttpUrl::try_new("https://openrouter.ai/api/v1").unwrap();
        let https_proxy = env.resolve_for_url(&https_target).unwrap().unwrap();
        assert_eq!(https_proxy.host(), "127.0.0.1");
        assert_eq!(https_proxy.port(), 8888);

        assert!(
            env.resolve_for_url(&HttpUrl::try_new("https://svc.internal.corp/v1").unwrap())
                .unwrap()
                .is_none()
        );
        assert!(
            env.resolve_for_url(&HttpUrl::try_new("http://10.0.0.5:8080/v1").unwrap())
                .unwrap()
                .is_none()
        );
        assert!(
            env.resolve_for_url(&HttpUrl::try_new("http://10.0.0.5:9090/v1").unwrap())
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn proxy_connect_tunnel_sends_connect_and_classifies_refusal_as_presend() {
        // 1. Proxy accepts CONNECT and observes TLS ClientHello (0x16 0x03) over the tunnel.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new((String::new(), Vec::<u8>::new())));
        let cap_srv = Arc::clone(&captured);
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut req_buf = Vec::new();
                let mut byte = [0u8; 1];
                while let Ok(1) = s.read(&mut byte).await {
                    req_buf.push(byte[0]);
                    if req_buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = s
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = s.flush().await;
                let mut tls_hello = [0u8; 64];
                let n = s.read(&mut tls_hello).await.unwrap_or(0);
                let mut guard = cap_srv.lock().unwrap();
                guard.0 = String::from_utf8_lossy(&req_buf).into_owned();
                guard.1 = tls_hello[..n].to_vec();
            }
        });

        let proxy = HttpProxyConfig::parse(&format!("http://alice:pw@{proxy_addr}")).unwrap();
        let target =
            HttpUrl::try_new("https://openrouter.example/api/v1/chat/completions").unwrap();
        let err = open_http_stream_classified_with_proxy(
            &target,
            "POST",
            &[],
            b"{}",
            HttpTimeouts::default(),
            Some(&proxy),
        )
        .await
        .unwrap_err();
        // Peer closed before ServerHello -> PreSend TLS handshake failure (never billed).
        assert!(!err.is_post_send(), "expected PreSend, got {err:?}");
        let _ = srv.await;
        let (connect_req, tls_bytes) = captured.lock().unwrap().clone();
        assert!(
            connect_req.starts_with("CONNECT openrouter.example:443 HTTP/1.1\r\n"),
            "got {connect_req:?}"
        );
        assert!(
            connect_req.contains("Proxy-Authorization: Basic "),
            "missing Proxy-Authorization: {connect_req:?}"
        );
        assert!(
            tls_bytes.len() >= 2 && tls_bytes[0] == 0x16 && tls_bytes[1] == 0x03,
            "expected TLS ClientHello over CONNECT tunnel, got {tls_bytes:?}"
        );

        // 2. Proxy rejecting CONNECT with 407 returns PreSend.
        let rej_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rej_addr = rej_listener.local_addr().unwrap();
        let rej_srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = rej_listener.accept().await {
                let mut tmp = [0u8; 512];
                let _ = s.read(&mut tmp).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await;
            }
        });
        let rej_proxy = HttpProxyConfig::parse(&format!("http://{rej_addr}")).unwrap();
        let rej_err = open_http_stream_classified_with_proxy(
            &target,
            "POST",
            &[],
            b"{}",
            HttpTimeouts::default(),
            Some(&rej_proxy),
        )
        .await
        .unwrap_err();
        assert!(!rej_err.is_post_send());
        assert!(rej_err.to_string().contains("407"));
        rej_srv.abort();
    }

    #[test]
    fn proxy_config_parses_ipv6_default_port_auth_and_rejects_invalid_inputs() {
        let ipv6 = HttpProxyConfig::parse("http://[::1]:3128").unwrap();
        assert_eq!(ipv6.host(), "::1");
        assert_eq!(ipv6.port(), 3128);
        assert!(ipv6.basic_auth_header.is_none());

        let default_port = HttpProxyConfig::parse("http://proxy.internal").unwrap();
        assert_eq!(default_port.host(), "proxy.internal");
        assert_eq!(default_port.port(), 80);

        let user_only = HttpProxyConfig::parse("http://tokenonly@proxy.internal:8080").unwrap();
        assert_eq!(
            user_only
                .basic_auth_header
                .as_ref()
                .map(SecretString::expose_secret),
            Some("Basic dG9rZW5vbmx5")
        );

        let user_pass = HttpProxyConfig::parse("http://alice:pw@proxy.internal:8080").unwrap();
        assert_eq!(
            user_pass
                .basic_auth_header
                .as_ref()
                .map(SecretString::expose_secret),
            Some("Basic YWxpY2U6cHc=")
        );

        assert_eq!(
            HttpProxyConfig::parse("http://proxy.internal\r\n:3128"),
            Err(InvalidUrlError::ControlCharacters)
        );
        assert_eq!(
            HttpProxyConfig::parse("https://proxy.internal:3128"),
            Err(InvalidUrlError::UnsupportedScheme)
        );
        assert_eq!(
            HttpProxyConfig::parse("HTTP://proxy.internal:3128"),
            Err(InvalidUrlError::UnsupportedScheme)
        );
        assert_eq!(
            HttpProxyConfig::parse("http://[::1:3128"),
            Err(InvalidUrlError::UnclosedIpv6Bracket)
        );
        assert_eq!(
            HttpProxyConfig::parse("http://proxy.internal:99999"),
            Err(InvalidUrlError::InvalidPort)
        );
    }

    #[tokio::test]
    async fn forward_http_proxy_sends_absolute_uri_and_proxy_headers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(String::new()));
        let cap_srv = Arc::clone(&captured);
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let cl = String::from_utf8_lossy(&req_buf[..pos])
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if req_buf.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                *cap_srv.lock().unwrap() = String::from_utf8_lossy(&req_buf).into_owned();
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 9\r\nConnection: close\r\n\r\n{\"ok\":1}\n",
                    )
                    .await;
                let _ = s.flush().await;
            }
        });

        let proxy = HttpProxyConfig::parse(&format!("http://alice:pw@{proxy_addr}")).unwrap();
        let target = HttpUrl::try_new("http://api.example.com:8080/v1/test?x=1").unwrap();
        let stream = open_http_stream_classified_with_proxy(
            &target,
            "POST",
            &[],
            b"{}",
            HttpTimeouts::default(),
            Some(&proxy),
        )
        .await
        .unwrap();
        assert_eq!(stream.status, 200);
        let body = stream.read_all().await.unwrap();
        assert_eq!(body, b"{\"ok\":1}\n");
        let _ = srv.await;

        let raw = captured.lock().unwrap().clone();
        let first_line = raw.lines().next().unwrap_or("");
        assert_eq!(
            first_line, "POST http://api.example.com:8080/v1/test?x=1 HTTP/1.1",
            "unexpected proxy request line: {raw:?}"
        );
        let lower = raw.to_ascii_lowercase();
        assert!(
            lower.contains("\nhost: api.example.com:8080\r\n"),
            "got {raw:?}"
        );
        assert!(
            lower.contains("\nproxy-connection: close\r\n"),
            "got {raw:?}"
        );
        assert!(
            raw.contains("\r\nproxy-authorization: Basic ")
                || raw.contains("\r\nProxy-Authorization: Basic "),
            "missing Proxy-Authorization: {raw:?}"
        );
        assert!(raw.ends_with("{}"), "missing POST body: {raw:?}");
    }

    #[tokio::test]
    async fn chunked_stream_delivers_chunks_incrementally_and_drop_closes_socket() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
                    )
                    .await;
                let _ = s.flush().await;
                // Wait for client drop to close socket cleanly rather than finishing the response.
                let mut wait = [0u8; 64];
                let _ = s.read(&mut wait).await;
                let _ = closed_tx.send(());
            }
        });

        let url = HttpUrl::try_new(format!("http://{addr}/stream")).unwrap();
        let mut stream =
            open_http_stream_with_timeouts(&url, "GET", &[], &[], HttpTimeouts::default())
                .await
                .unwrap();
        assert!(stream.is_sse());
        let first = stream.next_chunk().await.unwrap().unwrap();
        assert_eq!(first, b"hello");
        drop(stream);

        tokio::time::timeout(Duration::from_secs(2), closed_rx)
            .await
            .expect("dropping HttpResponseStream must close server socket promptly")
            .unwrap();
        srv.abort();
    }

    #[tokio::test]
    async fn pooled_http1_reuses_connection_and_cold_mode_opens_fresh() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let srv_accepts = Arc::clone(&accept_count);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                srv_accepts.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            let Ok(n) = sock.read(&mut tmp).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        let end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                        buf.drain(..end);
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                        if sock.write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                        let _ = sock.flush().await;
                    }
                });
            }
        });

        let url = HttpUrl::try_new(format!("http://{addr}/ping")).unwrap();
        let s1 = open_http_stream_with_mode(
            &url,
            "GET",
            &[],
            &[],
            HttpTimeouts::default(),
            None,
            TransportMode::PooledHttp1,
        )
        .await
        .unwrap();
        assert!(!s1.timings.reused_connection);
        assert_eq!(s1.read_all().await.unwrap(), b"ok");

        let s2 = open_http_stream_with_mode(
            &url,
            "GET",
            &[],
            &[],
            HttpTimeouts::default(),
            None,
            TransportMode::PooledHttp1,
        )
        .await
        .unwrap();
        assert!(s2.timings.reused_connection);
        assert_eq!(s2.read_all().await.unwrap(), b"ok");
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);

        let s3 = open_http_stream_with_mode(
            &url,
            "GET",
            &[],
            &[],
            HttpTimeouts::default(),
            None,
            TransportMode::ColdHttp1,
        )
        .await
        .unwrap();
        assert!(!s3.timings.reused_connection);
        assert_eq!(s3.read_all().await.unwrap(), b"ok");
        assert_eq!(accept_count.load(Ordering::SeqCst), 2);
        srv.abort();
    }

    #[tokio::test]
    async fn pooled_http1_recovers_when_server_closes_idle_socket() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let srv_accepts = Arc::clone(&accept_count);
        let srv = tokio::spawn(async move {
            for idx in 0..2usize {
                let (mut sock, _) = listener.accept().await.unwrap();
                srv_accepts.fetch_add(1, Ordering::SeqCst);
                let mut tmp = [0u8; 1024];
                let _ = sock.read(&mut tmp).await.unwrap();
                // Omit `Connection: close` so client pools the socket, then drop it immediately.
                let body = format!("ok-{idx}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                sock.flush().await.unwrap();
                drop(sock);
            }
        });

        let url = HttpUrl::try_new(format!("http://{addr}/flaky-idle")).unwrap();
        let s1 = open_http_stream_with_mode(
            &url,
            "GET",
            &[],
            &[],
            HttpTimeouts::default(),
            None,
            TransportMode::PooledHttp1,
        )
        .await
        .unwrap();
        assert_eq!(s1.read_all().await.unwrap(), b"ok-0");

        // Let the idle connection settle into the pool and notice FIN / reset on reuse.
        tokio::time::sleep(Duration::from_millis(20)).await;

        let s2 = open_http_stream_with_mode(
            &url,
            "GET",
            &[],
            &[],
            HttpTimeouts::default(),
            None,
            TransportMode::PooledHttp1,
        )
        .await
        .unwrap();
        assert_eq!(s2.read_all().await.unwrap(), b"ok-1");
        assert_eq!(accept_count.load(Ordering::SeqCst), 2);
        let _ = srv.await;
    }
}
