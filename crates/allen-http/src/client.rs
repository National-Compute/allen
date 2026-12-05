//! HTTP/1.1 + `rustls` transport stream client, `CONNECT` proxy tunnel support,
//! and process-wide TLS `CryptoProvider` initialization.

use allen_types::http::{HeaderPair, HttpTimeouts, HttpUrl, InvalidUrlError};
use allen_types::secret::SecretString;
use base64::Engine as _;
use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Installs `ring` as the process-level `rustls` `CryptoProvider` (idempotent).
///
/// Prevents panics when workspace feature unification enables both `ring` and
/// `aws-lc-rs` on `rustls 0.23`.
pub fn install_default_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub(crate) fn build_tls_client_config() -> Result<Arc<rustls::ClientConfig>, String> {
    static TLS_CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    TLS_CONFIG
        .get_or_init(|| {
            install_default_tls_provider();
            let mut roots = rustls::RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for cert in native.certs {
                let _ = roots.add(cert);
            }
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("configure tls protocol versions: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            Ok(Arc::new(config))
        })
        .clone()
}

/// Decoded HTTP response tuple `(status_code, response_headers, body_bytes)`.
pub type HttpResponseParts = (u16, Vec<(String, String)>, Vec<u8>);

enum ChunkedState {
    SizeLine,
    Data(usize),
    TrailerCrlf,
    Done,
}

/// Incremental HTTP/1.1 response stream supporting `Transfer-Encoding: chunked`,
/// fixed `Content-Length`, and EOF-delimited bodies.
///
/// Dropping this struct immediately closes the underlying TCP/TLS socket.
pub struct HttpResponseStream {
    /// Upstream HTTP status code.
    pub status: u16,
    /// Upstream response headers preserved in wire order.
    pub headers: Vec<(String, String)>,
    reader: Box<dyn AsyncRead + Unpin + Send>,
    raw_buf: Vec<u8>,
    is_chunked: bool,
    chunked_state: ChunkedState,
    content_length: Option<usize>,
    body_read: usize,
    eof: bool,
    chunk_idle_timeout: Duration,
    max_response_bytes: usize,
}

impl fmt::Debug for HttpResponseStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponseStream")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("is_chunked", &self.is_chunked)
            .field("content_length", &self.content_length)
            .field("body_read", &self.body_read)
            .field("eof", &self.eof)
            .finish()
    }
}

impl HttpResponseStream {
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

    /// Reads the next decoded body chunk as bytes arrive on the socket, bounded by `chunk_idle_timeout`.
    ///
    /// Returns `Ok(None)` cleanly at end-of-body.
    ///
    /// # Errors
    ///
    /// Returns an error string on idle timeout, I/O error, premature truncation, or malformed
    /// chunked transfer framing.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, String> {
        if self.is_chunked {
            return self.next_chunked_piece().await;
        }
        if let Some(cl) = self.content_length
            && self.body_read >= cl
        {
            return Ok(None);
        }
        if !self.raw_buf.is_empty() {
            let take = match self.content_length {
                Some(cl) => self.raw_buf.len().min(cl.saturating_sub(self.body_read)),
                None => self.raw_buf.len(),
            };
            let out: Vec<u8> = self.raw_buf.drain(..take).collect();
            self.body_read += out.len();
            return Ok(Some(out));
        }
        if self.eof {
            return Ok(None);
        }
        let mut tmp = [0u8; 8192];
        let n = tokio::time::timeout(self.chunk_idle_timeout, self.reader.read(&mut tmp))
            .await
            .map_err(|_| "upstream response body timed out".to_owned())?
            .map_err(|e| format!("read response failed: {e}"))?;
        if n == 0 {
            self.eof = true;
            if let Some(cl) = self.content_length
                && self.body_read < cl
            {
                return Err(format!(
                    "truncated upstream response body: received {} of {} bytes",
                    self.body_read, cl
                ));
            }
            return Ok(None);
        }
        let take = match self.content_length {
            Some(cl) => n.min(cl.saturating_sub(self.body_read)),
            None => n,
        };
        self.body_read += take;
        Ok(Some(tmp[..take].to_vec()))
    }

    async fn next_chunked_piece(&mut self) -> Result<Option<Vec<u8>>, String> {
        loop {
            match self.chunked_state {
                ChunkedState::Done => return Ok(None),
                ChunkedState::SizeLine => {
                    if let Some(pos) = self.raw_buf.windows(2).position(|w| w == b"\r\n") {
                        let size_line = std::str::from_utf8(&self.raw_buf[..pos])
                            .map_err(|_| "non-UTF8 chunk size".to_owned())?
                            .split(';')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_owned();
                        self.raw_buf.drain(..pos + 2);
                        let size = usize::from_str_radix(&size_line, 16)
                            .map_err(|_| "invalid hex chunk size".to_owned())?;
                        if size == 0 {
                            self.chunked_state = ChunkedState::Done;
                            return Ok(None);
                        }
                        self.chunked_state = ChunkedState::Data(size);
                        continue;
                    }
                    if self.raw_buf.len() > 4096 {
                        return Err("malformed chunked size line exceeds 4 KiB".to_owned());
                    }
                    if !self.fill_raw_buf().await? {
                        return Err("truncated chunked size line".to_owned());
                    }
                }
                ChunkedState::Data(rem) => {
                    if !self.raw_buf.is_empty() {
                        let take = self.raw_buf.len().min(rem);
                        let out: Vec<u8> = self.raw_buf.drain(..take).collect();
                        if take == rem {
                            self.chunked_state = ChunkedState::TrailerCrlf;
                        } else {
                            self.chunked_state = ChunkedState::Data(rem - take);
                        }
                        return Ok(Some(out));
                    }
                    if !self.fill_raw_buf().await? {
                        return Err("truncated chunk payload".to_owned());
                    }
                }
                ChunkedState::TrailerCrlf => {
                    if self.raw_buf.len() >= 2 {
                        if &self.raw_buf[..2] != b"\r\n" {
                            return Err("malformed chunked trailer CRLF".to_owned());
                        }
                        self.raw_buf.drain(..2);
                        self.chunked_state = ChunkedState::SizeLine;
                        continue;
                    }
                    if !self.fill_raw_buf().await? {
                        return Err("truncated chunk trailer".to_owned());
                    }
                }
            }
        }
    }

    async fn fill_raw_buf(&mut self) -> Result<bool, String> {
        let mut tmp = [0u8; 8192];
        let n = tokio::time::timeout(self.chunk_idle_timeout, self.reader.read(&mut tmp))
            .await
            .map_err(|_| "upstream chunked response timed out".to_owned())?
            .map_err(|e| format!("read response failed: {e}"))?;
        if n == 0 {
            self.eof = true;
            return Ok(false);
        }
        self.raw_buf.extend_from_slice(&tmp[..n]);
        Ok(true)
    }

    /// Reads the entire remaining response body into memory, enforcing `max_response_bytes`.
    ///
    /// # Errors
    ///
    /// Returns an error string if the declared or decoded body exceeds `max_response_bytes`
    /// or if reading the stream fails.
    pub async fn read_all(mut self) -> Result<Vec<u8>, String> {
        if let Some(cl) = self.content_length
            && cl > self.max_response_bytes
        {
            return Err(format!(
                "upstream response Content-Length {cl} exceeds max_response_bytes {}",
                self.max_response_bytes
            ));
        }
        let mut out = Vec::new();
        while let Some(chunk) = self.next_chunk().await? {
            if out.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(format!(
                    "upstream response body exceeds max_response_bytes {}",
                    self.max_response_bytes
                ));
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

pub(crate) struct ResponseHead {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) is_chunked: bool,
    pub(crate) content_length: Option<usize>,
    pub(crate) tail: Vec<u8>,
}

pub(crate) enum ResponseHeadError {
    Timeout,
    HeadersTooLarge,
    Io(std::io::Error),
    Truncated,
    Malformed(String),
}

pub(crate) async fn read_response_head(
    reader: &mut (dyn AsyncRead + Unpin + Send),
    timeout: Duration,
) -> Result<ResponseHead, ResponseHeadError> {
    let mut raw_buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 8192];
    let body_offset = tokio::time::timeout(timeout, async {
        loop {
            if let Some(pos) = raw_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<usize, ResponseHeadError>(pos + 4);
            }
            if raw_buf.len() > 65_536 {
                return Err(ResponseHeadError::HeadersTooLarge);
            }
            let n = reader.read(&mut tmp).await.map_err(ResponseHeadError::Io)?;
            if n == 0 {
                return Err(ResponseHeadError::Truncated);
            }
            raw_buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .map_err(|_| ResponseHeadError::Timeout)??;

    let mut header_buf = [httparse::EMPTY_HEADER; 64];
    let mut parsed_resp = httparse::Response::new(&mut header_buf);
    match parsed_resp
        .parse(&raw_buf[..body_offset])
        .map_err(|e| ResponseHeadError::Malformed(format!("malformed HTTP response: {e}")))?
    {
        httparse::Status::Complete(_) => {}
        httparse::Status::Partial => return Err(ResponseHeadError::Truncated),
    }
    let status = parsed_resp
        .code
        .ok_or_else(|| ResponseHeadError::Malformed("missing HTTP status code".to_owned()))?;
    let mut resp_headers = Vec::new();
    let mut is_chunked = false;
    let mut content_length = None;
    for h in parsed_resp.headers.iter() {
        let name = h.name.to_owned();
        let val = String::from_utf8_lossy(h.value).into_owned();
        if name.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            let cl = val.trim().parse::<usize>().map_err(|_| {
                ResponseHeadError::Malformed("malformed Content-Length header".to_owned())
            })?;
            if let Some(prev) = content_length
                && prev != cl
            {
                return Err(ResponseHeadError::Malformed(
                    "conflicting Content-Length headers".to_owned(),
                ));
            }
            content_length = Some(cl);
        }
        resp_headers.push((name, val));
    }
    raw_buf.drain(..body_offset);
    Ok(ResponseHead {
        status,
        headers: resp_headers,
        is_chunked,
        content_length,
        tail: raw_buf,
    })
}

/// Opens an HTTP/1.1 (+ optional `rustls` TLS) request stream directly without using any proxy
/// environment variables, classifying transport errors into [`HttpStreamError::PreSend`]
/// versus [`HttpStreamError::PostSend`].
///
/// This helper uses the process-cached `rustls` client configuration, writes `Connection: close`
/// and `Accept-Encoding: identity` (unless overridden), parses only up to the response header
/// terminator (`\r\n\r\n`), and rejects duplicate conflicting `Content-Length` headers.
///
/// # Errors
///
/// Returns [`HttpStreamError::PreSend`] if the method is invalid, TCP connect fails, or TLS
/// handshake fails; returns [`HttpStreamError::PostSend`] if request write, response header
/// read, or HTTP header parsing fails.
pub async fn open_http_stream_classified(
    url: &HttpUrl,
    method: &str,
    headers: &[HeaderPair],
    body: &[u8],
    timeouts: HttpTimeouts,
) -> Result<HttpResponseStream, HttpStreamError> {
    open_http_stream_classified_with_proxy(url, method, headers, body, timeouts, None).await
}

/// Opens an HTTP/1.1 (+ optional `rustls` TLS) request stream through an optional outbound
/// [`HttpProxyConfig`] and classifies transport errors into [`HttpStreamError::PreSend`]
/// versus [`HttpStreamError::PostSend`].
///
/// When `proxy` is `Some` and `url` uses `https://`, this function establishes an HTTP
/// `CONNECT` tunnel before running the `rustls` TLS handshake using `url.host()` for SNI.
/// When `proxy` is `Some` and `url` uses `http://`, it sends an absolute-URI forward-proxy
/// request. Proxy connect and `CONNECT` handshake failures return [`HttpStreamError::PreSend`].
///
/// # Errors
///
/// Returns [`HttpStreamError::PreSend`] if the method is invalid, TCP connect fails, proxy
/// `CONNECT` tunneling fails, or TLS handshake fails; returns [`HttpStreamError::PostSend`]
/// if request write, response header read, or HTTP header parsing fails.
pub async fn open_http_stream_classified_with_proxy(
    url: &HttpUrl,
    method: &str,
    headers: &[HeaderPair],
    body: &[u8],
    timeouts: HttpTimeouts,
    proxy: Option<&HttpProxyConfig>,
) -> Result<HttpResponseStream, HttpStreamError> {
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(HttpStreamError::PreSend("invalid HTTP method".to_owned()));
    }

    let target_host = url.host();
    let target_port = url.port();
    let target_host_header = url.host_header();
    let target_path = url.path();
    let use_tls = url.is_tls();
    let use_forward_http_proxy = proxy.is_some() && !use_tls;
    let request_target = if use_forward_http_proxy {
        format!("http://{target_host_header}{target_path}")
    } else {
        target_path
    };
    let has_accept_encoding = headers
        .iter()
        .any(|h| h.name().eq_ignore_ascii_case("accept-encoding"));
    let mut req = format!(
        "{method} {request_target} HTTP/1.1\r\nHost: {target_host_header}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if use_forward_http_proxy {
        req.push_str("Proxy-Connection: close\r\n");
        if let Some(auth) = proxy.and_then(|p| p.basic_auth_header.as_ref()) {
            req.push_str("Proxy-Authorization: ");
            req.push_str(auth.expose_secret());
            req.push_str("\r\n");
        }
    }
    if !has_accept_encoding {
        req.push_str("Accept-Encoding: identity\r\n");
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

    let connect_timeout = timeouts.connect.get();
    let (connect_host, connect_port) = match proxy {
        Some(p) => (p.host.as_str(), p.port),
        None => (target_host.as_str(), target_port),
    };
    let mut tcp = tokio::time::timeout(
        connect_timeout,
        TcpStream::connect((connect_host, connect_port)),
    )
    .await
    .map_err(|_| HttpStreamError::PreSend("upstream connect timed out".to_owned()))?
    .map_err(|e| HttpStreamError::PreSend(format!("upstream connect failed: {e}")))?;

    // For HTTPS targets over an HTTP proxy, establish a CONNECT tunnel before TLS handshake.
    if use_tls && let Some(p) = proxy {
        let mut connect_req = format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\n",
            target_host_header, target_host_header
        );
        if let Some(auth) = p.basic_auth_header.as_ref() {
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
                httparse::Status::Partial => {
                    return Err("truncated proxy CONNECT response".to_owned());
                }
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
        .map_err(|_| HttpStreamError::PreSend("proxy CONNECT handshake timed out".to_owned()))?
        .map_err(HttpStreamError::PreSend)?;
    }

    let mut reader: Box<dyn AsyncRead + Unpin + Send> = if use_tls {
        let tls_cfg = build_tls_client_config().map_err(HttpStreamError::PreSend)?;
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let server_name = rustls_pki_types::ServerName::try_from(target_host.clone())
            .map_err(|_| HttpStreamError::PreSend("invalid TLS server name".to_owned()))?;
        let mut tls = tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| HttpStreamError::PreSend("TLS handshake timed out".to_owned()))?
            .map_err(|e| HttpStreamError::PreSend(format!("TLS handshake failed: {e}")))?;
        tokio::time::timeout(connect_timeout, tls.write_all(&req_bytes))
            .await
            .map_err(|_| HttpStreamError::PostSend("write request timed out".to_owned()))?
            .map_err(|e| HttpStreamError::PostSend(format!("write request failed: {e}")))?;
        tls.flush()
            .await
            .map_err(|e| HttpStreamError::PostSend(format!("flush failed: {e}")))?;
        Box::new(tls)
    } else {
        tokio::time::timeout(connect_timeout, tcp.write_all(&req_bytes))
            .await
            .map_err(|_| HttpStreamError::PostSend("write request timed out".to_owned()))?
            .map_err(|e| HttpStreamError::PostSend(format!("write request failed: {e}")))?;
        tcp.flush()
            .await
            .map_err(|e| HttpStreamError::PostSend(format!("flush failed: {e}")))?;
        Box::new(tcp)
    };

    // Read only until response headers complete (`\r\n\r\n`) so body streams incrementally.
    let head = read_response_head(&mut *reader, timeouts.response_headers.get())
        .await
        .map_err(|err| match err {
            ResponseHeadError::Timeout => {
                HttpStreamError::PostSend("upstream response headers timed out".to_owned())
            }
            ResponseHeadError::HeadersTooLarge => {
                HttpStreamError::PostSend("upstream response headers exceed 64 KiB".to_owned())
            }
            ResponseHeadError::Io(e) => {
                HttpStreamError::PostSend(format!("read response failed: {e}"))
            }
            ResponseHeadError::Truncated => {
                HttpStreamError::PostSend("truncated HTTP response headers".to_owned())
            }
            ResponseHeadError::Malformed(msg) => HttpStreamError::PostSend(msg),
        })?;

    Ok(HttpResponseStream {
        status: head.status,
        headers: head.headers,
        reader,
        raw_buf: head.tail,
        is_chunked: head.is_chunked,
        chunked_state: ChunkedState::SizeLine,
        content_length: head.content_length,
        body_read: 0,
        eof: false,
        chunk_idle_timeout: timeouts.chunk_idle.get(),
        max_response_bytes: timeouts.max_response_bytes.get(),
    })
}

/// Opens an HTTP/1.1 (+ optional `rustls` TLS) request stream directly with explicit [`HttpTimeouts`],
/// returning a plain string diagnostic on failure.
///
/// # Errors
///
/// Returns a secret-safe error message if request setup, connect, TLS, write, or header parsing fails.
pub async fn open_http_stream_with_timeouts(
    url: &HttpUrl,
    method: &str,
    headers: &[HeaderPair],
    body: &[u8],
    timeouts: HttpTimeouts,
) -> Result<HttpResponseStream, String> {
    open_http_stream_classified(url, method, headers, body, timeouts)
        .await
        .map_err(HttpStreamError::into_message)
}

/// Sends an HTTP/1.1 (+ optional `rustls` TLS) request with default [`HttpTimeouts`] and
/// collects the full response body into memory.
///
/// # Errors
///
/// Returns a safe diagnostic message on connection, TLS, timeout, framing, or size-limit errors.
pub async fn send_http_request(
    url: &HttpUrl,
    method: &str,
    headers: &[HeaderPair],
    body: &[u8],
) -> Result<HttpResponseParts, String> {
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
        assert!(to_err.contains("timed out"));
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
        assert!(size_err.contains("max_response_bytes"));
        big_task.abort();
    }

    #[test]
    fn tls_client_config_builds_with_explicit_ring_provider() {
        let cfg = build_tls_client_config().expect("TLS client config must build without panic");
        assert!(Arc::strong_count(&cfg) >= 1);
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
}
