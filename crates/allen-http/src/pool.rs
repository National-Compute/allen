//! Process-wide HTTP/1.1 keep-alive and HTTP/2 multiplexed connection pool with
//! per-phase request timing instrumentation.

use crate::client::{
    HttpProxyConfig, HttpRequestSpec, HttpResponseStream, build_http_request,
    build_tls_client_config, connect_proxy_tunnel, extract_tls_meta, server_requested_close,
};
use allen_types::http::{HeaderPair, HttpTimeouts, HttpUrl};
use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::collections::{HashMap, VecDeque};
use std::error::Error as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

const IDLE_TTL: Duration = Duration::from_secs(60);
const MAX_IDLE_H1_PER_KEY: usize = 8;
const MAX_POOL_KEYS: usize = 128;
const MAX_STALE_RETRY_ATTEMPTS: usize = 2;
const STALE_RETRY_WINDOW: Duration = Duration::from_millis(100);
const H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Wire HTTP protocol version negotiated for a completed request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, strum::Display)]
pub enum HttpVersion {
    /// HTTP/1.1 (`http/1.1`).
    #[default]
    #[strum(serialize = "HTTP/1.1")]
    Http11,
    /// HTTP/2 (`h2` over TLS ALPN).
    #[strum(serialize = "HTTP/2")]
    Http2,
}

/// Transport connection reuse and protocol selection policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TransportMode {
    /// Reuse pooled HTTP/2 (`ALPN: h2`) or HTTP/1.1 keep-alive connections.
    #[default]
    PooledHttp2,
    /// Reuse pooled HTTP/1.1 keep-alive connections without negotiating `h2`.
    PooledHttp1,
    /// Open a fresh HTTP/1.1 connection per request with `Connection: close`.
    ColdHttp1,
}

/// Per-phase timing and negotiated TLS/HTTP metadata recorded during request setup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestTimings {
    /// Time spent resolving DNS for this request (`Duration::ZERO` on connection reuse).
    pub dns: Duration,
    /// Time spent establishing the TCP socket (`Duration::ZERO` on connection reuse).
    pub tcp_connect: Duration,
    /// Time spent completing an HTTP `CONNECT` proxy tunnel, if applicable.
    pub proxy_connect: Duration,
    /// Time spent completing the `rustls` TLS handshake (`Duration::ZERO` on plaintext or reuse).
    pub tls_handshake: Duration,
    /// Time spent writing the request and reading response status + headers.
    pub response_headers: Duration,
    /// Wall-clock duration from request dispatch start until response headers arrived.
    pub total_setup: Duration,
    /// `true` when the request used an existing pooled HTTP/2 or HTTP/1.1 connection.
    pub reused_connection: bool,
    /// Negotiated HTTP wire version (`HTTP/1.1` or `HTTP/2`).
    pub http_version: HttpVersion,
    /// Negotiated TLS protocol version (for example `"TLSv1.3"`), when using HTTPS.
    pub tls_version: Option<String>,
    /// Negotiated TLS key exchange group (for example `"X25519MLKEM768"`), when using TLS 1.3.
    pub tls_kx_group: Option<String>,
    /// Negotiated TLS cipher suite (for example `"TLS13_AES_256_GCM_SHA384"`), when using HTTPS.
    pub tls_cipher_suite: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct TlsMeta {
    pub(crate) version: Option<String>,
    pub(crate) kx_group: Option<String>,
    pub(crate) cipher_suite: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PoolKey {
    pub(crate) runtime_id: tokio::runtime::Id,
    pub(crate) scheme_is_tls: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) pinned_addr: Option<SocketAddr>,
    pub(crate) proxy_id: Option<(String, u16, u64)>,
    pub(crate) http2_enabled: bool,
}

impl PoolKey {
    pub(crate) fn new(
        scheme_is_tls: bool,
        host: &str,
        port: u16,
        pinned_addr: Option<SocketAddr>,
        proxy: Option<&HttpProxyConfig>,
        http2_enabled: bool,
    ) -> Self {
        Self {
            runtime_id: tokio::runtime::Handle::current().id(),
            scheme_is_tls,
            host: host.to_ascii_lowercase(),
            port,
            pinned_addr,
            proxy_id: proxy.map(|p| {
                (
                    p.host().to_ascii_lowercase(),
                    p.port(),
                    p.auth_fingerprint(),
                )
            }),
            http2_enabled,
        }
    }
}

#[derive(Clone)]
pub(crate) struct PooledH2 {
    pub(crate) sender: hyper::client::conn::http2::SendRequest<Full<Bytes>>,
    pub(crate) tls_meta: TlsMeta,
    pub(crate) last_used: Instant,
}

pub(crate) struct PooledH1 {
    pub(crate) sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    pub(crate) conn_task: tokio::task::JoinHandle<()>,
    pub(crate) tls_meta: TlsMeta,
    pub(crate) last_used: Instant,
}

pub(crate) struct H1ReturnHandle {
    pub(crate) pool_key: Option<PoolKey>,
    pub(crate) sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    pub(crate) conn_task: tokio::task::JoinHandle<()>,
    pub(crate) tls_meta: TlsMeta,
    pub(crate) can_return: bool,
}

impl H1ReturnHandle {
    pub(crate) fn complete(self, server_closed: bool) {
        if self.can_return
            && !server_closed
            && !self.sender.is_closed()
            && let Some(key) = self.pool_key
        {
            insert_h1(
                key,
                PooledH1 {
                    sender: self.sender,
                    conn_task: self.conn_task,
                    tls_meta: self.tls_meta,
                    last_used: Instant::now(),
                },
            );
            return;
        }
        self.conn_task.abort();
    }

    pub(crate) fn abort(self) {
        self.conn_task.abort();
    }
}

struct PoolBucket {
    h2: Option<PooledH2>,
    h1_idle: VecDeque<PooledH1>,
    known_h1_only: bool,
    last_activity: Instant,
    connect_gate: Arc<tokio::sync::Mutex<()>>,
}

impl Default for PoolBucket {
    fn default() -> Self {
        Self {
            h2: None,
            h1_idle: VecDeque::new(),
            known_h1_only: false,
            last_activity: Instant::now(),
            connect_gate: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}

#[derive(Default)]
struct PoolState {
    buckets: HashMap<PoolKey, PoolBucket>,
}

fn global_pool() -> &'static Mutex<PoolState> {
    static POOL: OnceLock<Mutex<PoolState>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(PoolState::default()))
}

fn with_pool<R>(f: impl FnOnce(&mut PoolState) -> R) -> R {
    let mut guard = match global_pool().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    f(&mut guard)
}

fn prune_bucket(bucket: &mut PoolBucket, now: Instant) {
    if let Some(ref h2) = bucket.h2
        && (now.saturating_duration_since(h2.last_used) > IDLE_TTL || h2.sender.is_closed())
    {
        bucket.h2 = None;
    }
    let mut kept = VecDeque::with_capacity(bucket.h1_idle.len());
    while let Some(h1) = bucket.h1_idle.pop_front() {
        let fresh = now.saturating_duration_since(h1.last_used) <= IDLE_TTL;
        if fresh && !h1.sender.is_closed() {
            kept.push_back(h1);
        } else {
            h1.conn_task.abort();
        }
    }
    bucket.h1_idle = kept;
}

fn ensure_capacity(state: &mut PoolState, incoming_key: &PoolKey, now: Instant) {
    if state.buckets.contains_key(incoming_key) || state.buckets.len() < MAX_POOL_KEYS {
        return;
    }
    state.buckets.retain(|_, b| {
        prune_bucket(b, now);
        b.h2.is_some()
            || !b.h1_idle.is_empty()
            || now.saturating_duration_since(b.last_activity) <= IDLE_TTL
    });
    while state.buckets.len() >= MAX_POOL_KEYS {
        let oldest_key = state
            .buckets
            .iter()
            .min_by_key(|(_, b)| b.last_activity)
            .map(|(k, _)| k.clone());
        let Some(k) = oldest_key else {
            break;
        };
        if let Some(mut evicted) = state.buckets.remove(&k) {
            for h1 in evicted.h1_idle.drain(..) {
                h1.conn_task.abort();
            }
        }
    }
}

/// Clears all idle HTTP/1.1 and multiplexed HTTP/2 connections from the process-wide pool.
///
/// Useful between benchmark phases or in tests that switch transport modes against the same host.
pub fn clear_http_connection_pool() {
    with_pool(|state| {
        for (_, mut bucket) in state.buckets.drain() {
            for h1 in bucket.h1_idle.drain(..) {
                h1.conn_task.abort();
            }
        }
    });
}

fn checkout_h2(key: &PoolKey) -> Option<PooledH2> {
    let now = Instant::now();
    with_pool(|state| {
        let bucket = state.buckets.get_mut(key)?;
        prune_bucket(bucket, now);
        let h2 = bucket.h2.as_mut()?;
        h2.last_used = now;
        bucket.last_activity = now;
        Some(h2.clone())
    })
}

fn evict_h2(key: &PoolKey) {
    with_pool(|state| {
        if let Some(bucket) = state.buckets.get_mut(key) {
            bucket.h2 = None;
        }
    });
}

fn checkout_h1(key: &PoolKey) -> Option<PooledH1> {
    let now = Instant::now();
    with_pool(|state| {
        let bucket = state.buckets.get_mut(key)?;
        prune_bucket(bucket, now);
        while let Some(h1) = bucket.h1_idle.pop_back() {
            if !h1.sender.is_closed() {
                bucket.last_activity = now;
                return Some(h1);
            }
            h1.conn_task.abort();
        }
        None
    })
}

fn insert_h2(key: PoolKey, entry: PooledH2) {
    let now = Instant::now();
    with_pool(|state| {
        ensure_capacity(state, &key, now);
        let bucket = state.buckets.entry(key).or_default();
        bucket.h2 = Some(entry);
        bucket.known_h1_only = false;
        bucket.last_activity = now;
    });
}

fn mark_known_h1_only(key: PoolKey) {
    let now = Instant::now();
    with_pool(|state| {
        ensure_capacity(state, &key, now);
        let bucket = state.buckets.entry(key).or_default();
        bucket.known_h1_only = true;
        bucket.last_activity = now;
    });
}

fn insert_h1(key: PoolKey, entry: PooledH1) {
    let now = Instant::now();
    with_pool(|state| {
        ensure_capacity(state, &key, now);
        let bucket = state.buckets.entry(key).or_default();
        prune_bucket(bucket, now);
        while bucket.h1_idle.len() >= MAX_IDLE_H1_PER_KEY {
            if let Some(oldest) = bucket.h1_idle.pop_front() {
                oldest.conn_task.abort();
            }
        }
        bucket.h1_idle.push_back(entry);
        bucket.last_activity = now;
    });
}

fn h2_connect_gate(key: &PoolKey) -> (bool, Arc<tokio::sync::Mutex<()>>) {
    let now = Instant::now();
    with_pool(|state| {
        ensure_capacity(state, key, now);
        let bucket = state.buckets.entry(key.clone()).or_default();
        bucket.last_activity = now;
        (bucket.known_h1_only, Arc::clone(&bucket.connect_gate))
    })
}

pub(crate) enum TransportError {
    InvalidRequest(String),
    DnsFailed(std::io::Error),
    DnsNoAddresses,
    ConnectTimeout,
    ConnectFailed(std::io::Error),
    ProxyConnectTimeout,
    ProxyConnectFailed(String),
    TlsConfig(String),
    InvalidTlsServerName,
    TlsHandshakeTimeout,
    TlsHandshakeFailed(std::io::Error),
    HttpHandshakeFailed(hyper::Error),
    ResponseTimeout,
    HeadersTooLarge,
    Malformed(String),
    Io(std::io::Error),
}

enum PooledAttemptError {
    Stale,
    Fatal(TransportError),
}

pub(crate) struct TransportRequest<'a> {
    pub(crate) url: &'a HttpUrl,
    pub(crate) host: &'a str,
    pub(crate) port: u16,
    pub(crate) host_header: &'a str,
    pub(crate) path: &'a str,
    pub(crate) scheme_is_tls: bool,
    pub(crate) method: &'a str,
    pub(crate) headers: &'a [HeaderPair],
    pub(crate) body: &'a [u8],
    pub(crate) send_content_length_when_empty: bool,
    pub(crate) default_user_agent: Option<&'a str>,
    pub(crate) default_accept_encoding: Option<&'a str>,
    pub(crate) proxy: Option<&'a HttpProxyConfig>,
    pub(crate) pre_resolved_addr: Option<(SocketAddr, Duration)>,
    pub(crate) timeouts: HttpTimeouts,
    pub(crate) mode: TransportMode,
}

impl<'a> TransportRequest<'a> {
    fn to_spec(&self, use_forward_http_proxy: bool) -> HttpRequestSpec<'a> {
        HttpRequestSpec {
            method: self.method,
            url: self.url,
            host_header: self.host_header,
            path: self.path,
            headers: self.headers,
            body: self.body,
            send_content_length_when_empty: self.send_content_length_when_empty,
            default_user_agent: self.default_user_agent,
            default_accept_encoding: self.default_accept_encoding,
            proxy_basic_auth: if use_forward_http_proxy {
                self.proxy.and_then(HttpProxyConfig::basic_auth_secret)
            } else {
                None
            },
            proxy_connection_close: use_forward_http_proxy,
        }
    }
}

pub(crate) fn classify_hyper_head_error(err: hyper::Error) -> TransportError {
    if err.is_parse() {
        let msg = err.to_string();
        if msg.contains("too large") {
            return TransportError::HeadersTooLarge;
        }
        return TransportError::Malformed(msg);
    }
    if err.is_parse_status() || err.is_incomplete_message() || err.is_closed() || err.is_canceled()
    {
        return TransportError::Malformed(err.to_string());
    }
    TransportError::Io(std::io::Error::other(err))
}

fn has_reset_or_eof_source(err: &hyper::Error) -> bool {
    let mut cur: Option<&dyn std::error::Error> = err.source();
    while let Some(src) = cur {
        if let Some(io_err) = src.downcast_ref::<std::io::Error>()
            && matches!(
                io_err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::NotConnected
            )
        {
            return true;
        }
        cur = src.source();
    }
    false
}

fn is_stale_reuse_error(err: &hyper::Error, send_elapsed: Duration) -> bool {
    if err.is_canceled() {
        return true;
    }
    send_elapsed < STALE_RETRY_WINDOW
        && (err.is_incomplete_message() || err.is_closed() || has_reset_or_eof_source(err))
}

fn resp_can_keep_alive(method: &str, status: u16, headers: &http::HeaderMap) -> bool {
    if server_requested_close(headers) {
        return false;
    }
    if method.eq_ignore_ascii_case("HEAD") || matches!(status, 204 | 304) {
        return true;
    }
    if headers.contains_key(http::header::CONTENT_LENGTH) {
        return true;
    }
    headers
        .get_all(http::header::TRANSFER_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.rsplit(',')
                .next()
                .is_some_and(|last| last.trim().eq_ignore_ascii_case("chunked"))
        })
}

struct H1ResponseContext<'a> {
    method: &'a str,
    keep_alive: bool,
    pool_key: Option<PoolKey>,
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    conn_task: tokio::task::JoinHandle<()>,
    tls_meta: TlsMeta,
    timeouts: HttpTimeouts,
    timings: RequestTimings,
}

struct FreshSendContext<'a> {
    method: &'a str,
    http_req: Request<Full<Bytes>>,
    keep_alive: bool,
    pool_key: Option<PoolKey>,
    timeouts: HttpTimeouts,
    tls_meta: TlsMeta,
    partial_timings: RequestTimings,
    setup_start: Instant,
}

fn build_h1_response_stream(
    resp: http::Response<hyper::body::Incoming>,
    ctx: H1ResponseContext<'_>,
) -> HttpResponseStream {
    let status = resp.status().as_u16();
    let can_return = ctx.keep_alive
        && ctx.pool_key.is_some()
        && resp_can_keep_alive(ctx.method, status, resp.headers());
    let h1_handle = H1ReturnHandle {
        pool_key: if can_return { ctx.pool_key } else { None },
        sender: ctx.sender,
        conn_task: ctx.conn_task,
        tls_meta: ctx.tls_meta,
        can_return,
    };
    let mut stream =
        HttpResponseStream::from_hyper(resp, Some(h1_handle), ctx.timeouts, ctx.timings);
    if stream.body_is_end_stream() {
        stream.finish_h1_return();
    }
    stream
}

fn build_h2_response_stream(
    resp: http::Response<hyper::body::Incoming>,
    timeouts: HttpTimeouts,
    timings: RequestTimings,
) -> HttpResponseStream {
    HttpResponseStream::from_hyper(resp, None, timeouts, timings)
}

#[tracing::instrument(name = "allen_http.send_reused_h2", skip_all, fields(host = %key.host))]
async fn send_on_reused_h2(
    key: &PoolKey,
    mut entry: PooledH2,
    http_req: Request<Full<Bytes>>,
    timeouts: HttpTimeouts,
    setup_start: Instant,
) -> Result<HttpResponseStream, PooledAttemptError> {
    let headers_timeout = timeouts.response_headers.get();
    if tokio::time::timeout(headers_timeout, entry.sender.ready())
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        evict_h2(key);
        return Err(PooledAttemptError::Stale);
    }

    let send_start = Instant::now();
    match tokio::time::timeout(headers_timeout, entry.sender.try_send_request(http_req)).await {
        Ok(Ok(resp)) => {
            let hdr_dur = send_start.elapsed();
            let timings = RequestTimings {
                dns: Duration::ZERO,
                tcp_connect: Duration::ZERO,
                proxy_connect: Duration::ZERO,
                tls_handshake: Duration::ZERO,
                response_headers: hdr_dur,
                total_setup: setup_start.elapsed(),
                reused_connection: true,
                http_version: HttpVersion::Http2,
                tls_version: entry.tls_meta.version,
                tls_kx_group: entry.tls_meta.kx_group,
                tls_cipher_suite: entry.tls_meta.cipher_suite,
            };
            Ok(build_h2_response_stream(resp, timeouts, timings))
        }
        Ok(Err(try_err)) => {
            let send_elapsed = send_start.elapsed();
            if entry.sender.is_closed() || is_stale_reuse_error(try_err.error(), send_elapsed) {
                evict_h2(key);
            }
            if is_stale_reuse_error(try_err.error(), send_elapsed) {
                Err(PooledAttemptError::Stale)
            } else {
                Err(PooledAttemptError::Fatal(classify_hyper_head_error(
                    try_err.into_error(),
                )))
            }
        }
        Err(_) => Err(PooledAttemptError::Fatal(TransportError::ResponseTimeout)),
    }
}

#[tracing::instrument(name = "allen_http.send_reused_h1", skip_all, fields(host = %key.host, method))]
async fn send_on_reused_h1(
    key: &PoolKey,
    mut entry: PooledH1,
    method: &str,
    http_req: Request<Full<Bytes>>,
    timeouts: HttpTimeouts,
    setup_start: Instant,
) -> Result<HttpResponseStream, PooledAttemptError> {
    let headers_timeout = timeouts.response_headers.get();
    if tokio::time::timeout(headers_timeout, entry.sender.ready())
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        entry.conn_task.abort();
        return Err(PooledAttemptError::Stale);
    }

    let send_start = Instant::now();
    match tokio::time::timeout(headers_timeout, entry.sender.try_send_request(http_req)).await {
        Ok(Ok(resp)) => {
            let hdr_dur = send_start.elapsed();
            let timings = RequestTimings {
                dns: Duration::ZERO,
                tcp_connect: Duration::ZERO,
                proxy_connect: Duration::ZERO,
                tls_handshake: Duration::ZERO,
                response_headers: hdr_dur,
                total_setup: setup_start.elapsed(),
                reused_connection: true,
                http_version: HttpVersion::Http11,
                tls_version: entry.tls_meta.version.clone(),
                tls_kx_group: entry.tls_meta.kx_group.clone(),
                tls_cipher_suite: entry.tls_meta.cipher_suite.clone(),
            };
            Ok(build_h1_response_stream(
                resp,
                H1ResponseContext {
                    method,
                    keep_alive: true,
                    pool_key: Some(key.clone()),
                    sender: entry.sender,
                    conn_task: entry.conn_task,
                    tls_meta: entry.tls_meta,
                    timeouts,
                    timings,
                },
            ))
        }
        Ok(Err(try_err)) => {
            let send_elapsed = send_start.elapsed();
            entry.conn_task.abort();
            if is_stale_reuse_error(try_err.error(), send_elapsed) {
                Err(PooledAttemptError::Stale)
            } else {
                Err(PooledAttemptError::Fatal(classify_hyper_head_error(
                    try_err.into_error(),
                )))
            }
        }
        Err(_) => {
            entry.conn_task.abort();
            Err(PooledAttemptError::Fatal(TransportError::ResponseTimeout))
        }
    }
}

#[tracing::instrument(name = "allen_http.pool_checkout", skip_all, fields(host = req.host, h2 = key.http2_enabled))]
async fn try_checkout_and_send(
    key: &PoolKey,
    req: &TransportRequest<'_>,
    spec: &HttpRequestSpec<'_>,
    setup_start: Instant,
) -> Result<Option<HttpResponseStream>, TransportError> {
    if key.http2_enabled
        && let Some(h2) = checkout_h2(key)
    {
        let h2_req =
            build_http_request(spec, true, true).map_err(TransportError::InvalidRequest)?;
        match send_on_reused_h2(key, h2, h2_req, req.timeouts, setup_start).await {
            Ok(stream) => return Ok(Some(stream)),
            Err(PooledAttemptError::Stale) => {}
            Err(PooledAttemptError::Fatal(e)) => return Err(e),
        }
    }

    for _ in 0..MAX_STALE_RETRY_ATTEMPTS {
        let Some(h1) = checkout_h1(key) else {
            break;
        };
        let h1_req =
            build_http_request(spec, false, true).map_err(TransportError::InvalidRequest)?;
        match send_on_reused_h1(key, h1, req.method, h1_req, req.timeouts, setup_start).await {
            Ok(stream) => return Ok(Some(stream)),
            Err(PooledAttemptError::Stale) => continue,
            Err(PooledAttemptError::Fatal(e)) => return Err(e),
        }
    }

    Ok(None)
}

#[tracing::instrument(name = "allen_http.send_fresh_h1", skip_all, fields(method = ctx.method, keep_alive = ctx.keep_alive))]
async fn send_fresh_h1<I>(
    io: I,
    ctx: FreshSendContext<'_>,
) -> Result<HttpResponseStream, TransportError>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_headers(64)
        .max_header_size(64 * 1024)
        .max_buf_size(64 * 1024)
        .handshake(TokioIo::new(io))
        .await
        .map_err(TransportError::HttpHandshakeFailed)?;

    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let send_start = Instant::now();
    let resp = match tokio::time::timeout(
        ctx.timeouts.response_headers.get(),
        sender.send_request(ctx.http_req),
    )
    .await
    {
        Ok(Ok(resp)) => resp,
        Ok(Err(err)) => {
            conn_task.abort();
            return Err(classify_hyper_head_error(err));
        }
        Err(_) => {
            conn_task.abort();
            return Err(TransportError::ResponseTimeout);
        }
    };

    let timings = RequestTimings {
        response_headers: send_start.elapsed(),
        total_setup: ctx.setup_start.elapsed(),
        reused_connection: false,
        http_version: HttpVersion::Http11,
        tls_version: ctx.tls_meta.version.clone(),
        tls_kx_group: ctx.tls_meta.kx_group.clone(),
        tls_cipher_suite: ctx.tls_meta.cipher_suite.clone(),
        ..ctx.partial_timings
    };
    Ok(build_h1_response_stream(
        resp,
        H1ResponseContext {
            method: ctx.method,
            keep_alive: ctx.keep_alive,
            pool_key: ctx.pool_key,
            sender,
            conn_task,
            tls_meta: ctx.tls_meta,
            timeouts: ctx.timeouts,
            timings,
        },
    ))
}

#[tracing::instrument(name = "allen_http.send_fresh_h2", skip_all, fields(method = ctx.method))]
async fn send_fresh_h2<I>(
    io: I,
    ctx: FreshSendContext<'_>,
    gate_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
) -> Result<HttpResponseStream, TransportError>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .adaptive_window(true)
        .max_header_list_size(64 * 1024)
        .keep_alive_interval(Some(H2_KEEPALIVE_INTERVAL))
        .keep_alive_timeout(H2_KEEPALIVE_TIMEOUT)
        .keep_alive_while_idle(true);

    let (mut sender, conn) = builder
        .handshake(TokioIo::new(io))
        .await
        .map_err(TransportError::HttpHandshakeFailed)?;

    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    if let Err(err) = sender.ready().await {
        conn_task.abort();
        return Err(classify_hyper_head_error(err));
    }

    if let Some(key) = ctx.pool_key.clone() {
        insert_h2(
            key,
            PooledH2 {
                sender: sender.clone(),
                tls_meta: ctx.tls_meta.clone(),
                last_used: Instant::now(),
            },
        );
    }
    // Release any connection coalescing lock so waiting callers can multiplex concurrently.
    drop(gate_guard);

    let send_start = Instant::now();
    let resp = match tokio::time::timeout(
        ctx.timeouts.response_headers.get(),
        sender.try_send_request(ctx.http_req),
    )
    .await
    {
        Ok(Ok(resp)) => resp,
        Ok(Err(try_err)) => {
            if sender.is_closed()
                && let Some(ref key) = ctx.pool_key
            {
                evict_h2(key);
            }
            return Err(classify_hyper_head_error(try_err.into_error()));
        }
        Err(_) => return Err(TransportError::ResponseTimeout),
    };

    let timings = RequestTimings {
        response_headers: send_start.elapsed(),
        total_setup: ctx.setup_start.elapsed(),
        reused_connection: false,
        http_version: HttpVersion::Http2,
        tls_version: ctx.tls_meta.version,
        tls_kx_group: ctx.tls_meta.kx_group,
        tls_cipher_suite: ctx.tls_meta.cipher_suite,
        ..ctx.partial_timings
    };
    Ok(build_h2_response_stream(resp, ctx.timeouts, timings))
}

#[tracing::instrument(name = "allen_http.tcp_connect", skip_all, fields(addr_count = addrs.len()))]
async fn connect_tcp_addrs(
    addrs: &[SocketAddr],
    connect_timeout: Duration,
) -> Result<(TcpStream, Duration), TransportError> {
    let deadline = tokio::time::Instant::now() + connect_timeout;
    let tcp_start = Instant::now();
    let mut last_err: Option<std::io::Error> = None;

    for addr in addrs {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::ConnectTimeout);
        }
        match tokio::time::timeout(remaining, TcpStream::connect(*addr)).await {
            Ok(Ok(stream)) => return Ok((stream, tcp_start.elapsed())),
            Ok(Err(err)) => last_err = Some(err),
            Err(_) => return Err(TransportError::ConnectTimeout),
        }
    }

    match last_err {
        Some(err) => Err(TransportError::ConnectFailed(err)),
        None => Err(TransportError::DnsNoAddresses),
    }
}

#[tracing::instrument(
    name = "allen_http.dial_and_send",
    skip_all,
    fields(host = req.host, port = req.port, tls = req.scheme_is_tls, http2 = enable_http2, proxied = req.proxy.is_some())
)]
async fn dial_and_send(
    req: &TransportRequest<'_>,
    spec: &HttpRequestSpec<'_>,
    pool_key: Option<PoolKey>,
    keep_alive: bool,
    enable_http2: bool,
    setup_start: Instant,
    gate_guard: Option<tokio::sync::OwnedMutexGuard<()>>,
) -> Result<HttpResponseStream, TransportError> {
    let connect_timeout = req.timeouts.connect.get();
    let (addrs, dns_dur) = if let Some(p) = req.proxy {
        let dns_start = Instant::now();
        let resolved: Vec<SocketAddr> = tokio::time::timeout(
            connect_timeout,
            tokio::net::lookup_host((p.host(), p.port())),
        )
        .await
        .map_err(|_| TransportError::ConnectTimeout)?
        .map_err(TransportError::DnsFailed)?
        .collect();
        if resolved.is_empty() {
            return Err(TransportError::DnsNoAddresses);
        }
        (resolved, dns_start.elapsed())
    } else if let Some((pinned, d)) = req.pre_resolved_addr {
        (vec![pinned], d)
    } else {
        let dns_start = Instant::now();
        let resolved: Vec<SocketAddr> = tokio::time::timeout(
            connect_timeout,
            tokio::net::lookup_host((req.host, req.port)),
        )
        .await
        .map_err(|_| TransportError::ConnectTimeout)?
        .map_err(TransportError::DnsFailed)?
        .collect();
        if resolved.is_empty() {
            return Err(TransportError::DnsNoAddresses);
        }
        (resolved, dns_start.elapsed())
    };

    let (mut tcp, tcp_dur) = connect_tcp_addrs(&addrs, connect_timeout).await?;

    let mut proxy_dur = Duration::ZERO;
    if req.scheme_is_tls
        && let Some(proxy) = req.proxy
    {
        let proxy_start = Instant::now();
        connect_proxy_tunnel(&mut tcp, req.host_header, proxy, connect_timeout).await?;
        proxy_dur = proxy_start.elapsed();
    }

    if req.scheme_is_tls {
        let tls_cfg = build_tls_client_config(enable_http2).map_err(TransportError::TlsConfig)?;
        let connector = tokio_rustls::TlsConnector::from(tls_cfg);
        let server_name = rustls_pki_types::ServerName::try_from(req.host.to_owned())
            .map_err(|_| TransportError::InvalidTlsServerName)?;
        let tls_start = Instant::now();
        let tls = tracing::Instrument::instrument(
            tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp)),
            tracing::info_span!(
                "allen_http.tls_handshake",
                host = req.host,
                http2 = enable_http2
            ),
        )
        .await
        .map_err(|_| TransportError::TlsHandshakeTimeout)?
        .map_err(TransportError::TlsHandshakeFailed)?;
        let tls_dur = tls_start.elapsed();
        let (tls_meta, negotiated_h2) = extract_tls_meta(&tls);
        let partial_timings = RequestTimings {
            dns: dns_dur,
            tcp_connect: tcp_dur,
            proxy_connect: proxy_dur,
            tls_handshake: tls_dur,
            ..RequestTimings::default()
        };

        if negotiated_h2 {
            let http_req =
                build_http_request(spec, true, true).map_err(TransportError::InvalidRequest)?;
            send_fresh_h2(
                tls,
                FreshSendContext {
                    method: req.method,
                    http_req,
                    keep_alive: true,
                    pool_key,
                    timeouts: req.timeouts,
                    tls_meta,
                    partial_timings,
                    setup_start,
                },
                gate_guard,
            )
            .await
        } else {
            if enable_http2 && let Some(ref key) = pool_key {
                mark_known_h1_only(key.clone());
            }
            drop(gate_guard);
            let http_req = build_http_request(spec, false, keep_alive)
                .map_err(TransportError::InvalidRequest)?;
            send_fresh_h1(
                tls,
                FreshSendContext {
                    method: req.method,
                    http_req,
                    keep_alive,
                    pool_key,
                    timeouts: req.timeouts,
                    tls_meta,
                    partial_timings,
                    setup_start,
                },
            )
            .await
        }
    } else {
        drop(gate_guard);
        let http_req =
            build_http_request(spec, false, keep_alive).map_err(TransportError::InvalidRequest)?;
        let partial_timings = RequestTimings {
            dns: dns_dur,
            tcp_connect: tcp_dur,
            proxy_connect: proxy_dur,
            ..RequestTimings::default()
        };
        send_fresh_h1(
            tcp,
            FreshSendContext {
                method: req.method,
                http_req,
                keep_alive,
                pool_key,
                timeouts: req.timeouts,
                tls_meta: TlsMeta::default(),
                partial_timings,
                setup_start,
            },
        )
        .await
    }
}

#[tracing::instrument(
    name = "allen_http.execute",
    skip_all,
    fields(method = req.method, host = req.host, port = req.port, mode = ?req.mode, tls = req.scheme_is_tls)
)]
pub(crate) async fn execute_http_request(
    req: TransportRequest<'_>,
) -> Result<HttpResponseStream, TransportError> {
    let setup_start = Instant::now();
    let use_forward_http_proxy = req.proxy.is_some() && !req.scheme_is_tls;
    let spec = req.to_spec(use_forward_http_proxy);
    let keep_alive = !use_forward_http_proxy && req.mode != TransportMode::ColdHttp1;
    let enable_http2 = keep_alive && req.mode == TransportMode::PooledHttp2 && req.scheme_is_tls;

    // Validate method, URI, and headers before opening sockets or consulting the pool.
    let _ = build_http_request(&spec, enable_http2, keep_alive)
        .map_err(TransportError::InvalidRequest)?;

    let pool_key = if keep_alive {
        Some(PoolKey::new(
            req.scheme_is_tls,
            req.host,
            req.port,
            req.pre_resolved_addr.map(|(addr, _)| addr),
            req.proxy,
            enable_http2,
        ))
    } else {
        None
    };

    if let Some(ref key) = pool_key
        && let Some(stream) = try_checkout_and_send(key, &req, &spec, setup_start).await?
    {
        return Ok(stream);
    }

    let mut gate_guard = None;
    if let Some(ref key) = pool_key
        && key.http2_enabled
    {
        let (known_h1_only, gate) = h2_connect_gate(key);
        if !known_h1_only {
            let guard = tokio::time::timeout(req.timeouts.connect.get(), gate.lock_owned())
                .await
                .map_err(|_| TransportError::ConnectTimeout)?;
            if let Some(h2) = checkout_h2(key) {
                drop(guard);
                let h2_req = build_http_request(&spec, true, true)
                    .map_err(TransportError::InvalidRequest)?;
                match send_on_reused_h2(key, h2, h2_req, req.timeouts, setup_start).await {
                    Ok(stream) => return Ok(stream),
                    Err(PooledAttemptError::Stale) => {}
                    Err(PooledAttemptError::Fatal(e)) => return Err(e),
                }
            } else if h2_connect_gate(key).0 {
                drop(guard);
                if let Some(stream) = try_checkout_and_send(key, &req, &spec, setup_start).await? {
                    return Ok(stream);
                }
            } else {
                gate_guard = Some(guard);
            }
        }
    }

    dial_and_send(
        &req,
        &spec,
        pool_key,
        keep_alive,
        enable_http2,
        setup_start,
        gate_guard,
    )
    .await
}
