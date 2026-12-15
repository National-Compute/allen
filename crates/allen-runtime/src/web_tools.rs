//! SSRF-hardened native Rust web tools implementing [`crate::tools::Tool`].
//!
//! [`WebFetchTool`] (`web_fetch`) and [`WebSearchTool`] (`web_search`) implement
//! SSRF-hardened web retrieval on top of [`allen_http::safe_http_request`] and
//! [`CredentialProvider`]. Both tools declare [`EffectClass::NetworkRead`], execute with
//! [`ExecutionMode::Parallel`], verify their [`PolicyGate`] permit before making any network
//! request, honor cooperative cancellation via `tokio::sync::watch::Receiver<bool>`, block
//! private, loopback, link-local, and metadata IP ranges under the default [`SafeHttpConfig`],
//! and bound returned output to `32_768` UTF-8 bytes.
//!
//! # Key Types
//!
//! - [`WebFetchTool`]: Fetches a public `http://` or `https://` URL, strips `<script>`,
//!   `<style>`, and HTML markup via [`html_to_readable_text`] for HTML responses, and returns
//!   bounded plain text or JSON.
//! - [`WebSearchTool`]: Queries Parallel, Exa, or a custom JSON search endpoint configured via
//!   [`WebSearchConfig`], [`WebSearchBackend`], [`WebSearchOptions`], [`WebSearchProvider`],
//!   and [`CustomHeaderAuth`], formatting ranked titles, URLs, and snippets.
//! - [`html_to_readable_text`]: Standalone HTML-to-text extractor used by [`WebFetchTool`].

#![forbid(unsafe_code)]

use crate::tools::{ExecutionMode, Tool, ToolDescribeError, ToolOutput};
use allen_http::{HttpMethod, SafeHttpConfig, safe_http_request};
use allen_model::provider::{CredentialProvider, HeaderError, HeaderPair, HttpUrl, SecretString};
use allen_policy::policy::{
    ActionDescriptor, EffectClass, Permit, PolicyError, PolicyGate, ToolIdentity,
};
use allen_types::tool::ToolDeclaration;
use futures_util::future::BoxFuture;
use serde_json::{Value, json};
use std::fmt;
use std::sync::Arc;

const DEFAULT_MAX_OUTPUT_CHARS: usize = 32_768;

/// Extracts readable plain text from an HTML document for model consumption.
///
/// Removes `<script>`, `<style>`, and HTML comment blocks, turns block-level closing tags
/// (`<br>`, `</p>`, `</div>`, `</li>`, `</h*>`, `</tr>`) into line breaks, collapses other
/// tags and runs of whitespace, and decodes common HTML entities (`&amp;`, `&lt;`, `&gt;`,
/// `&quot;`, `&apos;`, `&#39;`, `&#x27;`, `&nbsp;`).
///
/// # Examples
///
/// ```rust
/// use allen_runtime::web_tools::html_to_readable_text;
///
/// let html = "<style>body{}</style><p>Hello &amp; <b>world</b></p><script>x()</script>";
/// assert_eq!(html_to_readable_text(html), "Hello & world");
/// ```
#[must_use]
pub fn html_to_readable_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len().min(DEFAULT_MAX_OUTPUT_CHARS));
    let bytes = html.as_bytes();
    let mut i = 0usize;
    let mut last_was_space = true;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            let tail = &html[i..];
            if starts_with_ignore_ascii_case(tail, "<script") {
                if let Some(end) = find_ignore_ascii_case(tail, "</script>") {
                    i += end + "</script>".len();
                    continue;
                }
                break;
            }
            if starts_with_ignore_ascii_case(tail, "<style") {
                if let Some(end) = find_ignore_ascii_case(tail, "</style>") {
                    i += end + "</style>".len();
                    continue;
                }
                break;
            }
            if starts_with_ignore_ascii_case(tail, "<!--") {
                if let Some(end) = tail.find("-->") {
                    i += end + 3;
                    continue;
                }
                break;
            }
            let is_block_break = starts_with_ignore_ascii_case(tail, "<br")
                || starts_with_ignore_ascii_case(tail, "</p")
                || starts_with_ignore_ascii_case(tail, "</div")
                || starts_with_ignore_ascii_case(tail, "</li")
                || starts_with_ignore_ascii_case(tail, "</h")
                || starts_with_ignore_ascii_case(tail, "</tr");
            if let Some(close) = tail.find('>') {
                i += close + 1;
                if is_block_break && !out.ends_with('\n') {
                    out.push('\n');
                    last_was_space = true;
                } else if !last_was_space {
                    out.push(' ');
                    last_was_space = true;
                }
                continue;
            }
        }

        let Some(ch) = html[i..].chars().next() else {
            break;
        };
        if ch == '&' {
            let rest = &html[i..];
            let decoded = if let Some(semi) = rest.find(';').filter(|&p| p <= 10) {
                match &rest[1..semi] {
                    "amp" => Some(('&', semi + 1)),
                    "lt" => Some(('<', semi + 1)),
                    "gt" => Some(('>', semi + 1)),
                    "quot" => Some(('"', semi + 1)),
                    "apos" | "#39" | "#x27" => Some(('\'', semi + 1)),
                    "nbsp" => Some((' ', semi + 1)),
                    _ => None,
                }
            } else {
                None
            };
            if let Some((c, len)) = decoded {
                if c.is_whitespace() {
                    if !last_was_space {
                        out.push(' ');
                        last_was_space = true;
                    }
                } else {
                    out.push(c);
                    last_was_space = false;
                }
                i += len;
                continue;
            }
        }

        if ch == '\n' || ch == '\r' {
            if !out.ends_with('\n') && !out.is_empty() {
                out.push('\n');
            }
            last_was_space = true;
        } else if ch.is_whitespace() {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            out.push(ch);
            last_was_space = false;
        }
        i += ch.len_utf8();
    }

    out.trim().to_owned()
}

fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|b| b.eq_ignore_ascii_case(prefix.as_bytes()))
}

fn find_ignore_ascii_case(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    h.windows(n.len()).position(|w| w.eq_ignore_ascii_case(n))
}

fn truncate_utf8(input: &str, max_bytes: usize) -> (String, bool) {
    let (prefix, truncated) = allen_types::text::truncate_utf8_prefix(input, max_bytes);
    if !truncated {
        return (prefix.to_owned(), false);
    }
    (format!("{prefix}…\n[truncated]"), true)
}

/// SSRF-hardened `web_fetch` [`Tool`] that retrieves a public HTTP/HTTPS URL and returns
/// bounded plain text or JSON.
///
/// Validates `url` through [`HttpUrl::try_new`] during [`Tool::describe`], enforces the
/// caller's [`PolicyGate`] permit before issuing the GET request via
/// [`allen_http::safe_http_request`], converts HTML responses with
/// [`html_to_readable_text`], and caps returned body text at `max_bytes` (clamped to `32_768`
/// UTF-8 bytes).
///
/// # Examples
///
/// ```rust
/// use allen_http::SafeHttpConfig;
/// use allen_policy::policy::EffectClass;
/// use allen_runtime::web_tools::WebFetchTool;
/// use allen_runtime::tools::{ExecutionMode, Tool};
/// use serde_json::json;
///
/// let tool = WebFetchTool::new(SafeHttpConfig::default());
/// assert_eq!(tool.declaration().name, "web_fetch");
/// assert_eq!(tool.effect_class(), EffectClass::NetworkRead);
/// assert_eq!(tool.mode(), ExecutionMode::Parallel);
///
/// let action = tool
///     .describe(&json!({ "url": "https://example.com/docs" }))
///     .unwrap();
/// assert_eq!(action.targets(), &["https://example.com/docs"]);
/// ```
pub struct WebFetchTool {
    decl: ToolDeclaration,
    id: ToolIdentity,
    config: SafeHttpConfig,
    max_output_bytes: usize,
}

impl Default for WebFetchTool {
    fn default() -> Self {
        Self::new(SafeHttpConfig::default())
    }
}

impl WebFetchTool {
    /// Creates a [`WebFetchTool`] enforcing `config` on every outbound HTTP request and
    /// capping extracted output at `32_768` bytes.
    #[must_use]
    pub fn new(config: SafeHttpConfig) -> Self {
        let decl = ToolDeclaration {
            name: "web_fetch".to_owned(),
            description: "Fetch a public HTTP/HTTPS URL and return readable text or JSON content. Blocks private, loopback, link-local, and metadata addresses.".to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Public http:// or https:// URL to fetch"
                    },
                    "max_bytes": {
                        "type": "integer",
                        "description": "Optional maximum characters to return (capped at 32768)"
                    }
                },
                "required": ["url"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let id = ToolIdentity {
            name: decl.name.clone(),
            implementation_id: "allen-runtime::web_fetch".to_owned(),
            schema_sha256: decl.schema_sha256(),
        };
        Self {
            decl,
            id,
            config,
            max_output_bytes: DEFAULT_MAX_OUTPUT_CHARS,
        }
    }
}

impl Tool for WebFetchTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.id
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::NetworkRead
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Parallel
    }

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let url_str = arguments
            .get("url")
            .and_then(Value::as_str)
            .ok_or(ToolDescribeError::MissingArgument("url"))?;
        let url = HttpUrl::try_new(url_str).map_err(|err| ToolDescribeError::InvalidArgument {
            name: "url",
            reason: err.to_string(),
        })?;
        let targets = vec![url.as_str().to_owned()];
        Ok(ActionDescriptor::new(
            self.id.clone(),
            EffectClass::NetworkRead,
            targets,
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let config = self.config;
        let max_output_bytes = self.max_output_bytes;
        let action_res = self.describe(&arguments);
        Box::pin(tracing::Instrument::instrument(
            async move {
                let action = match action_res {
                    Ok(a) => a,
                    Err(e) => return ToolOutput::err(e.to_string()),
                };
                let url = match HttpUrl::try_new(action.targets()[0].as_str()) {
                    Ok(u) => u,
                    Err(err) => return ToolOutput::err(format!("web_fetch invalid URL: {err}")),
                };
                if let Err(err) = gate.verify_permit(&permit, &action) {
                    return ToolOutput::err(format!("policy denied web_fetch: {err}"));
                }
                let mut cancel = cancel;
                if *cancel.borrow() {
                    return ToolOutput::err("web_fetch cancelled");
                }
                let cap = arguments
                    .get("max_bytes")
                    .and_then(Value::as_u64)
                    .map_or(max_output_bytes, |v| (v as usize).min(max_output_bytes));
                let accept = match HeaderPair::try_new(
                    "Accept",
                    "text/markdown, text/plain, text/html, application/json;q=0.9",
                ) {
                    Ok(h) => h,
                    Err(err) => {
                        return ToolOutput::err(format!("web_fetch invalid Accept header: {err}"));
                    }
                };
                let headers = vec![accept];
                let req_res = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel) => {
                        return ToolOutput::err("web_fetch cancelled");
                    }
                    res = safe_http_request(&url, HttpMethod::Get, &headers, &[], config) => res,
                };
                let resp = match req_res {
                    Ok(r) => r,
                    Err(err) => return ToolOutput::err(format!("web_fetch failed: {err}")),
                };
                if resp.status >= 400 {
                    return ToolOutput::err(format!(
                        "web_fetch returned HTTP {} for {}",
                        resp.status, resp.final_url
                    ));
                }
                let content_type = resp
                    .header("content-type")
                    .unwrap_or("text/plain")
                    .to_ascii_lowercase();
                let raw_text = String::from_utf8_lossy(&resp.body);
                let body_text = if content_type.contains("html") {
                    html_to_readable_text(&raw_text)
                } else {
                    raw_text.into_owned()
                };
                let header = format!(
                    "URL: {}\nStatus: {}\nContent-Type: {}\n\n",
                    resp.final_url, resp.status, content_type
                );
                let (snippet, truncated) = truncate_utf8(&body_text, cap);
                ToolOutput::ok(format!("{header}{snippet}"), truncated)
            },
            tracing::info_span!("allen_runtime.web_fetch", max_output_bytes),
        ))
    }
}

const PARALLEL_DEFAULT_ENDPOINT: &str = "https://api.parallel.ai/v1/search";
const EXA_DEFAULT_ENDPOINT: &str = "https://api.exa.ai/search";

/// Validated custom HTTP authentication header for [`WebSearchBackend::Custom`].
///
/// Validates `(header_name, "{prefix}{api_key}")` through [`HeaderPair::try_new`] at
/// construction time so CRLF and NUL header injection fail immediately, and delegates
/// [`fmt::Debug`] for `api_key` to [`SecretString`] so the secret value is never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct CustomHeaderAuth {
    header_name: String,
    prefix: String,
    api_key: SecretString,
}

impl CustomHeaderAuth {
    /// Constructs a validated custom auth header combining `header_name` with
    /// `"{prefix}{api_key}"`.
    ///
    /// # Errors
    ///
    /// Returns [`HeaderError`] if `header_name` or the formatted header value contains
    /// invalid header characters (such as CR, LF, or NUL) or an empty header name.
    pub fn try_new(
        header_name: impl Into<String>,
        prefix: impl Into<String>,
        api_key: SecretString,
    ) -> Result<Self, HeaderError> {
        let header_name = header_name.into();
        let prefix = prefix.into();
        let combined = format!("{prefix}{}", api_key.expose_secret());
        let _ = HeaderPair::try_new(header_name.as_str(), combined)?;
        Ok(Self {
            header_name,
            prefix,
            api_key,
        })
    }

    /// Constructs a [`CustomHeaderAuth`] targeting the `"x-api-key"` header with an empty
    /// prefix.
    ///
    /// # Errors
    ///
    /// Returns [`HeaderError`] if `api_key` cannot form a valid HTTP header value.
    pub fn x_api_key(api_key: SecretString) -> Result<Self, HeaderError> {
        Self::try_new("x-api-key", "", api_key)
    }

    /// Returns the validated HTTP header name (for example `"Authorization"` or `"x-api-key"`).
    #[must_use]
    pub fn header_name(&self) -> &str {
        &self.header_name
    }

    /// Returns the static prefix prepended to [`Self::api_key`] (for example `"Bearer "`).
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// Returns the secret API key wrapped in [`SecretString`].
    #[must_use]
    pub fn api_key(&self) -> &SecretString {
        &self.api_key
    }

    /// Formats this credential as a validated [`HeaderPair`] ready for HTTP dispatch.
    ///
    /// # Errors
    ///
    /// Returns [`HeaderError`] if the header name or formatted value fails validation.
    pub fn to_header_pair(&self) -> Result<HeaderPair, HeaderError> {
        HeaderPair::try_new(
            self.header_name.as_str(),
            format!("{}{}", self.prefix, self.api_key.expose_secret()),
        )
    }
}

impl fmt::Debug for CustomHeaderAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomHeaderAuth")
            .field("header_name", &self.header_name)
            .field("prefix", &self.prefix)
            .field("api_key", &self.api_key)
            .finish()
    }
}

/// Built-in web search provider checked first under [`WebSearchBackend::Auto`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum WebSearchProvider {
    /// Parallel Search API (`https://api.parallel.ai/v1/search`), the default provider.
    #[default]
    Parallel,
    /// Exa Search API (`https://api.exa.ai/search`).
    Exa,
}

/// Provider-specific query and excerpt tuning for [`WebSearchTool`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSearchOptions {
    /// First built-in provider tried by [`WebSearchBackend::Auto`] when no custom search URL
    /// is configured. Defaults to [`WebSearchProvider::Parallel`].
    pub preferred_provider: WebSearchProvider,
    /// Mode string forwarded to Parallel's `mode` field (blank values fall back to `"fast"`).
    /// Defaults to `"fast"`.
    pub parallel_mode: String,
    /// Maximum characters requested per Parallel excerpt, clamped to `200..=12_000`.
    /// Defaults to `1200`.
    pub parallel_max_chars: u64,
    /// Search type forwarded to Exa's `type` field when non-empty. Defaults to `"auto"`.
    pub exa_type: String,
    /// Content extraction mode for Exa: `"text"` requests full text, and any other value
    /// requests `"highlights"`. Defaults to `"highlights"`.
    pub exa_content_mode: String,
    /// Maximum characters requested per Exa result, clamped to `200..=12_000`.
    /// Defaults to `1200`.
    pub exa_max_chars: u64,
    /// Optional freshness bound forwarded to Exa's `maxAgeHours` field when `Some`.
    pub exa_max_age_hours: Option<i64>,
}

impl Default for WebSearchOptions {
    fn default() -> Self {
        Self {
            preferred_provider: WebSearchProvider::Parallel,
            parallel_mode: "fast".to_owned(),
            parallel_max_chars: 1200,
            exa_type: "auto".to_owned(),
            exa_content_mode: "highlights".to_owned(),
            exa_max_chars: 1200,
            exa_max_age_hours: None,
        }
    }
}

/// Search backend selection for [`WebSearchTool`], encoding valid provider, endpoint, and
/// authentication combinations directly in the type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebSearchBackend {
    /// Resolves the backend in order: `ALLEN_WEB_SEARCH_URL` (only when `read_env` is `true`),
    /// then [`WebSearchOptions::preferred_provider`] (`Parallel` or `Exa`), then the remaining
    /// built-in provider.
    Auto {
        /// Whether environment variables (`ALLEN_WEB_SEARCH_URL`, `ALLEN_WEB_SEARCH_API_KEY`,
        /// `PARALLEL_API_KEY`, `EXA_API_KEY`) are consulted as fallbacks after
        /// [`CredentialProvider`].
        read_env: bool,
    },
    /// Always calls the Parallel Search API using the `"parallel"` credential from
    /// [`CredentialProvider`].
    Parallel {
        /// Optional endpoint URL replacing the default `https://api.parallel.ai/v1/search`.
        endpoint_override: Option<HttpUrl>,
    },
    /// Always calls the Exa Search API using the `"exa"` credential from
    /// [`CredentialProvider`].
    Exa {
        /// Optional endpoint URL replacing the default `https://api.exa.ai/search`.
        endpoint_override: Option<HttpUrl>,
    },
    /// Calls a custom JSON search endpoint accepting `{"query", "numResults"}` and returning
    /// `{"results": [...]}` or `{"items": [...]}`.
    Custom {
        /// Target HTTP/HTTPS endpoint for POST search requests.
        endpoint: HttpUrl,
        /// Optional explicit authentication header; when `None`, falls back to the
        /// `"web_search"` entry in [`CredentialProvider`].
        auth: Option<CustomHeaderAuth>,
    },
}

impl Default for WebSearchBackend {
    fn default() -> Self {
        Self::Auto { read_env: true }
    }
}

/// Configuration for [`WebSearchTool`] combining backend selection, SSRF-hardened HTTP
/// settings, and provider tuning.
///
/// # Examples
///
/// ```rust
/// use allen_http::SafeHttpConfig;
/// use allen_model::provider::{HttpUrl, SecretString};
/// use allen_runtime::web_tools::{
///     CustomHeaderAuth, WebSearchBackend, WebSearchConfig, WebSearchOptions, WebSearchProvider,
/// };
///
/// let endpoint = HttpUrl::try_new("https://search.example.com/v1/query").unwrap();
/// let auth = CustomHeaderAuth::try_new(
///     "Authorization",
///     "Bearer ",
///     SecretString::try_new("test-token").unwrap(),
/// )
/// .unwrap();
///
/// let config = WebSearchConfig::new(WebSearchBackend::Custom {
///     endpoint,
///     auth: Some(auth),
/// })
/// .with_http(SafeHttpConfig::default())
/// .with_options(WebSearchOptions {
///     preferred_provider: WebSearchProvider::Exa,
///     ..WebSearchOptions::default()
/// });
///
/// assert_eq!(config.options.preferred_provider, WebSearchProvider::Exa);
/// ```
#[derive(Clone, Debug, Default)]
pub struct WebSearchConfig {
    /// Selected search backend and endpoint/auth rules.
    pub backend: WebSearchBackend,
    /// Outbound HTTP egress, timeout, redirect, and body-size limits.
    pub http: SafeHttpConfig,
    /// Per-provider query formatting and excerpt size options.
    pub options: WebSearchOptions,
}

impl WebSearchConfig {
    /// Creates a [`WebSearchConfig`] for `backend` with default [`SafeHttpConfig`] and
    /// [`WebSearchOptions`].
    #[must_use]
    pub fn new(backend: WebSearchBackend) -> Self {
        Self {
            backend,
            http: SafeHttpConfig::default(),
            options: WebSearchOptions::default(),
        }
    }

    /// Replaces [`Self::http`] with a custom [`SafeHttpConfig`].
    #[must_use]
    pub fn with_http(mut self, http: SafeHttpConfig) -> Self {
        self.http = http;
        self
    }

    /// Replaces [`Self::options`] with custom [`WebSearchOptions`].
    #[must_use]
    pub fn with_options(mut self, options: WebSearchOptions) -> Self {
        self.options = options;
        self
    }
}

#[derive(Clone, Debug)]
enum ResolvedSearchBackend {
    Custom {
        endpoint: HttpUrl,
        auth: Option<CustomHeaderAuth>,
        extra_headers: Vec<HeaderPair>,
    },
    Parallel {
        endpoint: HttpUrl,
        api_key: SecretString,
        extra_headers: Vec<HeaderPair>,
    },
    Exa {
        endpoint: HttpUrl,
        api_key: SecretString,
        extra_headers: Vec<HeaderPair>,
    },
}

struct SearchResultItem {
    title: String,
    url: String,
    snippet: String,
}

fn non_empty_env(name: &str, read_env: bool) -> Option<String> {
    if !read_env {
        return None;
    }
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

async fn resolve_provider_key(
    credentials: &dyn CredentialProvider,
    provider_name: &str,
    env_var: &str,
    read_env: bool,
) -> Option<(SecretString, Vec<HeaderPair>)> {
    if let Ok(auth) = credentials.resolve_for(provider_name, "web_search").await {
        let trimmed = auth.bearer_or_api_key.expose_secret().trim();
        if let Ok(secret) = SecretString::try_new(trimmed) {
            return Some((secret, auth.extra_headers));
        }
    }
    non_empty_env(env_var, read_env)
        .and_then(|key| SecretString::try_new(key).ok())
        .map(|key| (key, Vec::new()))
}

async fn resolve_custom_auth_from_env_or_credentials(
    credentials: &dyn CredentialProvider,
    read_env: bool,
) -> Result<(Option<CustomHeaderAuth>, Vec<HeaderPair>), String> {
    if let Some(key) = non_empty_env("ALLEN_WEB_SEARCH_API_KEY", read_env)
        && let Ok(secret) = SecretString::try_new(key)
    {
        let auth = CustomHeaderAuth::x_api_key(secret)
            .map_err(|err| format!("invalid ALLEN_WEB_SEARCH_API_KEY header value: {err}"))?;
        return Ok((Some(auth), Vec::new()));
    }
    if let Ok(resolved) = credentials.resolve_for("web_search", "web_search").await {
        let trimmed = resolved.bearer_or_api_key.expose_secret().trim();
        if let Ok(secret) = SecretString::try_new(trimmed) {
            let auth = CustomHeaderAuth::x_api_key(secret)
                .map_err(|err| format!("invalid web_search credential header value: {err}"))?;
            return Ok((Some(auth), resolved.extra_headers));
        }
    }
    Ok((None, Vec::new()))
}

fn default_endpoint(raw: &'static str) -> Result<HttpUrl, String> {
    HttpUrl::try_new(raw)
        .map_err(|err| format!("invalid default search endpoint URL {raw:?}: {err}"))
}

async fn resolve_search_backend(
    config: &WebSearchConfig,
    credentials: &dyn CredentialProvider,
) -> Result<ResolvedSearchBackend, String> {
    match &config.backend {
        WebSearchBackend::Custom { endpoint, auth } => {
            let (resolved_auth, extra_headers) = match auth {
                Some(explicit) => (Some(explicit.clone()), Vec::new()),
                None => resolve_custom_auth_from_env_or_credentials(credentials, false).await?,
            };
            Ok(ResolvedSearchBackend::Custom {
                endpoint: endpoint.clone(),
                auth: resolved_auth,
                extra_headers,
            })
        }
        WebSearchBackend::Parallel { endpoint_override } => {
            let Some((api_key, extra_headers)) =
                resolve_provider_key(credentials, "parallel", "PARALLEL_API_KEY", false).await
            else {
                return Err(
                    "web_search unavailable: Parallel API key not configured (configure credential provider \"parallel\")."
                        .to_owned(),
                );
            };
            let endpoint = match endpoint_override {
                Some(explicit) => explicit.clone(),
                None => default_endpoint(PARALLEL_DEFAULT_ENDPOINT)?,
            };
            Ok(ResolvedSearchBackend::Parallel {
                endpoint,
                api_key,
                extra_headers,
            })
        }
        WebSearchBackend::Exa { endpoint_override } => {
            let Some((api_key, extra_headers)) =
                resolve_provider_key(credentials, "exa", "EXA_API_KEY", false).await
            else {
                return Err(
                    "web_search unavailable: Exa API key not configured (configure credential provider \"exa\")."
                        .to_owned(),
                );
            };
            let endpoint = match endpoint_override {
                Some(explicit) => explicit.clone(),
                None => default_endpoint(EXA_DEFAULT_ENDPOINT)?,
            };
            Ok(ResolvedSearchBackend::Exa {
                endpoint,
                api_key,
                extra_headers,
            })
        }
        WebSearchBackend::Auto { read_env } => {
            let read_env = *read_env;
            if let Some(raw_url) = non_empty_env("ALLEN_WEB_SEARCH_URL", read_env) {
                let endpoint = HttpUrl::try_new(raw_url)
                    .map_err(|err| format!("invalid ALLEN_WEB_SEARCH_URL: {err}"))?;
                let (auth, extra_headers) =
                    resolve_custom_auth_from_env_or_credentials(credentials, read_env).await?;
                return Ok(ResolvedSearchBackend::Custom {
                    endpoint,
                    auth,
                    extra_headers,
                });
            }
            let order = match config.options.preferred_provider {
                WebSearchProvider::Parallel => {
                    [WebSearchProvider::Parallel, WebSearchProvider::Exa]
                }
                WebSearchProvider::Exa => [WebSearchProvider::Exa, WebSearchProvider::Parallel],
            };
            for candidate in order {
                match candidate {
                    WebSearchProvider::Parallel => {
                        if let Some((api_key, extra_headers)) = resolve_provider_key(
                            credentials,
                            "parallel",
                            "PARALLEL_API_KEY",
                            read_env,
                        )
                        .await
                        {
                            return Ok(ResolvedSearchBackend::Parallel {
                                endpoint: default_endpoint(PARALLEL_DEFAULT_ENDPOINT)?,
                                api_key,
                                extra_headers,
                            });
                        }
                    }
                    WebSearchProvider::Exa => {
                        if let Some((api_key, extra_headers)) =
                            resolve_provider_key(credentials, "exa", "EXA_API_KEY", read_env).await
                        {
                            return Ok(ResolvedSearchBackend::Exa {
                                endpoint: default_endpoint(EXA_DEFAULT_ENDPOINT)?,
                                api_key,
                                extra_headers,
                            });
                        }
                    }
                }
            }
            Err(
                "web_search unavailable: no search provider configured. Configure PARALLEL_API_KEY, EXA_API_KEY, or ALLEN_WEB_SEARCH_URL."
                    .to_owned(),
            )
        }
    }
}

fn build_parallel_search_payload(
    query: &str,
    max_results: u64,
    options: &WebSearchOptions,
) -> Value {
    let cleaned: String = query.split_whitespace().collect::<Vec<_>>().join(" ");
    let words: Vec<&str> = cleaned.split(' ').filter(|w| !w.is_empty()).collect();
    let (objective, search_queries): (Option<String>, Vec<String>) = if words.len() <= 6 {
        (None, vec![cleaned])
    } else {
        const STOP_WORDS: &[&str] = &[
            "a", "an", "and", "are", "about", "can", "do", "find", "for", "from", "how", "in",
            "is", "me", "of", "on", "or", "please", "search", "show", "tell", "that", "the", "to",
            "what", "where", "which", "who", "with",
        ];
        let keywords: Vec<String> = words
            .iter()
            .map(|w| w.trim_matches(|c: char| !c.is_alphanumeric()).to_owned())
            .filter(|w| w.len() > 1 && !STOP_WORDS.contains(&w.to_ascii_lowercase().as_str()))
            .collect();
        let primary = if keywords.len() >= 2 {
            keywords
                .iter()
                .take(6)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ")
        } else {
            words.iter().take(6).copied().collect::<Vec<_>>().join(" ")
        };
        let mut probes = vec![primary.clone()];
        if keywords.len() > 6 {
            let secondary = keywords
                .iter()
                .skip(3)
                .take(6)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
            if !secondary.is_empty() && !secondary.eq_ignore_ascii_case(&primary) {
                probes.push(secondary);
            }
        }
        let is_duplicate_single = probes.len() == 1 && probes[0].eq_ignore_ascii_case(&cleaned);
        let obj = if is_duplicate_single {
            None
        } else {
            Some(cleaned)
        };
        (obj, probes)
    };

    let mode = if options.parallel_mode.trim().is_empty() {
        "fast"
    } else {
        options.parallel_mode.trim()
    };
    let max_chars = options.parallel_max_chars.clamp(200, 12_000);
    let mut payload = serde_json::Map::new();
    if let Some(obj) = objective {
        payload.insert("objective".to_owned(), Value::String(obj));
    }
    payload.insert("search_queries".to_owned(), json!(search_queries));
    payload.insert("mode".to_owned(), Value::String(mode.to_owned()));
    payload.insert(
        "advanced_settings".to_owned(),
        json!({
            "max_results": max_results,
            "excerpt_settings": {
                "max_chars_per_result": max_chars
            }
        }),
    );
    Value::Object(payload)
}

fn build_exa_search_payload(query: &str, max_results: u64, options: &WebSearchOptions) -> Value {
    let max_chars = options.exa_max_chars.clamp(200, 12_000);
    let contents = if options.exa_content_mode.eq_ignore_ascii_case("text") {
        json!({ "text": { "maxCharacters": max_chars } })
    } else {
        json!({ "highlights": { "maxCharacters": max_chars } })
    };
    let mut payload = serde_json::Map::new();
    payload.insert("query".to_owned(), Value::String(query.to_owned()));
    payload.insert("numResults".to_owned(), json!(max_results));
    let search_type = options.exa_type.trim();
    if !search_type.is_empty() {
        payload.insert("type".to_owned(), Value::String(search_type.to_owned()));
    }
    payload.insert("contents".to_owned(), contents);
    if let Some(max_age) = options.exa_max_age_hours {
        payload.insert("maxAgeHours".to_owned(), json!(max_age));
    }
    Value::Object(payload)
}

fn parse_search_results(backend: &ResolvedSearchBackend, parsed: &Value) -> Vec<SearchResultItem> {
    let raw_items = match backend {
        ResolvedSearchBackend::Parallel { .. } | ResolvedSearchBackend::Exa { .. } => {
            parsed.get("results").and_then(Value::as_array)
        }
        ResolvedSearchBackend::Custom { .. } => parsed
            .get("results")
            .and_then(Value::as_array)
            .or_else(|| parsed.get("items").and_then(Value::as_array)),
    };

    let Some(items) = raw_items else {
        return Vec::new();
    };

    items
        .iter()
        .map(|item| {
            let title = item
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("(untitled)")
                .to_owned();
            let url = item
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let snippet = match backend {
                ResolvedSearchBackend::Parallel { .. } => item
                    .get("excerpts")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                            .join("\n\n")
                    })
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        item.get("snippet")
                            .or_else(|| item.get("text"))
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_owned())
                    })
                    .unwrap_or_default(),
                ResolvedSearchBackend::Exa { .. } => item
                    .get("highlights")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                            .join("\n\n")
                    })
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        item.get("text")
                            .or_else(|| item.get("summary"))
                            .or_else(|| item.get("snippet"))
                            .or_else(|| item.get("content"))
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_owned())
                    })
                    .unwrap_or_default(),
                ResolvedSearchBackend::Custom { .. } => item
                    .get("text")
                    .or_else(|| item.get("snippet"))
                    .or_else(|| item.get("content"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_owned(),
            };
            SearchResultItem {
                title,
                url,
                snippet,
            }
        })
        .collect()
}

/// SSRF-hardened `web_search` [`Tool`] that queries Parallel, Exa, or a custom search endpoint
/// and returns numbered titles, URLs, and truncated snippets.
///
/// Validates a non-empty `query` argument during [`Tool::describe`], verifies the caller's
/// [`PolicyGate`] permit before resolving credentials or issuing the POST request via
/// [`allen_http::safe_http_request`], clamps `max_results` to `1..=10` (default `5`),
/// truncates individual snippets at `500` bytes, and caps total output at `32_768` bytes.
///
/// # Examples
///
/// ```rust
/// use allen_model::provider::{SecretString, StaticKeyProvider};
/// use allen_policy::policy::EffectClass;
/// use allen_runtime::web_tools::{WebSearchBackend, WebSearchConfig, WebSearchTool};
/// use allen_runtime::tools::{ExecutionMode, Tool};
/// use serde_json::json;
/// use std::sync::Arc;
///
/// let config = WebSearchConfig::new(WebSearchBackend::Parallel {
///     endpoint_override: None,
/// });
/// let creds = Arc::new(StaticKeyProvider::new(
///     SecretString::try_new("test-key").unwrap(),
/// ));
/// let tool = WebSearchTool::new(config, creds);
///
/// assert_eq!(tool.declaration().name, "web_search");
/// assert_eq!(tool.effect_class(), EffectClass::NetworkRead);
/// assert_eq!(tool.mode(), ExecutionMode::Parallel);
///
/// let action = tool
///     .describe(&json!({ "query": "rust async traits", "max_results": 3 }))
///     .unwrap();
/// assert_eq!(action.targets()[1], "rust async traits");
/// ```
pub struct WebSearchTool {
    decl: ToolDeclaration,
    id: ToolIdentity,
    config: WebSearchConfig,
    credentials: Arc<dyn CredentialProvider>,
}

impl WebSearchTool {
    /// Creates a [`WebSearchTool`] using `config` for backend/HTTP behavior and `credentials`
    /// to resolve provider API keys without embedding secrets in tool arguments.
    #[must_use]
    pub fn new(config: WebSearchConfig, credentials: Arc<dyn CredentialProvider>) -> Self {
        let decl = ToolDeclaration {
            name: "web_search".to_owned(),
            description: "Search the public web and return ranked titles, URLs, and snippets."
                .to_owned(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Search query text"
                    },
                    "max_results": {
                        "type": "integer",
                        "description": "Maximum number of results to return (1-10, default 5)"
                    }
                },
                "required": ["query"],
                "additionalProperties": false
            }),
            strict: Some(false),
        };
        let id = ToolIdentity {
            name: decl.name.clone(),
            implementation_id: "allen-runtime::web_search".to_owned(),
            schema_sha256: decl.schema_sha256(),
        };
        Self {
            decl,
            id,
            config,
            credentials,
        }
    }
}

impl Tool for WebSearchTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.id
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::NetworkRead
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Parallel
    }

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let raw_query = arguments
            .get("query")
            .and_then(Value::as_str)
            .ok_or(ToolDescribeError::MissingArgument("query"))?;
        let query = raw_query.trim();
        if query.is_empty() {
            return Err(ToolDescribeError::InvalidArgument {
                name: "query",
                reason: "query must not be empty".to_owned(),
            });
        }
        let target_endpoint = match &self.config.backend {
            WebSearchBackend::Auto { .. } => "web_search:auto",
            WebSearchBackend::Parallel { endpoint_override } => endpoint_override
                .as_ref()
                .map_or(PARALLEL_DEFAULT_ENDPOINT, HttpUrl::as_str),
            WebSearchBackend::Exa { endpoint_override } => endpoint_override
                .as_ref()
                .map_or(EXA_DEFAULT_ENDPOINT, HttpUrl::as_str),
            WebSearchBackend::Custom { endpoint, .. } => endpoint.as_str(),
        };
        let targets = vec![target_endpoint.to_owned(), query.to_owned()];
        Ok(ActionDescriptor::new(
            self.id.clone(),
            EffectClass::NetworkRead,
            targets,
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let config = self.config.clone();
        let credentials = Arc::clone(&self.credentials);
        let action_res = self.describe(&arguments);
        Box::pin(tracing::Instrument::instrument(
            async move {
                let action = match action_res {
                    Ok(a) => a,
                    Err(e) => return ToolOutput::err(e.to_string()),
                };
                let query = action.targets()[1].as_str();
                if let Err(err) = gate.verify_permit(&permit, &action) {
                    return ToolOutput::err(format!("policy denied web_search: {err}"));
                }
                let mut cancel = cancel;
                if *cancel.borrow() {
                    return ToolOutput::err("web_search cancelled");
                }
                let max_results = arguments
                    .get("max_results")
                    .and_then(Value::as_u64)
                    .map_or(5, |n| n.clamp(1, 10));

                let backend_res = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel) => {
                        return ToolOutput::err("web_search cancelled");
                    }
                    res = resolve_search_backend(&config, credentials.as_ref()) => res,
                };
                let backend = match backend_res {
                    Ok(b) => b,
                    Err(msg) => return ToolOutput::err(msg),
                };

                let json_content_type =
                    match HeaderPair::try_new("Content-Type", "application/json") {
                        Ok(h) => h,
                        Err(err) => {
                            return ToolOutput::err(format!(
                                "web_search invalid Content-Type header: {err}"
                            ));
                        }
                    };
                let json_accept = match HeaderPair::try_new("Accept", "application/json") {
                    Ok(h) => h,
                    Err(err) => {
                        return ToolOutput::err(format!("web_search invalid Accept header: {err}"));
                    }
                };

                let (url, method, headers, body) = match &backend {
                    ResolvedSearchBackend::Custom {
                        endpoint,
                        auth,
                        extra_headers,
                    } => {
                        let payload = json!({
                            "query": query,
                            "numResults": max_results,
                        });
                        let mut headers = vec![json_content_type, json_accept];
                        if let Some(custom_auth) = auth {
                            match custom_auth.to_header_pair() {
                                Ok(pair) => headers.push(pair),
                                Err(err) => {
                                    return ToolOutput::err(format!(
                                        "web_search invalid auth header: {err}"
                                    ));
                                }
                            }
                        }
                        headers.extend(extra_headers.clone());
                        (
                            endpoint.clone(),
                            HttpMethod::Post,
                            headers,
                            serde_json::to_vec(&payload).unwrap_or_default(),
                        )
                    }
                    ResolvedSearchBackend::Parallel {
                        endpoint,
                        api_key,
                        extra_headers,
                    } => {
                        let payload =
                            build_parallel_search_payload(query, max_results, &config.options);
                        let key_header =
                            match HeaderPair::try_new("x-api-key", api_key.expose_secret()) {
                                Ok(pair) => pair,
                                Err(err) => {
                                    return ToolOutput::err(format!(
                                        "web_search invalid Parallel API key header: {err}"
                                    ));
                                }
                            };
                        let mut headers = vec![json_content_type, json_accept, key_header];
                        headers.extend(extra_headers.clone());
                        (
                            endpoint.clone(),
                            HttpMethod::Post,
                            headers,
                            serde_json::to_vec(&payload).unwrap_or_default(),
                        )
                    }
                    ResolvedSearchBackend::Exa {
                        endpoint,
                        api_key,
                        extra_headers,
                    } => {
                        let payload = build_exa_search_payload(query, max_results, &config.options);
                        let key_header =
                            match HeaderPair::try_new("x-api-key", api_key.expose_secret()) {
                                Ok(pair) => pair,
                                Err(err) => {
                                    return ToolOutput::err(format!(
                                        "web_search invalid Exa API key header: {err}"
                                    ));
                                }
                            };
                        let mut headers = vec![json_content_type, json_accept, key_header];
                        headers.extend(extra_headers.clone());
                        (
                            endpoint.clone(),
                            HttpMethod::Post,
                            headers,
                            serde_json::to_vec(&payload).unwrap_or_default(),
                        )
                    }
                };

                let req_res = tokio::select! {
                    biased;
                    _ = wait_cancelled(&mut cancel) => {
                        return ToolOutput::err("web_search cancelled");
                    }
                    res = safe_http_request(&url, method, &headers, &body, config.http) => res,
                };
                let resp = match req_res {
                    Ok(r) => r,
                    Err(err) => return ToolOutput::err(format!("web_search failed: {err}")),
                };
                if resp.status >= 400 {
                    return ToolOutput::err(format!(
                        "web_search upstream returned HTTP {}",
                        resp.status
                    ));
                }
                let parsed: Value = match serde_json::from_slice(&resp.body) {
                    Ok(v) => v,
                    Err(err) => {
                        return ToolOutput::err(format!("web_search returned invalid JSON: {err}"));
                    }
                };
                let items = parse_search_results(&backend, &parsed);
                if items.is_empty() {
                    return ToolOutput::ok(format!("No web results found for: {query}"), false);
                }
                let mut formatted = String::new();
                for (idx, item) in items.iter().take(max_results as usize).enumerate() {
                    use std::fmt::Write as _;
                    let _ = writeln!(
                        formatted,
                        "{}. {}\n   URL: {}",
                        idx + 1,
                        item.title,
                        item.url
                    );
                    if !item.snippet.is_empty() {
                        let (short, _) = truncate_utf8(&item.snippet, 500);
                        let _ = writeln!(formatted, "   {}", short.replace('\n', " "));
                    }
                }
                let (out, truncated) =
                    truncate_utf8(formatted.trim_end(), DEFAULT_MAX_OUTPUT_CHARS);
                ToolOutput::ok(out, truncated)
            },
            tracing::info_span!("allen_runtime.web_search"),
        ))
    }
}

async fn wait_cancelled(cancel: &mut tokio::sync::watch::Receiver<bool>) {
    if *cancel.borrow() {
        return;
    }
    loop {
        if cancel.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *cancel.borrow() {
            return;
        }
    }
}

/// Canonical registered name of the consolidated [`WebTool`].
pub const WEB_TOOL_NAME: &str = "web";

/// Returns `true` when at least one web-search backend (`ALLEN_WEB_SEARCH_URL`, Parallel, or Exa)
/// has a non-empty endpoint or credential configured.
pub async fn is_web_search_configured(credentials: &dyn CredentialProvider) -> bool {
    let has_env = |name: &str| {
        std::env::var(name)
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
    };
    if has_env("ALLEN_WEB_SEARCH_URL") || has_env("PARALLEL_API_KEY") || has_env("EXA_API_KEY") {
        return true;
    }
    for provider in ["parallel", "exa", "web_search"] {
        if let Ok(auth) = credentials.resolve_for(provider, "web_search").await
            && !auth.bearer_or_api_key.expose_secret().trim().is_empty()
        {
            return true;
        }
    }
    false
}

/// Consolidated SSRF-hardened `web` [`Tool`] combining [`WebFetchTool`] (`action="fetch"`) and
/// optional [`WebSearchTool`] (`action="search"`).
///
/// Only advertises `action="search"` in its tool schema when `search` is configured, avoiding
/// exposing an unconfigured search path to the model. Every invocation verifies the caller's
/// [`PolicyGate`] permit for `web` before delegating to the underlying implementation.
pub struct WebTool {
    decl: ToolDeclaration,
    id: ToolIdentity,
    fetch: Arc<WebFetchTool>,
    search: Option<Arc<WebSearchTool>>,
}

impl WebTool {
    /// Creates a [`WebTool`] with `fetch` enabled and optional `search`.
    #[must_use]
    pub fn new(fetch: WebFetchTool, search: Option<WebSearchTool>) -> Self {
        let search_enabled = search.is_some();
        let decl = if search_enabled {
            ToolDeclaration {
                name: WEB_TOOL_NAME.to_owned(),
                description: "Fetch a public HTTP/HTTPS URL (`action=\"fetch\"`) or search the public web (`action=\"search\"`). Blocks private, loopback, link-local, and metadata addresses."
                    .to_owned(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["fetch", "search"],
                            "description": "Operation: `fetch` a URL or `search` the web."
                        },
                        "url": {
                            "type": "string",
                            "description": "Public http:// or https:// URL (required for `fetch`)."
                        },
                        "max_bytes": {
                            "type": "integer",
                            "description": "Optional max characters for `fetch` (capped at 32768)."
                        },
                        "query": {
                            "type": "string",
                            "description": "Search query text (required for `search`)."
                        },
                        "max_results": {
                            "type": "integer",
                            "description": "Optional max results for `search` (1-10, default 5)."
                        }
                    },
                    "required": ["action"],
                    "additionalProperties": false
                }),
                strict: Some(false),
            }
        } else {
            ToolDeclaration {
                name: WEB_TOOL_NAME.to_owned(),
                description: "Fetch a public HTTP/HTTPS URL (`action=\"fetch\"`) and return readable text or JSON. Blocks private, loopback, link-local, and metadata addresses."
                    .to_owned(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["fetch"],
                            "description": "Operation (`fetch`)."
                        },
                        "url": {
                            "type": "string",
                            "description": "Public http:// or https:// URL to fetch."
                        },
                        "max_bytes": {
                            "type": "integer",
                            "description": "Optional max characters to return (capped at 32768)."
                        }
                    },
                    "required": ["action", "url"],
                    "additionalProperties": false
                }),
                strict: Some(false),
            }
        };
        let id = ToolIdentity {
            name: decl.name.clone(),
            implementation_id: "allen-runtime::web".to_owned(),
            schema_sha256: decl.schema_sha256(),
        };
        Self {
            decl,
            id,
            fetch: Arc::new(fetch),
            search: search.map(Arc::new),
        }
    }

    /// Builds a [`WebTool`] using `search_config` and `credentials`, enabling `action="search"`
    /// only when a search backend is configured.
    pub async fn from_runtime_config(
        search_config: WebSearchConfig,
        credentials: Arc<dyn CredentialProvider>,
    ) -> Self {
        let search = if is_web_search_configured(credentials.as_ref()).await {
            Some(WebSearchTool::new(search_config, credentials))
        } else {
            None
        };
        Self::new(WebFetchTool::default(), search)
    }

    /// Returns `true` when `action="search"` is advertised and enabled on this tool.
    #[must_use]
    pub fn search_enabled(&self) -> bool {
        self.search.is_some()
    }
}

enum ParsedWebCall {
    Fetch(Value),
    Search(Value),
}

fn parse_web_call(
    arguments: &Value,
    search_enabled: bool,
) -> Result<ParsedWebCall, ToolDescribeError> {
    let Some(obj) = arguments.as_object() else {
        return Err(ToolDescribeError::InvalidArgument {
            name: "arguments",
            reason: "expected a JSON object".to_owned(),
        });
    };
    let action = obj
        .get("action")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ToolDescribeError::MissingArgument("action"))?;
    match action {
        "fetch" => {
            if let Some(unknown) = obj
                .keys()
                .find(|k| !matches!(k.as_str(), "action" | "url" | "max_bytes"))
            {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "arguments",
                    reason: format!("web fetch does not accept `{unknown}`"),
                });
            }
            let mut inner = serde_json::Map::new();
            if let Some(url) = obj.get("url") {
                inner.insert("url".to_owned(), url.clone());
            }
            if let Some(max_bytes) = obj.get("max_bytes") {
                inner.insert("max_bytes".to_owned(), max_bytes.clone());
            }
            Ok(ParsedWebCall::Fetch(Value::Object(inner)))
        }
        "search" => {
            if !search_enabled {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "action",
                    reason: "web search is not configured; only `fetch` is available".to_owned(),
                });
            }
            if let Some(unknown) = obj
                .keys()
                .find(|k| !matches!(k.as_str(), "action" | "query" | "max_results"))
            {
                return Err(ToolDescribeError::InvalidArgument {
                    name: "arguments",
                    reason: format!("web search does not accept `{unknown}`"),
                });
            }
            let mut inner = serde_json::Map::new();
            if let Some(query) = obj.get("query") {
                inner.insert("query".to_owned(), query.clone());
            }
            if let Some(max_results) = obj.get("max_results") {
                inner.insert("max_results".to_owned(), max_results.clone());
            }
            Ok(ParsedWebCall::Search(Value::Object(inner)))
        }
        other => Err(ToolDescribeError::InvalidArgument {
            name: "action",
            reason: if search_enabled {
                format!("unsupported web action {other:?}; expected `fetch` or `search`")
            } else {
                format!("unsupported web action {other:?}; expected `fetch`")
            },
        }),
    }
}

struct VerifiedInnerWebGate {
    revision: u64,
    expected_action_sha: String,
    expected_tool: ToolIdentity,
    permit_id: String,
}

impl VerifiedInnerWebGate {
    fn issue_for(revision: u64, action: &ActionDescriptor) -> (Arc<dyn PolicyGate>, Permit) {
        let permit_id = format!("permit:web-inner:{revision}");
        let permit = Permit::issue(
            permit_id.clone(),
            revision,
            action.action_sha256(),
            action.tool().clone(),
        );
        let gate = Arc::new(Self {
            revision,
            expected_action_sha: action.action_sha256().to_owned(),
            expected_tool: action.tool().clone(),
            permit_id,
        });
        (gate, permit)
    }
}

impl PolicyGate for VerifiedInnerWebGate {
    fn revision(&self) -> u64 {
        self.revision
    }

    fn authorize(&self, _action: &ActionDescriptor) -> Result<Permit, PolicyError> {
        Err(PolicyError::PermitMismatch(
            "inner web gate does not authorize arbitrary actions".to_owned(),
        ))
    }

    fn verify_permit(&self, permit: &Permit, action: &ActionDescriptor) -> Result<(), PolicyError> {
        if permit.permit_id() == self.permit_id
            && permit.policy_revision() == self.revision
            && permit.action_sha256() == self.expected_action_sha
            && action.action_sha256() == self.expected_action_sha
            && permit.tool() == &self.expected_tool
            && action.tool() == &self.expected_tool
        {
            Ok(())
        } else {
            Err(PolicyError::PermitMismatch(
                "inner web permit mismatch".to_owned(),
            ))
        }
    }
}

impl Tool for WebTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.id
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::NetworkRead
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Parallel
    }

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let parsed = parse_web_call(arguments, self.search.is_some())?;
        let inner_action = match parsed {
            ParsedWebCall::Fetch(inner_args) => self.fetch.describe(&inner_args)?,
            ParsedWebCall::Search(inner_args) => self
                .search
                .as_ref()
                .ok_or_else(|| ToolDescribeError::InvalidArgument {
                    name: "action",
                    reason: "web search is not configured".to_owned(),
                })?
                .describe(&inner_args)?,
        };
        Ok(ActionDescriptor::new(
            self.id.clone(),
            EffectClass::NetworkRead,
            inner_action.targets().to_vec(),
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let outer_action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(err) => return Box::pin(async move { ToolOutput::err(err.to_string()) }),
        };
        if let Err(err) = gate.verify_permit(&permit, &outer_action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied web: {err}")) });
        }
        let parsed = match parse_web_call(&arguments, self.search.is_some()) {
            Ok(p) => p,
            Err(err) => return Box::pin(async move { ToolOutput::err(err.to_string()) }),
        };
        let revision = gate.revision();
        match parsed {
            ParsedWebCall::Fetch(inner_args) => {
                let inner_action = match self.fetch.describe(&inner_args) {
                    Ok(a) => a,
                    Err(err) => return Box::pin(async move { ToolOutput::err(err.to_string()) }),
                };
                let (inner_gate, inner_permit) =
                    VerifiedInnerWebGate::issue_for(revision, &inner_action);
                self.fetch
                    .execute(inner_args, inner_permit, inner_gate, cancel)
            }
            ParsedWebCall::Search(inner_args) => {
                let Some(search) = self.search.as_ref() else {
                    return Box::pin(async {
                        ToolOutput::err("web search is not configured in this session")
                    });
                };
                let inner_action = match search.describe(&inner_args) {
                    Ok(a) => a,
                    Err(err) => return Box::pin(async move { ToolOutput::err(err.to_string()) }),
                };
                let (inner_gate, inner_permit) =
                    VerifiedInnerWebGate::issue_for(revision, &inner_action);
                search.execute(inner_args, inner_permit, inner_gate, cancel)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_http::EgressPolicy;
    use allen_model::provider::{
        ProviderError, ProviderErrorKind, ResolvedAuth, StaticKeyProvider,
    };
    use allen_policy::policy::{Allowlist, ExecutionRole, PolicyCeiling, StaticPolicyGate};
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    #[derive(Default)]
    struct MapKeyProvider(BTreeMap<String, String>);

    impl MapKeyProvider {
        fn with(mut self, provider: &str, key: &str) -> Self {
            self.0.insert(provider.to_owned(), key.to_owned());
            self
        }
    }

    impl CredentialProvider for MapKeyProvider {
        fn resolve_for<'a>(
            &'a self,
            provider: &'a str,
            _model_id: &'a str,
        ) -> BoxFuture<'a, Result<ResolvedAuth, ProviderError>> {
            let found = self.0.get(provider).cloned();
            let provider_owned = provider.to_owned();
            Box::pin(async move {
                match found {
                    Some(key) => Ok(ResolvedAuth {
                        bearer_or_api_key: SecretString::try_new(key).expect("non-empty test key"),
                        extra_headers: Vec::new(),
                    }),
                    None => Err(ProviderError {
                        kind: ProviderErrorKind::FatalAuthOrCredit,
                        http_status: None,
                        retry_after: None,
                        safe_message: format!("no credential for {provider_owned}"),
                    }),
                }
            })
        }
    }

    fn network_gate() -> Arc<StaticPolicyGate> {
        let ceiling = PolicyCeiling::try_new(
            ExecutionRole::Worker,
            vec![EffectClass::NetworkRead],
            Allowlist::Only(vec![
                WEB_TOOL_NAME.into(),
                "web_fetch".into(),
                "web_search".into(),
            ]),
            Allowlist::Any,
            Allowlist::Any,
            None,
            0,
        )
        .unwrap();
        Arc::new(StaticPolicyGate::new(ceiling, 1))
    }

    fn loopback_http() -> SafeHttpConfig {
        SafeHttpConfig {
            egress: EgressPolicy::AllowPrivateLoopback,
            ..SafeHttpConfig::default()
        }
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
        let mut raw = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading request headers");
            raw.extend_from_slice(&tmp[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers_str = String::from_utf8_lossy(&raw[..header_end]);
        let content_length = headers_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while raw.len() < header_end + content_length {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        String::from_utf8_lossy(&raw).into_owned()
    }

    async fn spawn_json_server(
        response_body: &'static str,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut s).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            req
        });
        (addr, handle)
    }

    async fn run_search(tool: &WebSearchTool, args: Value) -> ToolOutput {
        let gate = network_gate();
        let (_tx, cancel) = watch::channel(false);
        let desc = tool.describe(&args).unwrap();
        let permit = gate.authorize(&desc).unwrap();
        tool.execute(args, permit, gate, cancel).await
    }

    #[test]
    fn html_extractor_strips_scripts_styles_and_decodes_entities() {
        let html = "<html><head><style>body{color:red}</style><script>alert(1)</script></head>\
                    <body><h1>Hello &amp; Welcome</h1><p>Line &lt;one&gt;</p></body></html>";
        let text = html_to_readable_text(html);
        assert!(!text.contains("alert"));
        assert!(!text.contains("color:red"));
        assert!(text.contains("Hello & Welcome"));
        assert!(text.contains("Line <one>"));
    }

    #[test]
    fn web_search_config_debug_never_leaks_custom_api_key_and_rejects_crlf() {
        let secret_val = "sk-super-secret-search-token-987654321";
        let auth = CustomHeaderAuth::try_new(
            "Authorization",
            "Bearer ",
            SecretString::try_new(secret_val).unwrap(),
        )
        .unwrap();
        let config = WebSearchConfig::new(WebSearchBackend::Custom {
            endpoint: HttpUrl::try_new("https://search.example.com/v1").unwrap(),
            auth: Some(auth),
        });
        let rendered = format!("{config:?}");
        assert!(
            !rendered.contains(secret_val),
            "Debug output leaked secret: {rendered}"
        );
        assert!(
            rendered.contains("[REDACTED]"),
            "Debug output missing [REDACTED]: {rendered}"
        );

        // CRLF injection in header_name, prefix, or api_key must be rejected at construction.
        assert!(
            CustomHeaderAuth::try_new(
                "X-Bad\r\nInjected",
                "",
                SecretString::try_new("ok-secret").unwrap(),
            )
            .is_err()
        );
        assert!(
            CustomHeaderAuth::try_new(
                "X-Api-Key",
                "Bearer \r\nX-Evil: 1",
                SecretString::try_new("ok-secret").unwrap(),
            )
            .is_err()
        );
        assert!(
            CustomHeaderAuth::try_new(
                "X-Api-Key",
                "",
                SecretString::try_new("bad\nsecret").unwrap(),
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn web_fetch_tool_blocks_ssrf_and_fetches_html_when_allowed() {
        let gate = network_gate();
        let (_tx, cancel) = watch::channel(false);

        // Default config refuses loopback SSRF.
        let strict_tool = WebFetchTool::default();
        let args = json!({ "url": "http://127.0.0.1:1/admin" });
        let desc = strict_tool.describe(&args).unwrap();
        let permit = gate.authorize(&desc).unwrap();
        let out = strict_tool
            .execute(args, permit, gate.clone(), cancel.clone())
            .await;
        assert!(out.is_error());
        assert!(out.text().contains("refused"));

        // Local mock server with AllowPrivateLoopback for unit test.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await.unwrap();
            let body = "<html><body><h1>Docs</h1><p>Rust &amp; SQLite</p></body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let test_tool = WebFetchTool::new(loopback_http());
        let args = json!({ "url": format!("http://{addr}/page") });
        let desc = test_tool.describe(&args).unwrap();
        let permit = gate.authorize(&desc).unwrap();
        let out = test_tool.execute(args, permit, gate, cancel).await;
        srv.await.unwrap();
        assert!(!out.is_error(), "{}", out.text());
        assert!(out.text().contains("Docs"));
        assert!(out.text().contains("Rust & SQLite"));
    }

    #[tokio::test]
    async fn web_search_exa_formats_request_and_parses_results() {
        let (addr, srv) = spawn_json_server(
            r#"{"results":[{"title":"Exa Rust Docs","url":"https://docs.rs/exa","text":"Fast neural search for Rust"}]}"#,
        )
        .await;

        let tool = WebSearchTool::new(
            WebSearchConfig::new(WebSearchBackend::Exa {
                endpoint_override: Some(HttpUrl::try_new(format!("http://{addr}/search")).unwrap()),
            })
            .with_http(loopback_http()),
            Arc::new(MapKeyProvider::default().with("exa", "exa-secret-key")),
        );

        let out = run_search(
            &tool,
            json!({ "query": "rust neural search", "max_results": 4 }),
        )
        .await;
        let req = srv.await.unwrap();

        assert!(!out.is_error(), "{}", out.text());
        assert!(req.starts_with("POST /search HTTP/1.1\r\n"), "{req}");
        assert!(req.contains("x-api-key: exa-secret-key\r\n"), "{req}");
        let body_str = req.split_once("\r\n\r\n").unwrap().1;
        let body: Value = serde_json::from_str(body_str).unwrap();
        assert_eq!(body["query"], "rust neural search");
        assert_eq!(body["numResults"], 4);
        assert_eq!(body["type"], "auto");
        assert_eq!(body["contents"]["highlights"]["maxCharacters"], 1200);

        assert!(out.text().contains("1. Exa Rust Docs"));
        assert!(out.text().contains("https://docs.rs/exa"));
        assert!(out.text().contains("Fast neural search for Rust"));
    }

    #[tokio::test]
    async fn web_search_custom_endpoint_works_with_explicit_auth_credential_provider_and_keyless() {
        // 1. Explicit Custom backend with explicit CustomHeaderAuth.
        let (addr0, srv0) = spawn_json_server(
            r#"{"results":[{"title":"Custom Auth","url":"https://custom.example.com","snippet":"Bearer auth works"}]}"#,
        )
        .await;
        let tool_explicit_auth = WebSearchTool::new(
            WebSearchConfig::new(WebSearchBackend::Custom {
                endpoint: HttpUrl::try_new(format!("http://{addr0}/search")).unwrap(),
                auth: Some(
                    CustomHeaderAuth::try_new(
                        "Authorization",
                        "Bearer ",
                        SecretString::try_new("bearer-secret-key").unwrap(),
                    )
                    .unwrap(),
                ),
            })
            .with_http(loopback_http()),
            Arc::new(MapKeyProvider::default()),
        );
        let out0 = run_search(
            &tool_explicit_auth,
            json!({ "query": "auth", "max_results": 1 }),
        )
        .await;
        let req0 = srv0.await.unwrap();
        assert!(!out0.is_error(), "{}", out0.text());
        assert!(
            req0.lines().any(|line| {
                line.split_once(':').is_some_and(|(k, v)| {
                    k.eq_ignore_ascii_case("authorization")
                        && v.trim() == "Bearer bearer-secret-key"
                })
            }),
            "{req0}"
        );

        // 2. Explicit Custom backend with auth=None falls back to CredentialProvider.
        let (addr1, srv1) = spawn_json_server(
            r#"{"results":[{"title":"Rust Lang","url":"https://rust-lang.org","snippet":"Memory safe systems programming"}]}"#,
        )
        .await;
        let tool_with_key = WebSearchTool::new(
            WebSearchConfig::new(WebSearchBackend::Custom {
                endpoint: HttpUrl::try_new(format!("http://{addr1}/search")).unwrap(),
                auth: None,
            })
            .with_http(loopback_http()),
            Arc::new(StaticKeyProvider::new(
                SecretString::try_new("search-demo-key").unwrap(),
            )),
        );
        let out1 = run_search(
            &tool_with_key,
            json!({ "query": "rust language", "max_results": 3 }),
        )
        .await;
        let req1 = srv1.await.unwrap();
        assert!(!out1.is_error(), "{}", out1.text());
        assert!(req1.contains("x-api-key: search-demo-key\r\n"), "{req1}");
        let body1: Value = serde_json::from_str(req1.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body1["query"], "rust language");
        assert_eq!(body1["numResults"], 3);
        assert!(out1.text().contains("1. Rust Lang"));
        assert!(out1.text().contains("Memory safe systems programming"));

        // 3. Explicit Custom mode with no API key succeeds without sending x-api-key header.
        let (addr2, srv2) = spawn_json_server(
            r#"{"results":[{"title":"Internal Search","url":"https://docs.example.com","text":"Keyless search gateway"}]}"#,
        )
        .await;
        let tool_keyless = WebSearchTool::new(
            WebSearchConfig::new(WebSearchBackend::Custom {
                endpoint: HttpUrl::try_new(format!("http://{addr2}/query")).unwrap(),
                auth: None,
            })
            .with_http(loopback_http()),
            Arc::new(MapKeyProvider::default()),
        );
        let out2 = run_search(
            &tool_keyless,
            json!({ "query": "gateway", "max_results": 1 }),
        )
        .await;
        let req2 = srv2.await.unwrap();
        assert!(!out2.is_error(), "{}", out2.text());
        assert!(!req2.to_ascii_lowercase().contains("x-api-key"), "{req2}");
        assert!(out2.text().contains("1. Internal Search"));
        assert!(out2.text().contains("Keyless search gateway"));
    }

    #[tokio::test]
    async fn web_search_missing_key_lists_supported_providers_and_enforces_ssrf() {
        // Missing key in Auto mode returns a clear error naming all supported providers.
        let empty_tool = WebSearchTool::new(
            WebSearchConfig::new(WebSearchBackend::Auto { read_env: false }),
            Arc::new(MapKeyProvider::default()),
        );
        let err_out = run_search(&empty_tool, json!({ "query": "rust" })).await;
        assert!(err_out.is_error());
        for expected in ["PARALLEL_API_KEY", "EXA_API_KEY", "ALLEN_WEB_SEARCH_URL"] {
            assert!(
                err_out.text().contains(expected),
                "missing {expected} in error: {}",
                err_out.text()
            );
        }
        assert!(!err_out.text().contains("TAVILY_API_KEY"));
        assert!(!err_out.text().contains("BRAVE_API_KEY"));

        // Strict default SafeHttpConfig blocks loopback SSRF even when Custom endpoint is loopback.
        let strict_tool = WebSearchTool::new(
            WebSearchConfig::new(WebSearchBackend::Custom {
                endpoint: HttpUrl::try_new("http://127.0.0.1:1/search").unwrap(),
                auth: None,
            }),
            Arc::new(MapKeyProvider::default()),
        );
        let ssrf_out = run_search(&strict_tool, json!({ "query": "ssrf check" })).await;
        assert!(ssrf_out.is_error());
        assert!(
            ssrf_out.text().contains("refused"),
            "expected SSRF refusal, got: {}",
            ssrf_out.text()
        );
    }

    #[tokio::test]
    async fn web_search_auto_resolves_priority_order() {
        let base_cfg = WebSearchConfig::new(WebSearchBackend::Auto { read_env: false });

        // Only Exa configured -> Exa.
        let exa =
            resolve_search_backend(&base_cfg, &MapKeyProvider::default().with("exa", "e-key"))
                .await
                .unwrap();
        assert!(matches!(exa, ResolvedSearchBackend::Exa { .. }));

        // Parallel + Exa configured -> Parallel wins by default.
        let parallel = resolve_search_backend(
            &base_cfg,
            &MapKeyProvider::default()
                .with("exa", "e-key")
                .with("parallel", "p-key"),
        )
        .await
        .unwrap();
        assert!(matches!(parallel, ResolvedSearchBackend::Parallel { .. }));

        // Explicit Exa preference -> Exa wins over Parallel, and falls back to Parallel if Exa key missing.
        let exa_pref_cfg = base_cfg.clone().with_options(WebSearchOptions {
            preferred_provider: WebSearchProvider::Exa,
            ..WebSearchOptions::default()
        });
        let exa_preferred = resolve_search_backend(
            &exa_pref_cfg,
            &MapKeyProvider::default()
                .with("exa", "e-key")
                .with("parallel", "p-key"),
        )
        .await
        .unwrap();
        assert!(matches!(exa_preferred, ResolvedSearchBackend::Exa { .. }));

        let fallback_parallel = resolve_search_backend(
            &exa_pref_cfg,
            &MapKeyProvider::default().with("parallel", "p-key"),
        )
        .await
        .unwrap();
        assert!(matches!(
            fallback_parallel,
            ResolvedSearchBackend::Parallel { .. }
        ));

        // Explicit Custom backend always selects Custom even when Parallel/Exa keys exist.
        let custom_cfg = WebSearchConfig::new(WebSearchBackend::Custom {
            endpoint: HttpUrl::try_new("https://search.example.com/v1").unwrap(),
            auth: None,
        });
        let custom = resolve_search_backend(
            &custom_cfg,
            &MapKeyProvider::default()
                .with("parallel", "p-key")
                .with("exa", "e-key"),
        )
        .await
        .unwrap();
        assert!(matches!(custom, ResolvedSearchBackend::Custom { .. }));
    }

    #[tokio::test]
    async fn web_search_parallel_formats_request_and_parses_excerpts() {
        let (addr, srv) = spawn_json_server(
            r#"{"search_id":"s_1","results":[{"title":"Current Events Digest","url":"https://news.example.com/today","excerpts":["First verified excerpt.","Second excerpt."]}]}"#,
        )
        .await;
        let endpoint = HttpUrl::try_new(format!("http://{addr}/v1/search")).unwrap();
        let tool = WebSearchTool::new(
            WebSearchConfig::new(WebSearchBackend::Parallel {
                endpoint_override: Some(endpoint),
            })
            .with_http(loopback_http()),
            Arc::new(MapKeyProvider::default().with("parallel", "par_test_secret_99")),
        );
        let out = run_search(
            &tool,
            json!({ "query": "current events today", "max_results": 3 }),
        )
        .await;
        let req = srv.await.unwrap();
        assert!(!out.is_error(), "{}", out.text());
        assert!(req.contains("POST /v1/search HTTP/1.1"), "{req}");
        assert!(
            req.to_ascii_lowercase()
                .contains("x-api-key: par_test_secret_99"),
            "{req}"
        );
        assert!(
            req.contains("\"search_queries\":[\"current events today\"]"),
            "{req}"
        );
        assert!(req.contains("\"max_results\":3"), "{req}");
        assert!(
            out.text().contains("1. Current Events Digest"),
            "{}",
            out.text()
        );
        assert!(
            out.text().contains("URL: https://news.example.com/today"),
            "{}",
            out.text()
        );
        assert!(
            out.text().contains("First verified excerpt."),
            "{}",
            out.text()
        );
    }

    #[tokio::test]
    async fn web_fetch_and_web_search_abort_promptly_on_cancel() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Accept connections and intentionally never respond (simulates stalled upstream).
        let stall_srv = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
                if held.len() >= 2 {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    break;
                }
            }
        });

        let gate: Arc<dyn PolicyGate> = network_gate();

        // 1. WebFetchTool cancels promptly mid-request
        let fetch_tool = WebFetchTool::new(loopback_http());
        let fetch_args = json!({ "url": format!("http://{addr}/slow") });
        let fetch_permit = gate
            .authorize(&fetch_tool.describe(&fetch_args).unwrap())
            .unwrap();
        let (tx1, rx1) = tokio::sync::watch::channel(false);
        let cancel_handle1 = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let _ = tx1.send(true);
        });
        let t0 = std::time::Instant::now();
        let out1 = fetch_tool
            .execute(fetch_args, fetch_permit, Arc::clone(&gate), rx1)
            .await;
        cancel_handle1.await.unwrap();
        assert!(
            out1.is_error() && out1.text().contains("cancelled"),
            "{}",
            out1.text()
        );
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(2),
            "web_fetch stalled: {:?}",
            t0.elapsed()
        );

        // 2. WebSearchTool cancels promptly mid-request
        let search_tool = WebSearchTool::new(
            WebSearchConfig::new(WebSearchBackend::Custom {
                endpoint: HttpUrl::try_new(format!("http://{addr}/search")).unwrap(),
                auth: None,
            })
            .with_http(loopback_http()),
            Arc::new(MapKeyProvider::default()),
        );
        let search_args = json!({ "query": "stalled search" });
        let search_permit = gate
            .authorize(&search_tool.describe(&search_args).unwrap())
            .unwrap();
        let (tx2, rx2) = tokio::sync::watch::channel(false);
        let cancel_handle2 = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            let _ = tx2.send(true);
        });
        let t1 = std::time::Instant::now();
        let out2 = search_tool
            .execute(search_args, search_permit, Arc::clone(&gate), rx2)
            .await;
        cancel_handle2.await.unwrap();
        assert!(
            out2.is_error() && out2.text().contains("cancelled"),
            "{}",
            out2.text()
        );
        assert!(
            t1.elapsed() < std::time::Duration::from_secs(2),
            "web_search stalled: {:?}",
            t1.elapsed()
        );

        stall_srv.abort();
    }

    #[tokio::test]
    async fn web_tool_adapts_schema_enforces_permits_and_dispatches_fetch_and_search() {
        // 1. Fetch-only mode hides `search` from schema and rejects `action="search"`.
        let fetch_only = WebTool::new(WebFetchTool::new(loopback_http()), None);
        assert_eq!(fetch_only.declaration().name, WEB_TOOL_NAME);
        assert!(!fetch_only.search_enabled());
        let fetch_only_props = fetch_only.declaration().parameters["properties"]
            .as_object()
            .unwrap();
        assert!(!fetch_only_props.contains_key("query"));
        assert_eq!(
            fetch_only_props["action"]["enum"],
            json!(["fetch"]),
            "fetch-only schema must not advertise search"
        );
        let err = fetch_only
            .describe(&json!({ "action": "search", "query": "rust" }))
            .unwrap_err();
        assert!(err.to_string().contains("not configured"));

        // Reject cross-action keys on fetch.
        assert!(
            fetch_only
                .describe(&json!({ "action": "fetch", "url": "https://example.com", "query": "x" }))
                .is_err()
        );

        // 2. Full mode advertises both actions and dispatches over loopback HTTP.
        let (addr, srv) = spawn_json_server(
            r#"{"results":[{"title":"Allen Docs","url":"https://example.com/docs","snippet":"Consolidated web tool."}]}"#,
        )
        .await;

        let search_tool = WebSearchTool::new(
            WebSearchConfig::new(WebSearchBackend::Custom {
                endpoint: HttpUrl::try_new(format!("http://{addr}/search")).unwrap(),
                auth: None,
            })
            .with_http(loopback_http()),
            Arc::new(MapKeyProvider::default()),
        );
        let full = WebTool::new(WebFetchTool::new(loopback_http()), Some(search_tool));
        assert!(full.search_enabled());
        assert_eq!(
            full.declaration().parameters["properties"]["action"]["enum"],
            json!(["fetch", "search"])
        );

        let gate: Arc<dyn PolicyGate> = network_gate();
        let search_args =
            json!({ "action": "search", "query": "allen web tool", "max_results": 2 });
        let action = full.describe(&search_args).unwrap();
        let permit = gate.authorize(&action).unwrap();
        let (_tx, cancel) = tokio::sync::watch::channel(false);
        let out = full
            .execute(
                search_args.clone(),
                permit,
                Arc::clone(&gate),
                cancel.clone(),
            )
            .await;
        let _req = srv.await.unwrap();
        assert!(!out.is_error(), "unexpected error: {}", out.text());
        assert!(out.text().contains("1. Allen Docs"), "{}", out.text());

        // Mismatched permit fails closed before inner execution.
        let wrong_action = full
            .describe(&json!({ "action": "search", "query": "other query" }))
            .unwrap();
        let wrong_permit = gate.authorize(&wrong_action).unwrap();
        let denied = full
            .execute(search_args, wrong_permit, Arc::clone(&gate), cancel)
            .await;
        assert!(denied.is_error());
        assert!(denied.text().contains("policy denied web"));
    }
}
