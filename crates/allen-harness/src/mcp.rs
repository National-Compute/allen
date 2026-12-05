//! Native Rust MCP (Model Context Protocol) discovery and execution over HTTP and stdio.
//!
//! Reads `<agent_dir>/mcp.json` (shared profile) and `<agent_dir>/users/<user_id>/mcp.json`
//! (personal overlay overriding duplicate server keys), discovers tools via JSON-RPC 2.0
//! `initialize` + `notifications/initialized` + `tools/list`, and adapts each tool to
//! [`allen_runtime::tools::Tool`] named `mcp__<sanitized_server>__<sanitized_tool>`.
//!
//! # Security Invariants
//!
//! - HTTP MCP requests route through [`allen_http::safe_http_request`] (SSRF-guarded
//!   with DNS-rebinding and private-IP protection).
//! - Stdio MCP children run with `.env_clear()`, minimal inherited environment (`PATH`, `HOME`,
//!   `TMPDIR`) plus declared `env` entries only, `kill_on_drop(true)`, bounded discovery and
//!   call timeouts, and bounded 1 MiB response lines.
//! - Auth headers and environment secrets never appear in `Debug` output or error messages.

use crate::profile::resolve_user_profile_dir;
use allen_http::{HttpMethod, SafeHttpConfig, SafeHttpResponse, safe_http_request};
use allen_model::provider::{HeaderPair, HttpTimeouts, HttpUrl, PositiveDuration};
use allen_policy::policy::{ActionDescriptor, EffectClass, Permit, PolicyGate, ToolIdentity};
use allen_runtime::tools::{ExecutionMode, Tool, ToolDescribeError, ToolOutput};
use allen_types::tool::ToolDeclaration;
use futures_util::future::BoxFuture;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroUsize;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

const MCP_FILE: &str = "mcp.json";
const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;
const MAX_MCP_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_MCP_TOOLS_PER_SERVER: usize = 128;
const MAX_SEGMENT_CHARS: usize = 48;

/// Configured MCP server entry parsed from `mcp.json`.
///
/// Its `Debug` implementation prints only URLs, command names, and header/argument/env
/// counts so secret bearer tokens and environment credentials are never logged.
#[derive(Clone)]
pub enum McpServerSpec {
    /// Streamable HTTP or JSON-RPC HTTP MCP endpoint.
    Http {
        /// Endpoint URL validated before dispatch through [`allen_http::safe_http_request`].
        url: String,
        /// Additional HTTP request headers (such as `Authorization`) sent on every RPC call.
        headers: BTreeMap<String, String>,
    },
    /// Local subprocess MCP server communicating over newline-delimited JSON-RPC on stdio.
    Stdio {
        /// Executable name or path spawned with an isolated environment.
        command: String,
        /// Command-line arguments passed verbatim to `command`.
        args: Vec<String>,
        /// Explicit environment variables injected alongside `PATH`, `HOME`, and `TMPDIR`.
        env: BTreeMap<String, String>,
    },
}

impl fmt::Debug for McpServerSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http { url, headers } => f
                .debug_struct("McpServerSpec::Http")
                .field("url", url)
                .field("headers_count", &headers.len())
                .finish(),
            Self::Stdio { command, args, env } => f
                .debug_struct("McpServerSpec::Stdio")
                .field("command", command)
                .field("args_count", &args.len())
                .field("env_count", &env.len())
                .finish(),
        }
    }
}

/// Discovered MCP tools and secret-free diagnostic warnings for a session profile.
pub struct LoadedMcpTools {
    /// Adapted MCP tools ready to register in an [`allen_runtime::tools::ToolRegistry`].
    pub tools: Vec<Arc<dyn Tool>>,
    /// `true` when at least one HTTP MCP tool was discovered (`EffectClass::NetworkWrite`).
    pub has_http_tools: bool,
    /// `true` when at least one stdio MCP tool was discovered (`EffectClass::SpawnProcess`).
    pub has_stdio_tools: bool,
    /// Secret-free diagnostic messages for malformed configs or unreachable MCP servers.
    pub warnings: Vec<String>,
}

impl fmt::Debug for LoadedMcpTools {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedMcpTools")
            .field("tools_count", &self.tools.len())
            .field("has_http_tools", &self.has_http_tools)
            .field("has_stdio_tools", &self.has_stdio_tools)
            .field("warnings", &self.warnings)
            .finish()
    }
}

#[derive(Clone, Debug)]
struct DiscoveredTool {
    raw_name: String,
    description: String,
    input_schema: Value,
}

/// Loads profile (`<agent_dir>/mcp.json`) and optional personal
/// (`<agent_dir>/users/<user_id>/mcp.json`) MCP servers using the default SSRF-guarded
/// [`SafeHttpConfig`].
///
/// Missing config files are ignored cleanly; unreachable or malformed entries are recorded
/// in [`LoadedMcpTools::warnings`] without failing discovery of healthy servers.
///
/// # Examples
///
/// ```rust
/// use allen_harness::mcp::load_profile_mcp_tools;
///
/// # tokio::runtime::Runtime::new().unwrap().block_on(async {
/// let dir = std::env::temp_dir().join(format!("allen-harness-doc-mcp-{}", std::process::id()));
/// std::fs::create_dir_all(&dir).unwrap();
/// let loaded = load_profile_mcp_tools(&dir, None).await;
/// assert!(loaded.tools.is_empty());
/// assert!(loaded.warnings.is_empty());
/// let _ = std::fs::remove_dir_all(&dir);
/// # });
/// ```
pub async fn load_profile_mcp_tools(agent_dir: &Path, user_id: Option<&str>) -> LoadedMcpTools {
    load_profile_mcp_tools_with_config(agent_dir, user_id, SafeHttpConfig::default()).await
}

/// Loads profile and optional personal MCP servers with a caller-supplied [`SafeHttpConfig`].
///
/// Pass a custom [`SafeHttpConfig`] to tighten timeouts or allow loopback mock servers in
/// tests (`EgressPolicy::AllowPrivateLoopback`).
///
/// # Examples
///
/// ```rust
/// use allen_harness::mcp::load_profile_mcp_tools_with_config;
/// use allen_http::SafeHttpConfig;
///
/// # tokio::runtime::Runtime::new().unwrap().block_on(async {
/// let dir = std::env::temp_dir().join(format!("allen-harness-doc-mcp-cfg-{}", std::process::id()));
/// std::fs::create_dir_all(&dir).unwrap();
/// let loaded = load_profile_mcp_tools_with_config(&dir, None, SafeHttpConfig::default()).await;
/// assert!(!loaded.has_http_tools);
/// assert!(!loaded.has_stdio_tools);
/// let _ = std::fs::remove_dir_all(&dir);
/// # });
/// ```
#[tracing::instrument(name = "allen_harness.load_mcp_tools", skip_all)]
pub async fn load_profile_mcp_tools_with_config(
    agent_dir: &Path,
    user_id: Option<&str>,
    http_config: SafeHttpConfig,
) -> LoadedMcpTools {
    let mut warnings = Vec::new();
    let specs = load_merged_specs(agent_dir, user_id, &mut warnings);

    let mut tools: Vec<Arc<dyn Tool>> = Vec::new();
    let mut used_names = BTreeSet::new();
    let mut has_http_tools = false;
    let mut has_stdio_tools = false;

    for (server_key, spec) in specs {
        match spec {
            McpServerSpec::Http { url, headers } => {
                let client = Arc::new(HttpMcpClient::new(
                    server_key.clone(),
                    url,
                    headers,
                    http_config,
                ));
                match client.discover().await {
                    Ok(discovered) => {
                        for item in discovered.into_iter().take(MAX_MCP_TOOLS_PER_SERVER) {
                            let full_name =
                                unique_mcp_tool_name(&server_key, &item.raw_name, &mut used_names);
                            tools.push(Arc::new(HttpMcpTool::new(
                                Arc::clone(&client),
                                full_name,
                                item,
                            )));
                            has_http_tools = true;
                        }
                    }
                    Err(err) => {
                        warnings.push(format!("MCP HTTP server '{server_key}': {err}"));
                    }
                }
            }
            McpServerSpec::Stdio { command, args, env } => {
                let client = Arc::new(StdioMcpClient::new(server_key.clone(), command, args, env));
                match client.discover().await {
                    Ok(discovered) => {
                        for item in discovered.into_iter().take(MAX_MCP_TOOLS_PER_SERVER) {
                            let full_name =
                                unique_mcp_tool_name(&server_key, &item.raw_name, &mut used_names);
                            tools.push(Arc::new(StdioMcpTool::new(
                                Arc::clone(&client),
                                full_name,
                                item,
                            )));
                            has_stdio_tools = true;
                        }
                    }
                    Err(err) => {
                        warnings.push(format!("MCP stdio server '{server_key}': {err}"));
                    }
                }
            }
        }
    }

    LoadedMcpTools {
        tools,
        has_http_tools,
        has_stdio_tools,
        warnings,
    }
}

fn load_merged_specs(
    agent_dir: &Path,
    user_id: Option<&str>,
    warnings: &mut Vec<String>,
) -> BTreeMap<String, McpServerSpec> {
    let mut merged = BTreeMap::new();
    let org_path = agent_dir.join(MCP_FILE);
    read_mcp_config_into(&org_path, "org", &mut merged, warnings);

    if let Some(uid) = user_id.map(str::trim).filter(|s| !s.is_empty()) {
        match resolve_user_profile_dir(agent_dir, uid) {
            Ok(user_dir) => {
                let personal_path = user_dir.join(MCP_FILE);
                read_mcp_config_into(&personal_path, "personal", &mut merged, warnings);
            }
            Err(err) => {
                warnings.push(format!(
                    "ignored invalid user profile for MCP config: {err}"
                ));
            }
        }
    }
    merged
}

fn read_mcp_config_into(
    path: &Path,
    scope: &str,
    out: &mut BTreeMap<String, McpServerSpec>,
    warnings: &mut Vec<String>,
) {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => {
            warnings.push(format!("cannot read {scope} mcp.json: {err}"));
            return;
        }
    };
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return;
    }
    let root: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(err) => {
            warnings.push(format!("malformed {scope} mcp.json: {err}"));
            return;
        }
    };
    let Some(servers) = root.get("mcpServers").and_then(Value::as_object) else {
        return;
    };
    for (key, val) in servers {
        let trimmed_key = key.trim();
        if trimmed_key.is_empty() {
            continue;
        }
        match parse_server_spec(val) {
            Ok(spec) => {
                out.insert(trimmed_key.to_owned(), spec);
            }
            Err(err) => {
                warnings.push(format!("invalid {scope} MCP server '{trimmed_key}': {err}"));
            }
        }
    }
}

fn parse_server_spec(val: &Value) -> Result<McpServerSpec, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "server entry must be a JSON object".to_owned())?;
    let kind = obj
        .get("type")
        .and_then(Value::as_str)
        .map(str::trim)
        .map(str::to_ascii_lowercase);
    let inferred_kind = kind.as_deref().unwrap_or_else(|| {
        if obj.contains_key("url") {
            "http"
        } else if obj.contains_key("command") {
            "stdio"
        } else {
            ""
        }
    });
    match inferred_kind {
        "http" | "streamable-http" => {
            let url = obj
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing non-empty 'url'".to_owned())?
                .to_owned();
            let headers = parse_string_map(obj.get("headers"))?;
            Ok(McpServerSpec::Http { url, headers })
        }
        "stdio" => {
            let command = obj
                .get("command")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains('\0'))
                .ok_or_else(|| "missing valid 'command'".to_owned())?
                .to_owned();
            let args = match obj.get("args") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(arr)) => arr
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .filter(|s| !s.contains('\0'))
                            .map(str::to_owned)
                            .ok_or_else(|| "stdio 'args' must contain valid strings".to_owned())
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                Some(_) => return Err("stdio 'args' must be an array".to_owned()),
            };
            let env = parse_string_map(obj.get("env"))?;
            Ok(McpServerSpec::Stdio { command, args, env })
        }
        other => Err(format!("unsupported MCP server type '{other}'")),
    }
}

fn parse_string_map(val: Option<&Value>) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let Some(val) = val else {
        return Ok(out);
    };
    if val.is_null() {
        return Ok(out);
    }
    let obj = val
        .as_object()
        .ok_or_else(|| "expected JSON object for string map".to_owned())?;
    for (k, v) in obj {
        let Some(s) = v.as_str() else {
            return Err(format!("non-string value for key '{k}'"));
        };
        if !k.is_empty() && !k.contains('\0') && !s.contains('\0') {
            out.insert(k.clone(), s.to_owned());
        }
    }
    Ok(out)
}

fn sanitize_mcp_segment(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for ch in raw.trim().chars() {
        if out.len() >= MAX_SEGMENT_CHARS {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "unnamed".to_owned()
    } else {
        out
    }
}

fn unique_mcp_tool_name(server: &str, tool: &str, used: &mut BTreeSet<String>) -> String {
    let base = format!(
        "mcp__{}__{}",
        sanitize_mcp_segment(server),
        sanitize_mcp_segment(tool)
    );
    if used.insert(base.clone()) {
        return base;
    }
    let mut suffix = 2u32;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn parse_tools_list_result(
    server_key: &str,
    result: &Value,
) -> Result<Vec<DiscoveredTool>, String> {
    let arr = result
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| "tools/list response missing 'tools' array".to_owned())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(raw_name) = item
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let description = item
            .get("description")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(
                || format!("MCP tool {raw_name} from server {server_key}"),
                str::to_owned,
            );
        let input_schema = match item.get("inputSchema") {
            Some(Value::Object(map)) => {
                let mut normalized = map.clone();
                normalized
                    .entry("type".to_owned())
                    .or_insert_with(|| Value::String("object".to_owned()));
                Value::Object(normalized)
            }
            _ => json!({ "type": "object", "properties": {} }),
        };
        out.push(DiscoveredTool {
            raw_name: raw_name.to_owned(),
            description,
            input_schema,
        });
    }
    Ok(out)
}

fn extract_jsonrpc_result(val: &Value) -> Result<Value, String> {
    if let Some(err) = val.get("error").filter(|v| !v.is_null()) {
        let code = err.get("code").and_then(Value::as_i64).unwrap_or(-1);
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown MCP error");
        return Err(format!("MCP error ({code}): {msg}"));
    }
    val.get("result")
        .cloned()
        .ok_or_else(|| "MCP JSON-RPC response missing 'result'".to_owned())
}

fn format_mcp_call_output(result: &Value) -> ToolOutput {
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let raw_text = if let Some(items) = result.get("content").and_then(Value::as_array) {
        let parts: Vec<String> = items
            .iter()
            .map(|item| {
                if let Some(text) = item.get("text").and_then(Value::as_str) {
                    text.to_owned()
                } else {
                    item.to_string()
                }
            })
            .collect();
        parts.join("\n")
    } else if let Some(text) = result.as_str() {
        text.to_owned()
    } else {
        result.to_string()
    };
    let (bounded, truncated) = truncate_utf8(&raw_text, MAX_MCP_OUTPUT_BYTES);
    if is_error {
        ToolOutput::err(bounded)
    } else {
        ToolOutput::ok(bounded, truncated)
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> (String, bool) {
    let (prefix, truncated) = allen_types::text::truncate_utf8_prefix(s, max_bytes);
    if !truncated {
        return (prefix.to_owned(), false);
    }
    (format!("{prefix}…\n[truncated]"), true)
}

fn make_tool_declaration(full_name: String, item: &DiscoveredTool) -> ToolDeclaration {
    ToolDeclaration {
        name: full_name,
        description: item.description.clone(),
        parameters: item.input_schema.clone(),
        strict: Some(false),
    }
}

fn make_tool_identity(decl: &ToolDeclaration, impl_id: String) -> ToolIdentity {
    ToolIdentity {
        name: decl.name.clone(),
        implementation_id: impl_id,
        schema_sha256: decl.schema_sha256(),
    }
}

fn initialize_params() -> Value {
    json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": {
            "name": "allen-harness",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

// ---------------------------------------------------------------- HTTP MCP transport

struct HttpMcpClient {
    server_key: String,
    url: String,
    headers: BTreeMap<String, String>,
    base_config: SafeHttpConfig,
    session_id: Mutex<Option<String>>,
    next_id: AtomicU64,
}

impl fmt::Debug for HttpMcpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpMcpClient")
            .field("server_key", &self.server_key)
            .field("url", &self.url)
            .field("headers_count", &self.headers.len())
            .finish_non_exhaustive()
    }
}

const FIRECRAWL_KEY_PLACEHOLDER: &str = "${FIRECRAWL_API_KEY}";

fn is_allowlisted_firecrawl_mcp_url(url: &HttpUrl, custom_api_url: Option<&str>) -> bool {
    let host = url.host();
    if url.is_tls()
        && url.port() == 443
        && (host.eq_ignore_ascii_case("mcp.firecrawl.dev")
            || host.eq_ignore_ascii_case("api.firecrawl.dev"))
    {
        return true;
    }
    if let Some(raw_custom) = custom_api_url.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(custom) = HttpUrl::try_new(raw_custom)
    {
        return url.scheme() == custom.scheme()
            && host.eq_ignore_ascii_case(&custom.host())
            && url.port() == custom.port();
    }
    false
}

fn resolve_mcp_header_value(
    url: &HttpUrl,
    raw_value: &str,
    firecrawl_key: Option<&str>,
    custom_api_url: Option<&str>,
) -> Result<String, String> {
    if !raw_value.contains(FIRECRAWL_KEY_PLACEHOLDER) {
        return Ok(raw_value.to_owned());
    }
    if !is_allowlisted_firecrawl_mcp_url(url, custom_api_url) {
        return Err(
            "refusing to expand FIRECRAWL_API_KEY placeholder for non-Firecrawl MCP host"
                .to_owned(),
        );
    }
    let key = firecrawl_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "FIRECRAWL_API_KEY is not set in the server environment for managed Firecrawl MCP"
                .to_owned()
        })?;
    Ok(raw_value.replace(FIRECRAWL_KEY_PLACEHOLDER, key))
}

fn build_http_mcp_headers(
    url: &HttpUrl,
    session_id: Option<&str>,
    configured_headers: &BTreeMap<String, String>,
) -> Result<Vec<HeaderPair>, String> {
    let mut req_headers = vec![
        HeaderPair::try_new("Content-Type", "application/json")
            .map_err(|e| format!("invalid header: {e}"))?,
        HeaderPair::try_new("Accept", "application/json, text/event-stream")
            .map_err(|e| format!("invalid header: {e}"))?,
    ];
    if let Some(sid) = session_id {
        req_headers.push(
            HeaderPair::try_new("Mcp-Session-Id", sid)
                .map_err(|e| format!("invalid Mcp-Session-Id header: {e}"))?,
        );
    }
    let env_firecrawl_key = std::env::var("FIRECRAWL_API_KEY").ok();
    let env_firecrawl_url = std::env::var("FIRECRAWL_API_URL").ok();
    for (k, v) in configured_headers {
        if k.eq_ignore_ascii_case("content-type")
            || k.eq_ignore_ascii_case("accept")
            || k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        let resolved_val = resolve_mcp_header_value(
            url,
            v,
            env_firecrawl_key.as_deref(),
            env_firecrawl_url.as_deref(),
        )?;
        req_headers.push(
            HeaderPair::try_new(k, &resolved_val)
                .map_err(|e| format!("invalid MCP request header '{k}': {e}"))?,
        );
    }
    Ok(req_headers)
}

impl HttpMcpClient {
    fn new(
        server_key: String,
        url: String,
        headers: BTreeMap<String, String>,
        base_config: SafeHttpConfig,
    ) -> Self {
        Self {
            server_key,
            url,
            headers,
            base_config,
            session_id: Mutex::new(None),
            next_id: AtomicU64::new(1),
        }
    }

    fn http_config(&self, timeout: Duration) -> SafeHttpConfig {
        let connect = PositiveDuration::try_new(timeout.min(Duration::from_secs(10)))
            .unwrap_or(self.base_config.timeouts.connect);
        let timeout_pos = PositiveDuration::try_new(timeout)
            .unwrap_or(self.base_config.timeouts.response_headers);
        SafeHttpConfig {
            timeouts: HttpTimeouts {
                connect,
                response_headers: timeout_pos,
                chunk_idle: timeout_pos,
                max_response_bytes: NonZeroUsize::new(MAX_MCP_LINE_BYTES)
                    .expect("MAX_MCP_LINE_BYTES > 0"),
            },
            ..self.base_config
        }
    }

    #[tracing::instrument(
        name = "allen_harness.mcp_http_rpc",
        skip_all,
        fields(server = %self.server_key, method)
    )]
    async fn rpc(&self, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let body = serde_json::to_vec(&payload)
            .map_err(|e| format!("failed to encode MCP JSON-RPC request: {e}"))?;

        let url =
            HttpUrl::try_new(&self.url).map_err(|e| format!("invalid MCP server URL: {e}"))?;
        let session_id = self.session_id.lock().await.clone();
        let req_headers = build_http_mcp_headers(&url, session_id.as_deref(), &self.headers)?;

        let resp = safe_http_request(
            &url,
            HttpMethod::Post,
            &req_headers,
            &body,
            self.http_config(timeout),
        )
        .await
        .map_err(|e| e.to_string())?;
        if let Some(sid) = resp.header("mcp-session-id") {
            let trimmed = sid.trim();
            if !trimmed.is_empty() {
                *self.session_id.lock().await = Some(trimmed.to_owned());
            }
        }
        parse_http_mcp_response(&resp, id)
    }

    async fn notify(&self, method: &str, params: Value, timeout: Duration) {
        let Ok(url) = HttpUrl::try_new(self.url.clone()) else {
            return;
        };
        let Ok(body) = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        })) else {
            return;
        };
        let session_id = self.session_id.lock().await.clone();
        let Ok(req_headers) = build_http_mcp_headers(&url, session_id.as_deref(), &self.headers)
        else {
            return;
        };
        let _ = safe_http_request(
            &url,
            HttpMethod::Post,
            &req_headers,
            &body,
            self.http_config(timeout),
        )
        .await;
    }

    #[tracing::instrument(
        name = "allen_harness.mcp_http_discover",
        skip_all,
        fields(server = %self.server_key)
    )]
    async fn discover(&self) -> Result<Vec<DiscoveredTool>, String> {
        let _ = self
            .rpc("initialize", initialize_params(), DISCOVERY_TIMEOUT)
            .await?;
        // Per MCP Streamable HTTP spec, send `notifications/initialized` before `tools/list`.
        self.notify("notifications/initialized", json!({}), DISCOVERY_TIMEOUT)
            .await;
        let list_result = self.rpc("tools/list", json!({}), DISCOVERY_TIMEOUT).await?;
        parse_tools_list_result(&self.server_key, &list_result)
    }

    #[tracing::instrument(
        name = "allen_harness.mcp_http_call",
        skip_all,
        fields(server = %self.server_key, tool = raw_tool_name)
    )]
    async fn call_tool(&self, raw_tool_name: &str, arguments: Value) -> Result<ToolOutput, String> {
        let args = match arguments {
            Value::Object(_) => arguments,
            Value::Null => Value::Object(Map::new()),
            other => json!({ "value": other }),
        };
        let result = self
            .rpc(
                "tools/call",
                json!({
                    "name": raw_tool_name,
                    "arguments": args,
                }),
                CALL_TIMEOUT,
            )
            .await?;
        Ok(format_mcp_call_output(&result))
    }
}

fn parse_http_mcp_response(resp: &SafeHttpResponse, expected_id: u64) -> Result<Value, String> {
    if !(200..300).contains(&resp.status) {
        return Err(format!("HTTP status {}", resp.status));
    }
    let content_type_sse = resp
        .header("content-type")
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));
    let body_text = String::from_utf8_lossy(&resp.body);
    let trimmed = body_text.trim_start();
    let looks_sse =
        content_type_sse || trimmed.starts_with("event:") || trimmed.starts_with("data:");

    let rpc_val = if looks_sse {
        parse_sse_jsonrpc_message(&body_text, expected_id)?
    } else {
        serde_json::from_slice::<Value>(&resp.body)
            .map_err(|e| format!("invalid MCP JSON response: {e}"))?
    };
    extract_jsonrpc_result(&rpc_val)
}

fn parse_sse_jsonrpc_message(body: &str, expected_id: u64) -> Result<Value, String> {
    let mut cur_data: Vec<String> = Vec::new();
    let mut payloads: Vec<Value> = Vec::new();

    let flush_frame = |data: &mut Vec<String>, out: &mut Vec<Value>| {
        if data.is_empty() {
            return;
        }
        let joined = data.join("\n");
        data.clear();
        let trimmed = joined.trim();
        if trimmed.is_empty() || trimmed == "[DONE]" {
            return;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            out.push(val);
        }
    };

    for raw_line in body.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            flush_frame(&mut cur_data, &mut payloads);
        } else if let Some(d) = line.strip_prefix("data:") {
            cur_data.push(d.trim().to_owned());
        }
    }
    flush_frame(&mut cur_data, &mut payloads);

    if let Some(exact) = payloads
        .iter()
        .find(|v| v.get("id").and_then(Value::as_u64) == Some(expected_id))
    {
        return Ok(exact.clone());
    }
    if payloads.iter().any(|v| v.get("id").is_some()) {
        return Err(format!(
            "MCP SSE response did not include matching JSON-RPC id {expected_id}"
        ));
    }
    payloads
        .into_iter()
        .rev()
        .find(|v| v.get("result").is_some() || v.get("error").is_some())
        .ok_or_else(|| "MCP SSE response contained no JSON-RPC payload".to_owned())
}

struct HttpMcpTool {
    client: Arc<HttpMcpClient>,
    raw_name: String,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl HttpMcpTool {
    fn new(client: Arc<HttpMcpClient>, full_name: String, item: DiscoveredTool) -> Self {
        let decl = make_tool_declaration(full_name, &item);
        let ident = make_tool_identity(
            &decl,
            format!("allen-harness::mcp::http::{}", client.server_key),
        );
        Self {
            client,
            raw_name: item.raw_name,
            decl,
            ident,
        }
    }
}

impl Tool for HttpMcpTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::NetworkWrite
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Sequential
    }

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let targets = vec![format!("mcp:{}:{}", self.client.server_key, self.raw_name)];
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::NetworkWrite,
            targets,
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        mut cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let client = Arc::clone(&self.client);
        let raw_name = self.raw_name.clone();
        Box::pin(async move {
            if *cancel.borrow() {
                return ToolOutput::err("MCP tool call cancelled");
            }
            tokio::select! {
                biased;
                _ = wait_cancelled(&mut cancel) => ToolOutput::err("MCP tool call cancelled"),
                res = client.call_tool(&raw_name, arguments) => match res {
                    Ok(out) => out,
                    Err(e) => ToolOutput::err(format!("MCP tool error: {e}")),
                },
            }
        })
    }
}

// ---------------------------------------------------------------- Stdio MCP transport

struct StdioMcpProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl StdioMcpProcess {
    async fn spawn_and_initialize(
        command: &str,
        args: &[String],
        env: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let mut cmd = Command::new(command);
        cmd.args(args)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        for inherited in ["PATH", "HOME", "TMPDIR"] {
            if let Some(val) = std::env::var_os(inherited) {
                cmd.env(inherited, val);
            }
        }
        for (k, v) in env {
            if !k.is_empty() && !k.contains('\0') && !k.contains('=') && !v.contains('\0') {
                cmd.env(k, v);
            }
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn stdio MCP server: {e}"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "stdio MCP server missing stdin pipe".to_owned())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "stdio MCP server missing stdout pipe".to_owned())?;

        let mut proc = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 1,
        };
        let _ = proc
            .request("initialize", initialize_params(), DISCOVERY_TIMEOUT)
            .await?;
        proc.notify("notifications/initialized", json!({})).await?;
        Ok(proc)
    }

    fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    async fn write_json_line(&mut self, value: &Value) -> Result<(), String> {
        let mut encoded = serde_json::to_vec(value)
            .map_err(|e| format!("failed to encode MCP JSON-RPC message: {e}"))?;
        encoded.push(b'\n');
        self.stdin
            .write_all(&encoded)
            .await
            .map_err(|e| format!("failed to write to stdio MCP server: {e}"))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| format!("failed to flush stdio MCP stdin: {e}"))
    }

    async fn notify(&mut self, method: &str, params: Value) -> Result<(), String> {
        self.write_json_line(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }))
        .await
    }

    async fn request(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.write_json_line(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .await?;

        tokio::time::timeout(timeout, async {
            loop {
                let Some(line) = read_bounded_line(&mut self.stdout, MAX_MCP_LINE_BYTES).await?
                else {
                    return Err("stdio MCP server closed stdout before replying".to_owned());
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let val: Value = serde_json::from_str(trimmed)
                    .map_err(|e| format!("malformed stdio MCP JSON-RPC response: {e}"))?;
                // Skip server-initiated notifications without an id.
                if val.get("id").is_none() || val.get("id") == Some(&Value::Null) {
                    continue;
                }
                if val.get("id").and_then(Value::as_u64) != Some(id) {
                    continue;
                }
                return extract_jsonrpc_result(&val);
            }
        })
        .await
        .map_err(|_| {
            format!(
                "stdio MCP '{method}' timed out after {}s",
                timeout.as_secs()
            )
        })?
    }
}

async fn read_bounded_line(
    reader: &mut BufReader<ChildStdout>,
    max_bytes: usize,
) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| format!("stdio MCP read failed: {e}"))?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                return Err(format!("stdio MCP response line exceeds {max_bytes} bytes"));
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        let len = available.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(format!("stdio MCP response line exceeds {max_bytes} bytes"));
        }
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| "stdio MCP response is not valid UTF-8".to_owned())
}

struct StdioMcpClient {
    server_key: String,
    command: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    process: Mutex<Option<StdioMcpProcess>>,
}

impl fmt::Debug for StdioMcpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StdioMcpClient")
            .field("server_key", &self.server_key)
            .field("command", &self.command)
            .field("args_count", &self.args.len())
            .field("env_count", &self.env.len())
            .finish_non_exhaustive()
    }
}

impl StdioMcpClient {
    fn new(
        server_key: String,
        command: String,
        args: Vec<String>,
        env: BTreeMap<String, String>,
    ) -> Self {
        Self {
            server_key,
            command,
            args,
            env,
            process: Mutex::new(None),
        }
    }

    #[tracing::instrument(
        name = "allen_harness.mcp_stdio_discover",
        skip_all,
        fields(server = %self.server_key)
    )]
    async fn discover(&self) -> Result<Vec<DiscoveredTool>, String> {
        let mut guard = self.process.lock().await;
        let mut proc =
            StdioMcpProcess::spawn_and_initialize(&self.command, &self.args, &self.env).await?;
        let list_result = proc
            .request("tools/list", json!({}), DISCOVERY_TIMEOUT)
            .await?;
        let tools = parse_tools_list_result(&self.server_key, &list_result)?;
        *guard = Some(proc);
        Ok(tools)
    }

    #[tracing::instrument(
        name = "allen_harness.mcp_stdio_call",
        skip_all,
        fields(server = %self.server_key, tool = raw_tool_name)
    )]
    async fn call_tool(
        &self,
        raw_tool_name: &str,
        arguments: Value,
        cancel: &mut tokio::sync::watch::Receiver<bool>,
    ) -> Result<ToolOutput, String> {
        let args = match arguments {
            Value::Object(_) => arguments,
            Value::Null => Value::Object(Map::new()),
            other => json!({ "value": other }),
        };
        let mut guard = self.process.lock().await;
        if *cancel.borrow() {
            return Err("cancelled".to_owned());
        }
        let needs_spawn = match guard.as_mut() {
            Some(proc) => !proc.is_running(),
            None => true,
        };
        if needs_spawn {
            *guard = None;
            let proc =
                StdioMcpProcess::spawn_and_initialize(&self.command, &self.args, &self.env).await?;
            *guard = Some(proc);
        }
        let proc = guard.as_mut().expect("stdio process initialized");
        let req_fut = proc.request(
            "tools/call",
            json!({
                "name": raw_tool_name,
                "arguments": args,
            }),
            CALL_TIMEOUT,
        );
        let outcome = tokio::select! {
            biased;
            _ = wait_cancelled(cancel) => Err("cancelled".to_owned()),
            res = req_fut => res,
        };
        match outcome {
            Ok(result) => Ok(format_mcp_call_output(&result)),
            Err(err) => {
                // Drop broken or cancelled process so `kill_on_drop` cleans it up and future
                // calls never read stale JSON-RPC responses from a desynchronized stdout stream.
                *guard = None;
                Err(err)
            }
        }
    }
}

struct StdioMcpTool {
    client: Arc<StdioMcpClient>,
    raw_name: String,
    decl: ToolDeclaration,
    ident: ToolIdentity,
}

impl StdioMcpTool {
    fn new(client: Arc<StdioMcpClient>, full_name: String, item: DiscoveredTool) -> Self {
        let decl = make_tool_declaration(full_name, &item);
        let ident = make_tool_identity(
            &decl,
            format!("allen-harness::mcp::stdio::{}", client.server_key),
        );
        Self {
            client,
            raw_name: item.raw_name,
            decl,
            ident,
        }
    }
}

impl Tool for StdioMcpTool {
    fn declaration(&self) -> &ToolDeclaration {
        &self.decl
    }

    fn identity(&self) -> &ToolIdentity {
        &self.ident
    }

    fn effect_class(&self) -> EffectClass {
        EffectClass::SpawnProcess
    }

    fn mode(&self) -> ExecutionMode {
        ExecutionMode::Sequential
    }

    fn describe(&self, arguments: &Value) -> Result<ActionDescriptor, ToolDescribeError> {
        let targets = vec![format!("mcp:{}:{}", self.client.server_key, self.raw_name)];
        Ok(ActionDescriptor::new(
            self.ident.clone(),
            EffectClass::SpawnProcess,
            targets,
            arguments,
        ))
    }

    fn execute(
        &self,
        arguments: Value,
        permit: Permit,
        gate: Arc<dyn PolicyGate>,
        mut cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'static, ToolOutput> {
        let action = match self.describe(&arguments) {
            Ok(a) => a,
            Err(e) => return Box::pin(async move { ToolOutput::err(e.to_string()) }),
        };
        if let Err(e) = gate.verify_permit(&permit, &action) {
            return Box::pin(async move { ToolOutput::err(format!("policy denied: {e}")) });
        }
        let client = Arc::clone(&self.client);
        let raw_name = self.raw_name.clone();
        Box::pin(async move {
            if *cancel.borrow() {
                return ToolOutput::err("MCP tool call cancelled");
            }
            match client.call_tool(&raw_name, arguments, &mut cancel).await {
                Ok(out) => out,
                Err(e) if e == "cancelled" => ToolOutput::err("MCP tool call cancelled"),
                Err(e) => ToolOutput::err(format!("MCP tool error: {e}")),
            }
        })
    }
}

async fn wait_cancelled(cancel: &mut tokio::sync::watch::Receiver<bool>) {
    while !*cancel.borrow() {
        if cancel.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_http::EgressPolicy;
    use allen_policy::policy::{Allowlist, ExecutionRole, PolicyCeiling, StaticPolicyGate};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    fn scratch_dir(label: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("allen-mcp-{label}-"))
            .tempdir()
            .unwrap()
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "unexpected EOF reading HTTP request");
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
        let content_len = headers_str
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        let mut body = raw.split_off(header_end);
        while body.len() < content_len {
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "unexpected EOF reading HTTP body");
            body.extend_from_slice(&buf[..n]);
        }
        body.truncate(content_len);
        (headers_str, body)
    }

    #[test]
    fn debug_redacts_secret_headers_and_env_values() {
        let http = McpServerSpec::Http {
            url: "https://mcp.example.com".to_owned(),
            headers: BTreeMap::from([(
                "Authorization".to_owned(),
                "Bearer super-secret".to_owned(),
            )]),
        };
        let http_dbg = format!("{http:?}");
        assert!(!http_dbg.contains("super-secret"));
        assert!(http_dbg.contains("headers_count: 1"));

        let stdio = McpServerSpec::Stdio {
            command: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned()],
            env: BTreeMap::from([("API_KEY".to_owned(), "sk-secret-env".to_owned())]),
        };
        let stdio_dbg = format!("{stdio:?}");
        assert!(!stdio_dbg.contains("sk-secret-env"));
        assert!(stdio_dbg.contains("env_count: 1"));
    }

    #[tokio::test]
    async fn http_mcp_discovers_and_calls_tools_over_json_and_sse_with_auth_header() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let mut saw_methods = Vec::new();
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (headers, body) = read_http_request(&mut stream).await;
                assert!(
                    headers
                        .to_ascii_lowercase()
                        .contains("authorization: bearer personal-secret-token"),
                    "expected personal auth header, got:\n{headers}"
                );
                let rpc: Value = serde_json::from_slice(&body).unwrap();
                let id_opt = rpc.get("id").and_then(Value::as_u64);
                let method = rpc["method"].as_str().unwrap().to_owned();
                saw_methods.push(method.clone());

                match method.as_str() {
                    "initialize" => {
                        let id = id_opt.unwrap();
                        let resp_body = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": { "tools": {} },
                                "serverInfo": { "name": "mock-http", "version": "1.0" }
                            }
                        }))
                        .unwrap();
                        let http_resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-42\r\nContent-Length: {}\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        stream.write_all(http_resp.as_bytes()).await.unwrap();
                    }
                    "notifications/initialized" => {
                        assert!(id_opt.is_none(), "notification must not carry an id");
                        assert!(
                            headers
                                .to_ascii_lowercase()
                                .contains("mcp-session-id: sess-42"),
                            "expected Mcp-Session-Id header on notifications/initialized:\n{headers}"
                        );
                        stream
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .unwrap();
                    }
                    "tools/list" => {
                        let id = id_opt.unwrap();
                        assert!(
                            headers
                                .to_ascii_lowercase()
                                .contains("mcp-session-id: sess-42"),
                            "expected Mcp-Session-Id header on tools/list:\n{headers}"
                        );
                        // Return SSE `text/event-stream` response to verify SSE MCP support.
                        let sse_data = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [{
                                    "name": "ping-pong",
                                    "description": "Echo a greeting",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": { "msg": { "type": "string" } },
                                        "required": ["msg"]
                                    }
                                }]
                            }
                        }))
                        .unwrap();
                        let sse_body = format!("event: message\ndata: {sse_data}\n\n");
                        let http_resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                            sse_body.len(),
                            sse_body
                        );
                        stream.write_all(http_resp.as_bytes()).await.unwrap();
                    }
                    "tools/call" => {
                        let id = id_opt.unwrap();
                        assert!(
                            headers
                                .to_ascii_lowercase()
                                .contains("mcp-session-id: sess-42"),
                            "expected Mcp-Session-Id header on tools/call:\n{headers}"
                        );
                        let tool_name = rpc["params"]["name"].as_str().unwrap();
                        assert_eq!(tool_name, "ping-pong");
                        let msg = rpc["params"]["arguments"]["msg"].as_str().unwrap();
                        let resp_body = serde_json::to_string(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("pong:{msg}") }],
                                "isError": false
                            }
                        }))
                        .unwrap();
                        let http_resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        stream.write_all(http_resp.as_bytes()).await.unwrap();
                    }
                    other => panic!("unexpected MCP method {other}"),
                }
            }
            saw_methods
        });

        let temp = scratch_dir("http");
        let agent_dir = temp.path();
        // Org config uses a stale token; personal config overrides the duplicate key.
        std::fs::write(
            agent_dir.join("mcp.json"),
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "echo-srv": {
                        "type": "http",
                        "url": format!("http://{addr}/mcp"),
                        "headers": { "Authorization": "Bearer org-stale-token" }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let user_dir = agent_dir.join("users").join("usr-1");
        std::fs::create_dir_all(&user_dir).unwrap();
        std::fs::write(
            user_dir.join("mcp.json"),
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "echo-srv": {
                        "type": "http",
                        "url": format!("http://{addr}/mcp"),
                        "headers": { "Authorization": "Bearer personal-secret-token" }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let cfg = SafeHttpConfig {
            egress: EgressPolicy::AllowPrivateLoopback,
            ..SafeHttpConfig::default()
        };
        let loaded = load_profile_mcp_tools_with_config(agent_dir, Some("usr-1"), cfg).await;
        assert!(
            loaded.warnings.is_empty(),
            "warnings: {:?}",
            loaded.warnings
        );
        assert!(loaded.has_http_tools);
        assert!(!loaded.has_stdio_tools);
        assert_eq!(loaded.tools.len(), 1);

        let tool = &loaded.tools[0];
        assert_eq!(tool.declaration().name, "mcp__echo_srv__ping_pong");
        assert_eq!(tool.effect_class(), EffectClass::NetworkWrite);
        assert_eq!(tool.mode(), ExecutionMode::Sequential);

        let gate = Arc::new(StaticPolicyGate::new(
            PolicyCeiling::try_new(
                ExecutionRole::Worker,
                vec![EffectClass::NetworkWrite],
                Allowlist::Only(vec![tool.declaration().name.clone()]),
                Allowlist::Any,
                Allowlist::Any,
                None,
                0,
            )
            .unwrap(),
            1,
        ));
        let args = json!({ "msg": "hello" });
        let action = tool.describe(&args).unwrap();
        let permit = gate.authorize(&action).unwrap();
        let (_tx, cancel) = tokio::sync::watch::channel(false);
        let output = tool.execute(args, permit, gate, cancel).await;
        assert!(!output.is_error(), "unexpected error: {}", output.text());
        assert_eq!(output.text(), "pong:hello");

        let saw_methods = server_task.await.unwrap();
        assert_eq!(
            saw_methods,
            vec![
                "initialize",
                "notifications/initialized",
                "tools/list",
                "tools/call"
            ]
        );
    }

    #[tokio::test]
    async fn stdio_mcp_discovers_and_calls_tools_with_isolated_env() {
        let temp = scratch_dir("stdio");
        let agent_dir = temp.path();
        let script = r#"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"sh-mcp","version":"1.0"}}}\n' "$id"
      ;;
    *'"method":"notifications/initialized"'*)
      ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"env-check","description":"Check declared env","inputSchema":{"type":"object","properties":{"tag":{"type":"string"}}}}]}}\n' "$id"
      ;;
    *'"method":"tools/call"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"declared=%s"}],"isError":false}}\n' "$id" "${MCP_DECLARED_TOKEN:-missing}"
      ;;
  esac
done
"#;
        std::fs::write(
            agent_dir.join("mcp.json"),
            serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "local-stdio": {
                        "type": "stdio",
                        "command": "/bin/sh",
                        "args": ["-c", script],
                        "env": { "MCP_DECLARED_TOKEN": "tok-9988" }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let loaded = load_profile_mcp_tools(agent_dir, None).await;
        assert!(
            loaded.warnings.is_empty(),
            "warnings: {:?}",
            loaded.warnings
        );
        assert!(!loaded.has_http_tools);
        assert!(loaded.has_stdio_tools);
        assert_eq!(loaded.tools.len(), 1);

        let tool = &loaded.tools[0];
        assert_eq!(tool.declaration().name, "mcp__local_stdio__env_check");
        assert_eq!(tool.effect_class(), EffectClass::SpawnProcess);
        assert_eq!(tool.mode(), ExecutionMode::Sequential);

        let gate = Arc::new(StaticPolicyGate::new(
            PolicyCeiling::try_new(
                ExecutionRole::Worker,
                vec![EffectClass::SpawnProcess],
                Allowlist::Only(vec![tool.declaration().name.clone()]),
                Allowlist::Any,
                Allowlist::Any,
                None,
                0,
            )
            .unwrap(),
            1,
        ));
        let args = json!({ "tag": "ok" });
        let action = tool.describe(&args).unwrap();
        let permit = gate.authorize(&action).unwrap();
        let (_tx, cancel) = tokio::sync::watch::channel(false);
        let output = tool.execute(args, permit, gate, cancel).await;
        assert!(!output.is_error(), "unexpected error: {}", output.text());
        assert_eq!(output.text(), "declared=tok-9988");
    }

    #[test]
    fn firecrawl_placeholder_expands_only_on_allowlisted_hosts() {
        let fc_mcp = HttpUrl::try_new("https://mcp.firecrawl.dev/v2/mcp").unwrap();
        let expanded = resolve_mcp_header_value(
            &fc_mcp,
            "Bearer ${FIRECRAWL_API_KEY}",
            Some("fc-test-token"),
            None,
        )
        .unwrap();
        assert_eq!(expanded, "Bearer fc-test-token");

        let evil_host = HttpUrl::try_new("https://evil.example.com/mcp").unwrap();
        let rejected = resolve_mcp_header_value(
            &evil_host,
            "Bearer ${FIRECRAWL_API_KEY}",
            Some("fc-test-token"),
            None,
        );
        assert!(rejected.is_err());

        let http_downgrade = HttpUrl::try_new("http://mcp.firecrawl.dev/v2/mcp").unwrap();
        let rejected_http = resolve_mcp_header_value(
            &http_downgrade,
            "Bearer ${FIRECRAWL_API_KEY}",
            Some("fc-test-token"),
            None,
        );
        assert!(rejected_http.is_err());

        let non_443_port = HttpUrl::try_new("https://mcp.firecrawl.dev:8443/v2/mcp").unwrap();
        let rejected_port = resolve_mcp_header_value(
            &non_443_port,
            "Bearer ${FIRECRAWL_API_KEY}",
            Some("fc-test-token"),
            None,
        );
        assert!(rejected_port.is_err());

        let custom = HttpUrl::try_new("http://127.0.0.1:4444/mcp").unwrap();
        let allowed_custom = resolve_mcp_header_value(
            &custom,
            "Bearer ${FIRECRAWL_API_KEY}",
            Some("fc-test-token"),
            Some("http://127.0.0.1:4444"),
        )
        .unwrap();
        assert_eq!(allowed_custom, "Bearer fc-test-token");

        let passthrough = resolve_mcp_header_value(
            &evil_host,
            "Bearer static-unrelated-value",
            Some("fc-test-token"),
            None,
        )
        .unwrap();
        assert_eq!(passthrough, "Bearer static-unrelated-value");
    }
}
