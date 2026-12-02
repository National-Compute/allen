//! ChatGPT Codex subscription (`openai-codex`) OAuth resolution, JWT inspection,
//! token refresh, and atomic `0600` persistence for `~/.codex/auth.json` and profile `auth.json`.
//!
//! Secret material (access tokens, refresh tokens, ID tokens) is never printed in `Debug`
//! output or error messages.

#![forbid(unsafe_code)]

use crate::profile_store::{ProfileStoreError, write_atomic_private};
use crate::{OAuthRefresher, OAuthTokenRecord, now_epoch_ms};
use allen_http::{EgressPolicy, HttpMethod, SafeHttpConfig, safe_http_request};
use allen_model::catalog::{
    CatalogModelRecord, NativeProviderId, builtin_fallback_models, parse_provider_models_response,
};
use allen_model::provider::{
    HeaderPair, HttpUrl, ProviderError, ProviderErrorKind, ResolvedAuth, SecretString,
};
use futures_util::future::BoxFuture;
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// OpenAI OAuth token refresh endpoint used by ChatGPT Codex CLI sessions.
pub const CODEX_OAUTH_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";

/// Public OAuth client identifier for Codex CLI token refreshes.
pub const CODEX_OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";

/// Environment variable supplying an in-memory Codex access token (used inside containers).
pub const CODEX_ACCESS_TOKEN_ENV: &str = "OPENAI_CODEX_ACCESS_TOKEN";

/// Optional environment variable supplying the ChatGPT workspace/account ID header.
pub const CODEX_ACCOUNT_ID_ENV: &str = "OPENAI_CODEX_ACCOUNT_ID";

/// Secret-redacted ChatGPT Codex OAuth credential bundle.
#[derive(Clone, PartialEq, Eq)]
pub struct CodexAuthRecord {
    /// Bearer access token sent to `https://chatgpt.com/backend-api/codex/responses`.
    pub access_token: SecretString,
    /// Optional OAuth refresh token used to renew an expired access token.
    pub refresh_token: Option<SecretString>,
    /// Optional OpenID Connect ID token preserved when updating `~/.codex/auth.json`.
    pub id_token: Option<SecretString>,
    /// Optional ChatGPT account identifier sent in the `chatgpt-account-id` header.
    pub account_id: Option<String>,
    /// Unix epoch expiration timestamp in milliseconds.
    pub expires_at_ms: i64,
}

impl fmt::Debug for CodexAuthRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodexAuthRecord")
            .field("access_token", &self.access_token)
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("has_id_token", &self.id_token.is_some())
            .field("has_account_id", &self.account_id.is_some())
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

impl CodexAuthRecord {
    /// Reports whether `now_ms + skew` reaches or exceeds [`Self::expires_at_ms`].
    #[must_use]
    pub fn is_expired(&self, now_ms: i64, skew: Duration) -> bool {
        let skew_ms = i64::try_from(skew.as_millis()).unwrap_or(i64::MAX);
        now_ms.saturating_add(skew_ms) >= self.expires_at_ms
    }

    /// Converts this record into a generic [`OAuthTokenRecord`] for caching.
    #[must_use]
    pub fn to_oauth_token_record(&self) -> OAuthTokenRecord {
        OAuthTokenRecord {
            access_token: self.access_token.clone(),
            refresh_token: self.refresh_token.clone(),
            expires_at_ms: self.expires_at_ms,
        }
    }
}

/// Resolves the default Codex CLI auth path (`$CODEX_HOME/auth.json` or `~/.codex/auth.json`).
#[must_use]
pub fn default_codex_auth_path() -> Option<PathBuf> {
    default_codex_home_dir().map(|dir| dir.join("auth.json"))
}

/// Resolves the default Codex CLI models cache path (`$CODEX_HOME/models_cache.json` or
/// `~/.codex/models_cache.json`).
#[must_use]
pub fn default_codex_models_cache_path() -> Option<PathBuf> {
    default_codex_home_dir().map(|dir| dir.join("models_cache.json"))
}

fn default_codex_home_dir() -> Option<PathBuf> {
    if let Ok(codex_home) = std::env::var("CODEX_HOME") {
        let trimmed = codex_home.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var("HOME").ok()?;
    let trimmed = home.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(PathBuf::from(trimmed).join(".codex"))
}

/// Loads `openai-codex` models from `~/.codex/models_cache.json` (when available) merged with
/// Allen's built-in Codex fallback models so the latest Sol models are always present.
#[must_use]
pub fn load_codex_models_cache_or_builtin() -> Vec<CatalogModelRecord> {
    let mut by_id: BTreeMap<String, CatalogModelRecord> = BTreeMap::new();
    for rec in builtin_fallback_models(NativeProviderId::OpenAiCodex) {
        by_id.insert(rec.id.clone(), rec);
    }
    if let Some(cache_path) = default_codex_models_cache_path()
        && let Ok(bytes) = fs::read(&cache_path)
        && let Ok(parsed) = parse_provider_models_response(NativeProviderId::OpenAiCodex, &bytes)
    {
        for rec in parsed {
            by_id.insert(rec.id.clone(), rec);
        }
    }
    by_id.into_values().collect()
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in bytes {
        if b == b'=' {
            break;
        }
        let val: u8 = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

/// Decodes the JSON payload segment of a three-part JWT without verifying its signature.
#[must_use]
pub fn decode_jwt_payload(token: &str) -> Option<Value> {
    let mut parts = token.trim().split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let bytes = decode_base64url(payload_b64)?;
    serde_json::from_slice(&bytes).ok()
}

/// Extracts the JWT `exp` claim as Unix epoch milliseconds, if present.
#[must_use]
pub fn jwt_expiry_ms(token: &str) -> Option<i64> {
    let payload = decode_jwt_payload(token)?;
    let exp_secs = payload
        .get("exp")
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))?;
    Some(exp_secs.saturating_mul(1000))
}

/// Extracts `chatgpt_account_id` from a ChatGPT OAuth JWT payload (`https://api.openai.com/auth`).
#[must_use]
pub fn jwt_chatgpt_account_id(token: &str) -> Option<String> {
    let payload = decode_jwt_payload(token)?;
    payload
        .get("https://api.openai.com/auth")
        .and_then(|auth| auth.get("chatgpt_account_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Builds a [`ResolvedAuth`] for `openai-codex`, attaching `chatgpt-account-id` when available
/// from `account_id` or the JWT payload of `access_token`.
#[must_use]
pub fn codex_resolved_auth(access_token: SecretString, account_id: Option<&str>) -> ResolvedAuth {
    let resolved_account = account_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| jwt_chatgpt_account_id(access_token.expose_secret()));
    let mut extra_headers = Vec::new();
    if let Some(acct) = resolved_account
        && let Ok(pair) = HeaderPair::try_new("chatgpt-account-id", acct)
    {
        extra_headers.push(pair);
    }
    ResolvedAuth {
        bearer_or_api_key: access_token,
        extra_headers,
    }
}

/// Resolves Codex credentials strictly from in-memory environment variables
/// (`OPENAI_CODEX_ACCESS_TOKEN` and optional `OPENAI_CODEX_ACCOUNT_ID`).
#[must_use]
pub fn resolve_codex_from_env() -> Option<ResolvedAuth> {
    resolve_codex_from_lookup(|name| std::env::var(name).ok())
}

/// Resolves Codex credentials from a caller-supplied environment lookup function.
#[must_use]
pub fn resolve_codex_from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Option<ResolvedAuth> {
    let raw_token = lookup(CODEX_ACCESS_TOKEN_ENV)?;
    let token = SecretString::try_new(raw_token.trim()).ok()?;
    let env_account = lookup(CODEX_ACCOUNT_ID_ENV);
    Some(codex_resolved_auth(token, env_account.as_deref()))
}

fn parse_optional_secret(val: Option<&Value>) -> Option<SecretString> {
    val.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| SecretString::try_new(s).ok())
}

fn parse_expiry_ms(obj: &Value, access_token: &SecretString) -> i64 {
    if let Some(ms) = obj
        .get("expires_at_ms")
        .or_else(|| obj.get("expiresAt"))
        .or_else(|| obj.get("expires"))
        .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
    {
        return ms;
    }
    if let Some(jwt_ms) = jwt_expiry_ms(access_token.expose_secret()) {
        return jwt_ms;
    }
    // Non-JWT token without explicit expiry: treat as non-expiring in-memory token.
    i64::MAX
}

/// Reads a Codex CLI `~/.codex/auth.json` file (`tokens.access_token`, `tokens.refresh_token`,
/// `tokens.account_id`, `tokens.id_token`).
#[must_use]
pub fn read_codex_cli_auth_file(path: &Path) -> Option<CodexAuthRecord> {
    let raw = fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let tokens = val.get("tokens")?;
    let access_token = parse_optional_secret(tokens.get("access_token"))?;
    let refresh_token = parse_optional_secret(tokens.get("refresh_token"));
    let id_token = parse_optional_secret(tokens.get("id_token"));
    let account_id = tokens
        .get("account_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| jwt_chatgpt_account_id(access_token.expose_secret()));
    let expires_at_ms = parse_expiry_ms(tokens, &access_token);
    Some(CodexAuthRecord {
        access_token,
        refresh_token,
        id_token,
        account_id,
        expires_at_ms,
    })
}

/// Reads an `openai-codex` OAuth entry from an Allen profile `auth.json` file.
#[must_use]
pub fn read_codex_oauth_from_profile_file(path: &Path) -> Option<CodexAuthRecord> {
    let raw = fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let entry = val
        .get("providers")
        .and_then(|p| p.get("openai-codex"))
        .or_else(|| val.get("openai-codex"))?;
    let source = entry.get("tokens").unwrap_or(entry);
    let access_token = parse_optional_secret(
        source
            .get("access_token")
            .or_else(|| source.get("accessToken"))
            .or_else(|| source.get("access")),
    )?;
    let refresh_token = parse_optional_secret(
        source
            .get("refresh_token")
            .or_else(|| source.get("refreshToken"))
            .or_else(|| source.get("refresh")),
    );
    let id_token = parse_optional_secret(source.get("id_token").or_else(|| source.get("idToken")));
    let account_id = source
        .get("account_id")
        .or_else(|| source.get("accountId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| jwt_chatgpt_account_id(access_token.expose_secret()));
    let expires_at_ms = parse_expiry_ms(source, &access_token);
    Some(CodexAuthRecord {
        access_token,
        refresh_token,
        id_token,
        account_id,
        expires_at_ms,
    })
}

fn format_utc_rfc3339_now() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs();
    let micros = dur.subsec_micros();
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
}

/// Atomically updates `~/.codex/auth.json` with refreshed tokens while preserving all other fields
/// and maintaining `0600` file permissions on Unix.
///
/// # Errors
///
/// Returns [`ProfileStoreError`] if reading, parsing, encoding, or atomically writing the file fails.
pub fn persist_codex_cli_auth_file(
    path: &Path,
    record: &CodexAuthRecord,
) -> Result<(), ProfileStoreError> {
    let mut root: Map<String, Value> = if path.exists() {
        let raw = fs::read_to_string(path).map_err(|source| ProfileStoreError::Io {
            operation: "read",
            path: path.to_path_buf(),
            source,
        })?;
        if raw.trim().is_empty() {
            Map::new()
        } else {
            match serde_json::from_str::<Value>(&raw).map_err(|source| {
                ProfileStoreError::InvalidJson {
                    path: path.to_path_buf(),
                    source,
                }
            })? {
                Value::Object(map) => map,
                _ => {
                    return Err(ProfileStoreError::NonObjectJson {
                        path: path.to_path_buf(),
                    });
                }
            }
        }
    } else {
        Map::new()
    };

    let mut tokens = root
        .get("tokens")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    tokens.insert(
        "access_token".to_owned(),
        Value::String(record.access_token.expose_secret().to_owned()),
    );
    if let Some(ref rt) = record.refresh_token {
        tokens.insert(
            "refresh_token".to_owned(),
            Value::String(rt.expose_secret().to_owned()),
        );
    }
    if let Some(ref id_tok) = record.id_token {
        tokens.insert(
            "id_token".to_owned(),
            Value::String(id_tok.expose_secret().to_owned()),
        );
    }
    if let Some(ref acct) = record.account_id {
        tokens.insert("account_id".to_owned(), Value::String(acct.clone()));
    }
    root.insert("tokens".to_owned(), Value::Object(tokens));
    root.insert(
        "last_refresh".to_owned(),
        Value::String(format_utc_rfc3339_now()),
    );

    let bytes = serde_json::to_vec_pretty(&Value::Object(root)).map_err(|source| {
        ProfileStoreError::EncodeJson {
            target: "codex auth.json",
            source,
        }
    })?;
    write_atomic_private(path, &bytes)
}

/// Atomically updates the `openai-codex` OAuth entry in an Allen profile `auth.json` file
/// with `0600` file permissions on Unix.
///
/// # Errors
///
/// Returns [`ProfileStoreError`] if reading, parsing, encoding, or atomically writing the file fails.
pub fn persist_profile_codex_oauth_file(
    path: &Path,
    record: &CodexAuthRecord,
) -> Result<(), ProfileStoreError> {
    let mut root: Map<String, Value> = if path.exists() {
        let raw = fs::read_to_string(path).map_err(|source| ProfileStoreError::Io {
            operation: "read",
            path: path.to_path_buf(),
            source,
        })?;
        if raw.trim().is_empty() {
            Map::new()
        } else {
            match serde_json::from_str::<Value>(&raw).map_err(|source| {
                ProfileStoreError::InvalidJson {
                    path: path.to_path_buf(),
                    source,
                }
            })? {
                Value::Object(map) => map,
                _ => {
                    return Err(ProfileStoreError::NonObjectJson {
                        path: path.to_path_buf(),
                    });
                }
            }
        }
    } else {
        Map::new()
    };

    let mut entry = Map::new();
    entry.insert("type".to_owned(), Value::String("oauth".to_owned()));
    entry.insert(
        "access_token".to_owned(),
        Value::String(record.access_token.expose_secret().to_owned()),
    );
    if let Some(ref rt) = record.refresh_token {
        entry.insert(
            "refresh_token".to_owned(),
            Value::String(rt.expose_secret().to_owned()),
        );
    }
    if let Some(ref acct) = record.account_id {
        entry.insert("account_id".to_owned(), Value::String(acct.clone()));
    }
    entry.insert("expires_at_ms".to_owned(), json!(record.expires_at_ms));
    root.insert("openai-codex".to_owned(), Value::Object(entry));

    let bytes = serde_json::to_vec_pretty(&Value::Object(root)).map_err(|source| {
        ProfileStoreError::EncodeJson {
            target: "auth.json",
            source,
        }
    })?;
    write_atomic_private(path, &bytes)
}

/// Refreshes an expired [`CodexAuthRecord`] against `token_url` (`https://auth.openai.com/oauth/token`)
/// without ever logging or returning token material in error messages.
///
/// # Errors
///
/// Returns [`ProviderError`] with [`ProviderErrorKind::FatalAuthOrCredit`] if no refresh token
/// is present or upstream rejects the refresh, or [`ProviderErrorKind::TransientUpstream`] /
/// [`ProviderErrorKind::MalformedResponse`] on transport or JSON decode errors.
pub async fn refresh_codex_token(
    token_url: &HttpUrl,
    current: &CodexAuthRecord,
) -> Result<CodexAuthRecord, ProviderError> {
    let Some(ref refresh_token) = current.refresh_token else {
        return Err(ProviderError {
            kind: ProviderErrorKind::FatalAuthOrCredit,
            http_status: Some(401),
            retry_after: None,
            safe_message: "Codex OAuth access token expired and no refresh token is available"
                .to_owned(),
        });
    };

    let payload = json!({
        "client_id": CODEX_OAUTH_CLIENT_ID,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token.expose_secret(),
        "scope": "openid profile email",
    });
    let body = serde_json::to_vec(&payload).map_err(|_| ProviderError {
        kind: ProviderErrorKind::MalformedResponse,
        http_status: None,
        retry_after: None,
        safe_message: "failed to encode Codex OAuth refresh request".to_owned(),
    })?;

    let headers = vec![
        HeaderPair::try_new("Content-Type", "application/json").map_err(|_| ProviderError {
            kind: ProviderErrorKind::MalformedResponse,
            http_status: None,
            retry_after: None,
            safe_message: "invalid static header for Codex OAuth refresh".to_owned(),
        })?,
        HeaderPair::try_new("Accept", "application/json").map_err(|_| ProviderError {
            kind: ProviderErrorKind::MalformedResponse,
            http_status: None,
            retry_after: None,
            safe_message: "invalid static header for Codex OAuth refresh".to_owned(),
        })?,
    ];

    let host = token_url.host();
    let egress = if host == "127.0.0.1" || host == "localhost" || host == "::1" {
        EgressPolicy::AllowPrivateLoopback
    } else {
        EgressPolicy::PublicOnly
    };
    let cfg = SafeHttpConfig {
        egress,
        ..SafeHttpConfig::default()
    };

    let resp = safe_http_request(token_url, HttpMethod::Post, &headers, &body, cfg)
        .await
        .map_err(|e| ProviderError {
            kind: ProviderErrorKind::TransientUpstream,
            http_status: None,
            retry_after: None,
            safe_message: format!("Codex OAuth refresh request failed: {e}"),
        })?;

    if resp.status >= 400 {
        let kind = if resp.status == 429 {
            ProviderErrorKind::TransientRateLimit
        } else if resp.status >= 500 {
            ProviderErrorKind::TransientUpstream
        } else {
            ProviderErrorKind::FatalAuthOrCredit
        };
        return Err(ProviderError {
            kind,
            http_status: Some(resp.status),
            retry_after: None,
            safe_message: format!("Codex OAuth refresh rejected with HTTP {}", resp.status),
        });
    }

    let parsed: Value = serde_json::from_slice(&resp.body).map_err(|_| ProviderError {
        kind: ProviderErrorKind::MalformedResponse,
        http_status: Some(resp.status),
        retry_after: None,
        safe_message: "Codex OAuth refresh returned invalid JSON".to_owned(),
    })?;

    let access_token =
        parse_optional_secret(parsed.get("access_token")).ok_or_else(|| ProviderError {
            kind: ProviderErrorKind::MalformedResponse,
            http_status: Some(resp.status),
            retry_after: None,
            safe_message: "Codex OAuth refresh response omitted access_token".to_owned(),
        })?;

    let new_refresh = parse_optional_secret(parsed.get("refresh_token"))
        .or_else(|| current.refresh_token.clone());
    let new_id_token =
        parse_optional_secret(parsed.get("id_token")).or_else(|| current.id_token.clone());
    let account_id =
        jwt_chatgpt_account_id(access_token.expose_secret()).or_else(|| current.account_id.clone());
    let expires_at_ms = jwt_expiry_ms(access_token.expose_secret()).unwrap_or_else(|| {
        let expires_in_secs = parsed
            .get("expires_in")
            .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
            .unwrap_or(3600);
        now_epoch_ms().saturating_add(expires_in_secs.saturating_mul(1000))
    });

    Ok(CodexAuthRecord {
        access_token,
        refresh_token: new_refresh,
        id_token: new_id_token,
        account_id,
        expires_at_ms,
    })
}

/// Default [`OAuthRefresher`] implementation for ChatGPT Codex (`openai-codex`) tokens.
#[derive(Clone, Debug)]
pub struct CodexOAuthRefresher {
    token_url: HttpUrl,
}

impl CodexOAuthRefresher {
    /// Creates a refresher targeting the default OpenAI OAuth endpoint (`https://auth.openai.com/oauth/token`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            token_url: HttpUrl::try_new(CODEX_OAUTH_TOKEN_URL)
                .expect("static CODEX_OAUTH_TOKEN_URL is valid"),
        }
    }

    /// Creates a refresher targeting a custom token endpoint (used for loopback tests).
    #[must_use]
    pub fn with_token_url(token_url: HttpUrl) -> Self {
        Self { token_url }
    }
}

impl Default for CodexOAuthRefresher {
    fn default() -> Self {
        Self::new()
    }
}

impl OAuthRefresher for CodexOAuthRefresher {
    fn refresh<'a>(
        &'a self,
        _provider: &'a str,
        current: &'a OAuthTokenRecord,
    ) -> BoxFuture<'a, Result<OAuthTokenRecord, ProviderError>> {
        let token_url = self.token_url.clone();
        let codex_current = CodexAuthRecord {
            access_token: current.access_token.clone(),
            refresh_token: current.refresh_token.clone(),
            id_token: None,
            account_id: jwt_chatgpt_account_id(current.access_token.expose_secret()),
            expires_at_ms: current.expires_at_ms,
        };
        Box::pin(async move {
            let refreshed = refresh_codex_token(&token_url, &codex_current).await?;
            Ok(refreshed.to_oauth_token_record())
        })
    }
}
