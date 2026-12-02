//! Resolves workstation and per-organization model credentials through a layered
//! [`allen_model::provider::CredentialProvider`] implementation and atomic `0600`
//! JSON profile files.
//!
//! # Architecture & Layer Role
//!
//! Within the Allen Open Agent Infrastructure Standard, `allen-credentials` sits beside
//! Layer 2 (`allen-model`) in the product shell layer. Separating workstation credential
//! files and OAuth refresh hooks from `allen-model` ensures headless cloud workers and
//! sandboxed containers never link local credential storage.
//!
//! # Quick Start
//!
//! ```rust
//! use allen_credentials::{
//!     LayeredCredentialProvider, ProviderKey, SecretString, resolve_config_value,
//! };
//! use allen_model::provider::CredentialProvider;
//!
//! // Resolve literal values while blocking shell command substitution.
//! assert_eq!(
//!     resolve_config_value("sk-literal").unwrap().expose_secret(),
//!     "sk-literal"
//! );
//! assert!(resolve_config_value("$(whoami)").is_err());
//!
//! // Register in-memory overrides and resolve through the CredentialProvider trait.
//! let provider = LayeredCredentialProvider::new().with_runtime_override(
//!     ProviderKey::try_new("OpenAI").unwrap(),
//!     SecretString::try_new("sk-demo").unwrap(),
//! );
//! assert!(!format!("{provider:?}").contains("sk-demo"));
//!
//! # tokio::runtime::Runtime::new().unwrap().block_on(async {
//! let auth = provider.resolve_for("openai", "gpt-5").await.unwrap();
//! assert_eq!(auth.bearer_or_api_key.expose_secret(), "sk-demo");
//! # });
//! ```
//!
//! # Module Guide
//!
//! - Root module: [`LayeredCredentialProvider`], [`ProviderKey`], [`SecretString`],
//!   [`resolve_config_value`], [`default_env_vars`], [`OAuthTokenRecord`],
//!   [`OAuthRefresher`], [`DEFAULT_OAUTH_SKEW`], and [`CredentialError`].
//! - [`profile_store`]: Atomic `0600` persistence for `<agent_dir>/auth.json`
//!   ([`profile_store::AuthFileStore`]) and profile model catalogs
//!   ([`profile_store::ProfileModelCatalog`]).
//!
//! # Security & Durability Invariants
//!
//! - Enforces `#![forbid(unsafe_code)]`.
//! - Never writes secret values into `Debug` output or error messages; [`SecretString`],
//!   [`OAuthTokenRecord`], and [`LayeredCredentialProvider`] all redact secret material.
//! - Uses distinct [`ProviderKey`] and [`SecretString`] newtypes so callers cannot swap
//!   provider names and API keys at compile time.
//! - Rejects shell command substitution (`$(...)` and backticks) in
//!   [`resolve_config_value`] and expands only explicit `$VAR` / `${VAR}` references.
//! - Writes profile files atomically via a `0600` temporary file synced to disk before
//!   rename inside `0700` directories on Unix.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod codex;
pub mod profile_store;

use allen_model::catalog::NativeProviderId;
use allen_model::provider::{
    CredentialProvider, HttpUrl, ProviderError, ProviderErrorKind, ResolvedAuth,
};
pub use allen_types::secret::{SecretError, SecretString};
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default expiry-skew window (60 seconds) applied before [`LayeredCredentialProvider`]
/// refreshes an [`OAuthTokenRecord`].
pub const DEFAULT_OAUTH_SKEW: Duration = Duration::from_secs(60);

/// Failure returned when validating a [`ProviderKey`], validating a [`SecretString`],
/// or expanding a configuration value with [`resolve_config_value`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialError {
    /// The input string was empty or contained only whitespace.
    EmptyValue,
    /// The input string contained shell command substitution syntax (`$(...)` or backticks).
    ForbiddenShellSubstitution,
    /// A `$VAR` or `${VAR}` reference used characters outside `[A-Za-z0-9_]` or was empty.
    InvalidEnvVarName {
        /// The invalid environment variable name extracted from the reference.
        name: String,
    },
    /// The referenced environment variable is not set in the current process.
    EnvVarNotSet {
        /// Name of the missing environment variable.
        name: String,
    },
    /// The referenced environment variable is set but contains only whitespace.
    EnvVarEmpty {
        /// Name of the empty environment variable.
        name: String,
    },
    /// A [`ProviderKey`] was empty or contained ASCII whitespace or control characters.
    InvalidProviderKey,
    /// A resolved or supplied secret failed [`SecretString`] validation.
    InvalidSecret(SecretError),
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyValue => f.write_str("config value is empty"),
            Self::ForbiddenShellSubstitution => {
                f.write_str("shell command substitution is forbidden in config values")
            }
            Self::InvalidEnvVarName { name } => {
                write!(f, "invalid environment variable name {name:?}")
            }
            Self::EnvVarNotSet { name } => write!(f, "environment variable {name} is not set"),
            Self::EnvVarEmpty { name } => write!(f, "environment variable {name} is empty"),
            Self::InvalidProviderKey => f.write_str(
                "provider key must be non-empty and contain no whitespace or control characters",
            ),
            Self::InvalidSecret(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl std::error::Error for CredentialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidSecret(err) => Some(err),
            _ => None,
        }
    }
}

impl From<SecretError> for CredentialError {
    fn from(err: SecretError) -> Self {
        Self::InvalidSecret(err)
    }
}

/// Validated, normalized (trimmed lowercase) model-provider identifier.
///
/// Pairing `ProviderKey` with [`SecretString`] prevents callers from accidentally
/// swapping provider names and credential values at compile time.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProviderKey(String);

impl ProviderKey {
    /// Trims, lowercases, and validates `raw` as a provider identifier.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError::InvalidProviderKey`] when the trimmed string is empty
    /// or contains any ASCII whitespace or control byte.
    pub fn try_new(raw: impl Into<String>) -> Result<Self, CredentialError> {
        let normalized = raw.into().trim().to_ascii_lowercase();
        if normalized.is_empty()
            || normalized
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(CredentialError::InvalidProviderKey);
        }
        Ok(Self(normalized))
    }

    /// Borrows the normalized lowercase provider identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProviderKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ProviderKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<NativeProviderId> for ProviderKey {
    fn from(id: NativeProviderId) -> Self {
        Self(id.as_str().to_owned())
    }
}

impl TryFrom<String> for ProviderKey {
    type Error = CredentialError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl TryFrom<&str> for ProviderKey {
    type Error = CredentialError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl FromStr for ProviderKey {
    type Err = CredentialError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s)
    }
}

impl From<ProviderKey> for String {
    fn from(value: ProviderKey) -> Self {
        value.0
    }
}

/// Resolves a credential or configuration string without invoking a shell.
///
/// Accepts literal secrets as well as `$ENV_VAR` and `${ENV_VAR}` environment variable
/// references. Trims surrounding whitespace before resolving.
///
/// # Errors
///
/// Returns:
/// - [`CredentialError::EmptyValue`] when `raw` is empty or whitespace-only.
/// - [`CredentialError::ForbiddenShellSubstitution`] when `raw` contains `$(` or `` ` ``.
/// - [`CredentialError::InvalidEnvVarName`] when an environment reference is empty or
///   contains characters outside ASCII alphanumerics and `_`.
/// - [`CredentialError::EnvVarNotSet`] when a referenced variable is absent from the
///   process environment.
/// - [`CredentialError::EnvVarEmpty`] when a referenced variable is empty or whitespace-only.
/// - [`CredentialError::InvalidSecret`] when the resolved value fails [`SecretString`]
///   validation.
///
/// # Examples
///
/// ```rust
/// use allen_credentials::{CredentialError, resolve_config_value};
///
/// let literal = resolve_config_value("  sk-example-token  ").unwrap();
/// assert_eq!(literal.expose_secret(), "sk-example-token");
///
/// assert_eq!(
///     resolve_config_value("$(cat /etc/passwd)"),
///     Err(CredentialError::ForbiddenShellSubstitution)
/// );
/// assert_eq!(
///     resolve_config_value("`id`"),
///     Err(CredentialError::ForbiddenShellSubstitution)
/// );
/// ```
pub fn resolve_config_value(raw: &str) -> Result<SecretString, CredentialError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CredentialError::EmptyValue);
    }
    if trimmed.contains("$(") || trimmed.contains('`') {
        return Err(CredentialError::ForbiddenShellSubstitution);
    }
    if let Some(inner) = trimmed.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        return lookup_safe_env_var(inner);
    }
    if let Some(var) = trimmed.strip_prefix('$') {
        return lookup_safe_env_var(var);
    }
    Ok(SecretString::try_new(trimmed)?)
}

fn lookup_safe_env_var(name: &str) -> Result<SecretString, CredentialError> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(CredentialError::InvalidEnvVarName {
            name: name.to_owned(),
        });
    }
    let val = std::env::var(name).map_err(|_| CredentialError::EnvVarNotSet {
        name: name.to_owned(),
    })?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Err(CredentialError::EnvVarEmpty {
            name: name.to_owned(),
        });
    }
    Ok(SecretString::try_new(trimmed)?)
}

/// Secret-redacted OAuth token pair with an expiration timestamp for proactive refresh.
///
/// Its [`fmt::Debug`] implementation redacts [`Self::access_token`] and reports only
/// whether [`Self::refresh_token`] is present. Because [`SecretString`] omits
/// [`serde::Serialize`], `OAuthTokenRecord` implements [`serde::Deserialize`] only so
/// bearer and refresh tokens cannot accidentally serialize into logs or events.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct OAuthTokenRecord {
    /// Bearer access token attached to outbound provider requests.
    pub access_token: SecretString,
    /// Optional refresh token handed to [`OAuthRefresher::refresh`] when renewing access.
    pub refresh_token: Option<SecretString>,
    /// Unix epoch timestamp in milliseconds at which [`Self::access_token`] expires.
    pub expires_at_ms: i64,
}

impl fmt::Debug for OAuthTokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthTokenRecord")
            .field("access_token", &self.access_token)
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

impl OAuthTokenRecord {
    /// Reports whether `now_ms + skew` reaches or exceeds [`Self::expires_at_ms`].
    ///
    /// Uses saturating arithmetic so extreme skew durations never overflow.
    #[must_use]
    pub fn is_expired(&self, now_ms: i64, skew: Duration) -> bool {
        let skew_ms = i64::try_from(skew.as_millis()).unwrap_or(i64::MAX);
        now_ms.saturating_add(skew_ms) >= self.expires_at_ms
    }
}

/// Asynchronous refresh hook invoked by [`LayeredCredentialProvider`] when a stored
/// [`OAuthTokenRecord`] enters its expiry-skew window.
pub trait OAuthRefresher: Send + Sync {
    /// Exchanges `current` for a fresh [`OAuthTokenRecord`] for `provider`.
    ///
    /// Implementations should return a [`ProviderError`] whose `safe_message` omits
    /// any access token, refresh token, or client secret.
    fn refresh<'a>(
        &'a self,
        provider: &'a str,
        current: &'a OAuthTokenRecord,
    ) -> BoxFuture<'a, Result<OAuthTokenRecord, ProviderError>>;
}

pub(crate) fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Returns the ordered process environment variable names checked for `provider`.
///
/// Trims and lowercases `provider` before matching canonical aliases (for example,
/// `"google"` and `"google-ai-studio"` both check `GEMINI_API_KEY` then
/// `GOOGLE_API_KEY`). Unknown providers return an empty slice.
///
/// # Examples
///
/// ```rust
/// use allen_credentials::default_env_vars;
///
/// assert_eq!(default_env_vars("Anthropic"), &["ANTHROPIC_API_KEY"]);
/// assert_eq!(default_env_vars("google"), &["GEMINI_API_KEY", "GOOGLE_API_KEY"]);
/// assert_eq!(default_env_vars("openai-codex"), &["OPENAI_CODEX_ACCESS_TOKEN"]);
/// assert!(default_env_vars("custom-local").is_empty());
/// ```
#[must_use]
pub fn default_env_vars(provider: &str) -> &'static [&'static str] {
    match provider.trim().to_ascii_lowercase().as_str() {
        "anthropic" => &["ANTHROPIC_API_KEY"],
        "openai" => &["OPENAI_API_KEY"],
        "openai-codex" => &["OPENAI_CODEX_ACCESS_TOKEN"],
        "google" | "google-ai-studio" => &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        "openrouter" => &["OPENROUTER_API_KEY"],
        "xai" => &["XAI_API_KEY"],
        "deepseek" => &["DEEPSEEK_API_KEY"],
        "parallel" => &["PARALLEL_API_KEY"],
        "exa" => &["EXA_API_KEY"],
        _ => &[],
    }
}

/// Multi-source [`CredentialProvider`] checking OAuth tokens, in-memory overrides,
/// JSON credential files, and process environment variables in deterministic order.
///
/// When [`CredentialProvider::resolve_for`] runs for a normalized [`ProviderKey`],
/// this resolver checks sources in the following order:
///
/// 1. In-memory OAuth token registered via [`Self::with_oauth_token`]. If the token is
///    within [`Self::with_oauth_skew`] of expiry, it invokes the configured
///    [`OAuthRefresher`], caches the refreshed token, and returns its access token.
/// 2. Explicit in-memory runtime override registered via [`Self::with_runtime_override`]
///    (expanding `$VAR` / `${VAR}` through [`resolve_config_value`] when applicable).
/// 3. Optional per-organization `0600` JSON file configured via [`Self::with_org_file`].
/// 4. Optional fallback JSON file configured via [`Self::with_fallback_file`].
/// 5. Process environment variables listed by [`default_env_vars`].
///
/// File sources accept both `{ "providers": { "<name>": { "apiKey": "..." } } }` and
/// top-level `{ "<name>": { "apiKey" | "api_key" | "key": "..." } }` or
/// `{ "<name>": "..." }` layouts. Secret values never appear in [`fmt::Debug`] output
/// or error messages.
#[derive(Clone)]
pub struct LayeredCredentialProvider {
    runtime_overrides: BTreeMap<ProviderKey, SecretString>,
    oauth_tokens: Arc<Mutex<BTreeMap<ProviderKey, OAuthTokenRecord>>>,
    oauth_account_ids: Arc<Mutex<BTreeMap<ProviderKey, String>>>,
    oauth_refresher: Option<Arc<dyn OAuthRefresher>>,
    oauth_skew: Duration,
    org_file: Option<PathBuf>,
    fallback_file: Option<PathBuf>,
    codex_auth_file: Option<PathBuf>,
    codex_token_url: Option<HttpUrl>,
}

impl Default for LayeredCredentialProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for LayeredCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let oauth_provider_count = self
            .oauth_tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        f.debug_struct("LayeredCredentialProvider")
            .field("override_count", &self.runtime_overrides.len())
            .field("oauth_provider_count", &oauth_provider_count)
            .field("oauth_skew", &self.oauth_skew)
            .field("org_file", &self.org_file)
            .field("fallback_file", &self.fallback_file)
            .field("codex_auth_file", &self.codex_auth_file)
            .finish()
    }
}

impl LayeredCredentialProvider {
    /// Creates an empty resolver with [`DEFAULT_OAUTH_SKEW`] and no configured overrides,
    /// OAuth tokens, or credential files.
    ///
    /// Without additional configuration, [`CredentialProvider::resolve_for`] falls back
    /// directly to [`default_env_vars`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            runtime_overrides: BTreeMap::new(),
            oauth_tokens: Arc::new(Mutex::new(BTreeMap::new())),
            oauth_account_ids: Arc::new(Mutex::new(BTreeMap::new())),
            oauth_refresher: None,
            oauth_skew: DEFAULT_OAUTH_SKEW,
            org_file: None,
            fallback_file: None,
            codex_auth_file: None,
            codex_token_url: None,
        }
    }

    /// Registers an in-memory API key override for `provider`, superseding file and
    /// environment sources.
    #[must_use]
    pub fn with_runtime_override(mut self, provider: ProviderKey, secret: SecretString) -> Self {
        self.runtime_overrides.insert(provider, secret);
        self
    }

    /// Registers an [`OAuthTokenRecord`] for `provider`.
    ///
    /// When present for a provider, OAuth resolution runs before static overrides, files,
    /// and environment variables, refreshing through [`Self::with_oauth_refresher`] once
    /// the token enters the expiry-skew window.
    #[must_use]
    pub fn with_oauth_token(self, provider: ProviderKey, token: OAuthTokenRecord) -> Self {
        self.oauth_tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(provider, token);
        self
    }

    /// Installs the [`OAuthRefresher`] used to renew expired [`OAuthTokenRecord`] entries.
    #[must_use]
    pub fn with_oauth_refresher(mut self, refresher: Arc<dyn OAuthRefresher>) -> Self {
        self.oauth_refresher = Some(refresher);
        self
    }

    /// Sets how far ahead of [`OAuthTokenRecord::expires_at_ms`] this resolver triggers
    /// an OAuth refresh (defaults to [`DEFAULT_OAUTH_SKEW`]).
    #[must_use]
    pub fn with_oauth_skew(mut self, skew: Duration) -> Self {
        self.oauth_skew = skew;
        self
    }

    /// Configures a per-organization `0600` JSON credentials file checked after in-memory
    /// overrides and before [`Self::with_fallback_file`] and process environment variables.
    #[must_use]
    pub fn with_org_file(mut self, path: PathBuf) -> Self {
        self.org_file = Some(path);
        self
    }

    /// Configures a secondary JSON credentials file checked when [`Self::with_org_file`]
    /// does not supply a key for the requested provider.
    #[must_use]
    pub fn with_fallback_file(mut self, path: PathBuf) -> Self {
        self.fallback_file = Some(path);
        self
    }

    /// Configures an explicit Codex CLI `auth.json` file (for example `~/.codex/auth.json`)
    /// checked for `openai-codex` credentials after in-memory overrides, environment variables,
    /// and profile `auth.json` files.
    #[must_use]
    pub fn with_codex_auth_file(mut self, path: PathBuf) -> Self {
        self.codex_auth_file = Some(path);
        self
    }

    /// Enables default Codex CLI credential discovery from `$CODEX_HOME/auth.json` or
    /// `~/.codex/auth.json` when no explicit path is configured.
    #[must_use]
    pub fn with_default_codex_auth(mut self) -> Self {
        if self.codex_auth_file.is_none() {
            self.codex_auth_file = codex::default_codex_auth_path();
        }
        self
    }

    /// Overrides the OAuth token endpoint used when refreshing expired `openai-codex` tokens
    /// (defaults to [`codex::CODEX_OAUTH_TOKEN_URL`]).
    #[must_use]
    pub fn with_codex_token_url(mut self, url: HttpUrl) -> Self {
        self.codex_token_url = Some(url);
        self
    }

    fn read_key_from_file(path: &PathBuf, provider: &ProviderKey) -> Option<SecretString> {
        let raw = std::fs::read_to_string(path).ok()?;
        let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
        // Supports both `{ "anthropic": { "apiKey": "..." } }` and `{ "providers": { ... } }`.
        let entry = val
            .get("providers")
            .and_then(|p| p.get(provider.as_str()))
            .or_else(|| val.get(provider.as_str()))?;
        let key = entry
            .get("apiKey")
            .or_else(|| entry.get("api_key"))
            .or_else(|| entry.get("key"))
            .and_then(|v| v.as_str())
            .or_else(|| entry.as_str())?;
        resolve_config_value(key).ok()
    }

    fn resolve_sync(&self, key_name: &ProviderKey) -> Result<ResolvedAuth, ProviderError> {
        if let Some(secret) = self.runtime_overrides.get(key_name) {
            let resolved =
                resolve_config_value(secret.expose_secret()).unwrap_or_else(|_| secret.clone());
            return Ok(ResolvedAuth {
                bearer_or_api_key: resolved,
                extra_headers: Vec::new(),
            });
        }
        if let Some(ref path) = self.org_file
            && let Some(secret) = Self::read_key_from_file(path, key_name)
        {
            return Ok(ResolvedAuth {
                bearer_or_api_key: secret,
                extra_headers: Vec::new(),
            });
        }
        if let Some(ref path) = self.fallback_file
            && let Some(secret) = Self::read_key_from_file(path, key_name)
        {
            return Ok(ResolvedAuth {
                bearer_or_api_key: secret,
                extra_headers: Vec::new(),
            });
        }
        for env_var in default_env_vars(key_name.as_str()) {
            if let Ok(val) = std::env::var(env_var)
                && let Ok(secret) = SecretString::try_new(val.trim())
            {
                return Ok(ResolvedAuth {
                    bearer_or_api_key: secret,
                    extra_headers: Vec::new(),
                });
            }
        }
        Err(ProviderError {
            kind: ProviderErrorKind::FatalAuthOrCredit,
            http_status: None,
            retry_after: None,
            safe_message: format!(
                "no credential configured for provider {:?}",
                key_name.as_str()
            ),
        })
    }
}

impl CredentialProvider for LayeredCredentialProvider {
    fn resolve_for<'a>(
        &'a self,
        provider: &'a str,
        _model_id: &'a str,
    ) -> BoxFuture<'a, Result<ResolvedAuth, ProviderError>> {
        let Ok(key_name) = ProviderKey::try_new(provider) else {
            return Box::pin(async move {
                Err(ProviderError {
                    kind: ProviderErrorKind::FatalAuthOrCredit,
                    http_status: None,
                    retry_after: None,
                    safe_message: "invalid provider identifier".to_owned(),
                })
            });
        };
        let oauth_record = self
            .oauth_tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key_name)
            .cloned();
        let cached_account_id = self
            .oauth_account_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key_name)
            .cloned();
        let refresher = self.oauth_refresher.clone();
        let oauth_map = Arc::clone(&self.oauth_tokens);
        let account_map = Arc::clone(&self.oauth_account_ids);
        let skew = self.oauth_skew;
        let is_codex = key_name.as_str() == "openai-codex";

        if let Some(record) = oauth_record {
            let codex_token_url = self.codex_token_url.clone();
            let codex_auth_file = self.codex_auth_file.clone();
            return Box::pin(async move {
                let active = if record.is_expired(now_epoch_ms(), skew) {
                    let refreshed = if let Some(ref r) = refresher {
                        r.refresh(key_name.as_str(), &record).await?
                    } else if is_codex {
                        let url =
                            match codex_token_url {
                                Some(u) => u,
                                None => HttpUrl::try_new(codex::CODEX_OAUTH_TOKEN_URL).map_err(
                                    |_| ProviderError {
                                        kind: ProviderErrorKind::MalformedResponse,
                                        http_status: None,
                                        retry_after: None,
                                        safe_message: "invalid default Codex OAuth token URL"
                                            .to_owned(),
                                    },
                                )?,
                            };
                        let current = codex::CodexAuthRecord {
                            access_token: record.access_token.clone(),
                            refresh_token: record.refresh_token.clone(),
                            id_token: None,
                            account_id: cached_account_id.clone(),
                            expires_at_ms: record.expires_at_ms,
                        };
                        let refreshed_codex = codex::refresh_codex_token(&url, &current).await?;
                        if let Some(ref acct) = refreshed_codex.account_id {
                            account_map
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(key_name.clone(), acct.clone());
                        }
                        if let Some(ref path) = codex_auth_file {
                            let _ = codex::persist_codex_cli_auth_file(path, &refreshed_codex);
                        }
                        refreshed_codex.to_oauth_token_record()
                    } else {
                        return Err(ProviderError {
                            kind: ProviderErrorKind::FatalAuthOrCredit,
                            http_status: Some(401),
                            retry_after: None,
                            safe_message: format!(
                                "OAuth token for {:?} expired and no refresher configured",
                                key_name.as_str()
                            ),
                        });
                    };
                    oauth_map
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(key_name.clone(), refreshed.clone());
                    refreshed
                } else {
                    record
                };
                if is_codex {
                    let acct = account_map
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&key_name)
                        .cloned()
                        .or(cached_account_id);
                    Ok(codex::codex_resolved_auth(
                        active.access_token,
                        acct.as_deref(),
                    ))
                } else {
                    Ok(ResolvedAuth {
                        bearer_or_api_key: active.access_token,
                        extra_headers: Vec::new(),
                    })
                }
            });
        }

        if is_codex {
            if let Some(secret) = self.runtime_overrides.get(&key_name) {
                let resolved =
                    resolve_config_value(secret.expose_secret()).unwrap_or_else(|_| secret.clone());
                let auth = codex::codex_resolved_auth(resolved, None);
                return Box::pin(async move { Ok(auth) });
            }
            if let Some(env_auth) = codex::resolve_codex_from_env() {
                return Box::pin(async move { Ok(env_auth) });
            }

            #[derive(Clone, Copy)]
            enum CodexFileKind {
                ProfileAuth,
                CodexCliAuth,
            }

            let file_candidate = self
                .org_file
                .as_ref()
                .and_then(|p| {
                    codex::read_codex_oauth_from_profile_file(p)
                        .map(|rec| (rec, p.clone(), CodexFileKind::ProfileAuth))
                })
                .or_else(|| {
                    self.fallback_file.as_ref().and_then(|p| {
                        codex::read_codex_oauth_from_profile_file(p)
                            .map(|rec| (rec, p.clone(), CodexFileKind::ProfileAuth))
                    })
                })
                .or_else(|| {
                    self.codex_auth_file.as_ref().and_then(|p| {
                        codex::read_codex_cli_auth_file(p)
                            .map(|rec| (rec, p.clone(), CodexFileKind::CodexCliAuth))
                    })
                });

            if let Some((record, source_path, kind)) = file_candidate {
                let codex_token_url = self.codex_token_url.clone();
                return Box::pin(async move {
                    let active = if record.is_expired(now_epoch_ms(), skew) {
                        let refreshed = if let Some(ref r) = refresher {
                            let oauth_rec = record.to_oauth_token_record();
                            let next = r.refresh(key_name.as_str(), &oauth_rec).await?;
                            codex::CodexAuthRecord {
                                account_id: codex::jwt_chatgpt_account_id(
                                    next.access_token.expose_secret(),
                                )
                                .or_else(|| record.account_id.clone()),
                                access_token: next.access_token,
                                refresh_token: next.refresh_token.or(record.refresh_token.clone()),
                                id_token: record.id_token.clone(),
                                expires_at_ms: next.expires_at_ms,
                            }
                        } else {
                            let url = match codex_token_url {
                                Some(u) => u,
                                None => HttpUrl::try_new(codex::CODEX_OAUTH_TOKEN_URL).map_err(
                                    |_| ProviderError {
                                        kind: ProviderErrorKind::MalformedResponse,
                                        http_status: None,
                                        retry_after: None,
                                        safe_message: "invalid default Codex OAuth token URL"
                                            .to_owned(),
                                    },
                                )?,
                            };
                            codex::refresh_codex_token(&url, &record).await?
                        };
                        match kind {
                            CodexFileKind::CodexCliAuth => {
                                let _ =
                                    codex::persist_codex_cli_auth_file(&source_path, &refreshed);
                            }
                            CodexFileKind::ProfileAuth => {
                                let _ = codex::persist_profile_codex_oauth_file(
                                    &source_path,
                                    &refreshed,
                                );
                            }
                        }
                        refreshed
                    } else {
                        record
                    };
                    oauth_map
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(key_name.clone(), active.to_oauth_token_record());
                    if let Some(ref acct) = active.account_id {
                        account_map
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(key_name, acct.clone());
                    }
                    Ok(codex::codex_resolved_auth(
                        active.access_token,
                        active.account_id.as_deref(),
                    ))
                });
            }
        }

        let res = self.resolve_sync(&key_name);
        Box::pin(async move { res })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_matches_new_oauth_skew() {
        let via_new = LayeredCredentialProvider::new();
        let via_default = LayeredCredentialProvider::default();
        assert_eq!(via_new.oauth_skew, DEFAULT_OAUTH_SKEW);
        assert_eq!(via_default.oauth_skew, DEFAULT_OAUTH_SKEW);
    }

    #[tokio::test]
    async fn resolves_layered_override_then_file_and_redacts_debug() {
        let dir = std::env::temp_dir().join(format!("allen-creds-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let org_path = dir.join("org-creds.json");
        std::fs::write(
            &org_path,
            r#"{"providers":{"openrouter":{"apiKey":"sk-or-org-key"}}}"#,
        )
        .unwrap();

        let provider = LayeredCredentialProvider::new()
            .with_runtime_override(
                ProviderKey::try_new("anthropic").unwrap(),
                SecretString::try_new("sk-ant-runtime").unwrap(),
            )
            .with_org_file(org_path.clone());

        let dbg = format!("{provider:?}");
        assert!(!dbg.contains("sk-ant-runtime"));

        let ant = provider
            .resolve_for("anthropic", "claude-sonnet-4-5")
            .await
            .unwrap();
        assert_eq!(ant.bearer_or_api_key.expose_secret(), "sk-ant-runtime");

        let or = provider
            .resolve_for("openrouter", "openai/gpt-5")
            .await
            .unwrap();
        assert_eq!(or.bearer_or_api_key.expose_secret(), "sk-or-org-key");

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct FakeRefresher {
        calls: Mutex<u32>,
    }

    impl OAuthRefresher for FakeRefresher {
        fn refresh<'a>(
            &'a self,
            _provider: &'a str,
            _current: &'a OAuthTokenRecord,
        ) -> BoxFuture<'a, Result<OAuthTokenRecord, ProviderError>> {
            *self.calls.lock().unwrap_or_else(|e| e.into_inner()) += 1;
            Box::pin(async move {
                Ok(OAuthTokenRecord {
                    access_token: SecretString::try_new("oauth-fresh-token").unwrap(),
                    refresh_token: Some(SecretString::try_new("rt-2").unwrap()),
                    expires_at_ms: now_epoch_ms() + 3_600_000,
                })
            })
        }
    }

    #[tokio::test]
    async fn config_value_blocks_shell_injection_and_oauth_refreshes_expired_token() {
        assert_eq!(
            resolve_config_value("sk-literal").unwrap().expose_secret(),
            "sk-literal"
        );
        assert_eq!(
            resolve_config_value("$(cat /etc/passwd)"),
            Err(CredentialError::ForbiddenShellSubstitution)
        );
        assert_eq!(
            resolve_config_value("`whoami`"),
            Err(CredentialError::ForbiddenShellSubstitution)
        );
        assert!(matches!(
            resolve_config_value("${ALLEN_UNSET_VAR_XYZ_999}"),
            Err(CredentialError::EnvVarNotSet { .. })
        ));

        let expired = OAuthTokenRecord {
            access_token: SecretString::try_new("oauth-old-token").unwrap(),
            refresh_token: Some(SecretString::try_new("rt-1").unwrap()),
            expires_at_ms: 1,
        };
        let expired_dbg = format!("{expired:?}");
        assert!(!expired_dbg.contains("oauth-old-token"));
        assert!(!expired_dbg.contains("rt-1"));
        assert!(expired_dbg.contains("[REDACTED]"));
        assert!(expired.is_expired(100, Duration::from_secs(60)));

        let refresher = Arc::new(FakeRefresher {
            calls: Mutex::new(0),
        });
        let provider = LayeredCredentialProvider::new()
            .with_oauth_token(ProviderKey::try_new("openai-codex").unwrap(), expired)
            .with_oauth_refresher(Arc::clone(&refresher) as Arc<dyn OAuthRefresher>);

        let a1 = provider.resolve_for("openai-codex", "gpt-5").await.unwrap();
        assert_eq!(a1.bearer_or_api_key.expose_secret(), "oauth-fresh-token");
        // Second call uses cached refreshed token without re-refreshing!
        let a2 = provider.resolve_for("openai-codex", "gpt-5").await.unwrap();
        assert_eq!(a2.bearer_or_api_key.expose_secret(), "oauth-fresh-token");
        assert_eq!(*refresher.calls.lock().unwrap(), 1);
    }

    #[test]
    fn codex_env_lookup_attaches_account_id_and_falls_back_to_jwt_claim() {
        // Explicit account ID env var
        let auth = codex::resolve_codex_from_lookup(|k| match k {
            "OPENAI_CODEX_ACCESS_TOKEN" => Some("tok-env-123".to_owned()),
            "OPENAI_CODEX_ACCOUNT_ID" => Some("acct-env-9".to_owned()),
            _ => None,
        })
        .unwrap();
        assert_eq!(auth.bearer_or_api_key.expose_secret(), "tok-env-123");
        assert_eq!(auth.extra_headers.len(), 1);
        assert_eq!(auth.extra_headers[0].name(), "chatgpt-account-id");
        assert_eq!(auth.extra_headers[0].value(), "acct-env-9");

        // Fallback to JWT chatgpt_account_id claim when OPENAI_CODEX_ACCOUNT_ID is absent
        // Payload: {"exp": 4102444800, "https://api.openai.com/auth":{"chatgpt_account_id":"acct-from-jwt"}}
        let jwt = "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjQxMDI0NDQ4MDAsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X2FjY291bnRfaWQiOiJhY2N0LWZyb20tand0In19.sig";
        let auth_jwt = codex::resolve_codex_from_lookup(|k| match k {
            "OPENAI_CODEX_ACCESS_TOKEN" => Some(jwt.to_owned()),
            _ => None,
        })
        .unwrap();
        assert_eq!(auth_jwt.extra_headers.len(), 1);
        assert_eq!(auth_jwt.extra_headers[0].value(), "acct-from-jwt");
        assert_eq!(codex::jwt_expiry_ms(jwt), Some(4_102_444_800_000));
    }

    #[tokio::test]
    async fn codex_cli_auth_file_refreshes_expired_token_and_persists_0600() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = std::env::temp_dir().join(format!(
            "allen-codex-refresh-test-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let codex_auth_path = dir.join("auth.json");

        // Expired JWT (exp: 1000) with account_id in file
        let expired_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjEwMDB9.sig";
        // Fresh JWT (exp: 4102444800 -> year 2100) with chatgpt_account_id
        let fresh_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjQxMDI0NDQ4MDAsImh0dHBzOi8vYXBpLm9wZW5haS5jb20vYXV0aCI6eyJjaGF0Z3B0X2FjY291bnRfaWQiOiJhY2N0LWZyZXNoIn19.sig2";

        std::fs::write(
            &codex_auth_path,
            serde_json::json!({
                "OPENAI_API_KEY": null,
                "auth_mode": "chatgpt",
                "last_refresh": "2026-01-01T00:00:00Z",
                "tokens": {
                    "access_token": expired_jwt,
                    "refresh_token": "rt_old_secret",
                    "account_id": "acct-old",
                    "id_token": "id_old"
                }
            })
            .to_string(),
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fresh_jwt_owned = fresh_jwt.to_owned();
        let refresh_count = Arc::new(Mutex::new(0u32));
        let refresh_count_srv = Arc::clone(&refresh_count);

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            *refresh_count_srv.lock().unwrap() += 1;
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await.unwrap();
            let body = serde_json::json!({
                "access_token": fresh_jwt_owned,
                "refresh_token": "rt_new_secret",
                "id_token": "id_new",
                "expires_in": 3600
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            let _ = s.shutdown().await;
        });

        let provider = LayeredCredentialProvider::new()
            .with_codex_auth_file(codex_auth_path.clone())
            .with_codex_token_url(HttpUrl::try_new(format!("http://{addr}/oauth/token")).unwrap());

        let first = provider
            .resolve_for("openai-codex", "gpt-6.2-sol")
            .await
            .unwrap();
        srv.await.unwrap();

        assert_eq!(first.bearer_or_api_key.expose_secret(), fresh_jwt);
        assert_eq!(first.extra_headers.len(), 1);
        assert_eq!(first.extra_headers[0].name(), "chatgpt-account-id");
        assert_eq!(first.extra_headers[0].value(), "acct-fresh");

        // Second call uses cached token without hitting refresh endpoint again.
        let second = provider
            .resolve_for("openai-codex", "gpt-6.2-sol")
            .await
            .unwrap();
        assert_eq!(second.bearer_or_api_key.expose_secret(), fresh_jwt);
        assert_eq!(*refresh_count.lock().unwrap(), 1);

        // Verify persisted file preserved auth_mode, updated tokens, and has 0600 perms on Unix.
        let persisted: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&codex_auth_path).unwrap()).unwrap();
        assert_eq!(persisted["auth_mode"], "chatgpt");
        assert_eq!(persisted["tokens"]["access_token"], fresh_jwt);
        assert_eq!(persisted["tokens"]["refresh_token"], "rt_new_secret");
        assert_eq!(persisted["tokens"]["id_token"], "id_new");
        assert_eq!(persisted["tokens"]["account_id"], "acct-fresh");
        assert_ne!(persisted["last_refresh"], "2026-01-01T00:00:00Z");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&codex_auth_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
