//! Persists profile-scoped credentials (`auth.json`) and model catalogs
//! (`models-store.json` and `models.json`) using atomic `0600` file writes.
//!
//! Host authority daemons, CLIs, and harness consumers share this module so profile files stay
//! consistent across workstation and server processes.
//!
//! - [`AuthFileStore`] reads and atomically updates `<agent_dir>/auth.json`, propagating
//!   corrupt JSON and permission errors rather than treating them as missing keys.
//! - [`ProfileModelCatalog`] loads `<agent_dir>/models-store.json` overlaid with
//!   `<agent_dir>/models.json`, falls back to built-in model metadata when neither file
//!   supplies entries, enforces strict provider-scoped lookup via
//!   [`ProfileModelCatalog::resolve`], and merges live provider syncs without discarding
//!   built-in or previously recorded pricing.

#![forbid(unsafe_code)]

use crate::ProviderKey;
use allen_model::catalog::{
    CatalogModelRecord, NativeProviderId, all_builtin_fallback_models, builtin_fallback_models,
    merge_builtin_model_metadata,
};
use allen_model::provider::WireProtocol;
use allen_types::secret::{SecretError, SecretString};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

/// Failure returned by [`AuthFileStore`] and [`ProfileModelCatalog`] file operations.
#[non_exhaustive]
#[derive(Debug)]
pub enum ProfileStoreError {
    /// A provider identifier failed [`ProviderKey::try_new`] validation.
    InvalidProviderKey,
    /// A credential value failed [`SecretString`] validation.
    InvalidSecret(SecretError),
    /// Creating the parent profile directory with `0700` permissions failed.
    CreateDir {
        /// Directory path that could not be created.
        path: PathBuf,
        /// Underlying operating-system I/O error.
        source: std::io::Error,
    },
    /// Reading, creating, writing, syncing, or renaming a profile file failed.
    Io {
        /// Short name of the failed filesystem operation (for example, `"read"` or `"sync"`).
        operation: &'static str,
        /// File path involved in the operation.
        path: PathBuf,
        /// Underlying operating-system I/O error.
        source: std::io::Error,
    },
    /// An existing profile JSON file could not be parsed as valid JSON.
    InvalidJson {
        /// Path to the malformed JSON file.
        path: PathBuf,
        /// Underlying `serde_json` parse error.
        source: serde_json::Error,
    },
    /// An existing profile JSON file parsed as a non-object value (such as an array or primitive).
    NonObjectJson {
        /// Path to the file whose top-level JSON value was not an object.
        path: PathBuf,
    },
    /// Serializing updated profile data to pretty JSON failed.
    EncodeJson {
        /// Logical file name being serialized (for example, `"auth.json"`).
        target: &'static str,
        /// Underlying `serde_json` serialization error.
        source: serde_json::Error,
    },
}

impl fmt::Display for ProfileStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProviderKey => f.write_str(
                "provider key must be non-empty and contain no whitespace or control characters",
            ),
            Self::InvalidSecret(err) => fmt::Display::fmt(err, f),
            Self::CreateDir { path, source } => {
                write!(f, "failed to create directory {}: {source}", path.display())
            }
            Self::Io {
                operation,
                path,
                source,
            } => write!(f, "failed to {operation} {}: {source}", path.display()),
            Self::InvalidJson { path, source } => {
                write!(f, "invalid JSON in {}: {source}", path.display())
            }
            Self::NonObjectJson { path } => {
                write!(f, "{} must contain a JSON object", path.display())
            }
            Self::EncodeJson { target, source } => {
                write!(f, "failed to encode {target}: {source}")
            }
        }
    }
}

impl std::error::Error for ProfileStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidSecret(err) => Some(err),
            Self::CreateDir { source, .. } | Self::Io { source, .. } => Some(source),
            Self::InvalidJson { source, .. } | Self::EncodeJson { source, .. } => Some(source),
            Self::InvalidProviderKey | Self::NonObjectJson { .. } => None,
        }
    }
}

impl From<SecretError> for ProfileStoreError {
    fn from(err: SecretError) -> Self {
        Self::InvalidSecret(err)
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), ProfileStoreError> {
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|source| ProfileStoreError::CreateDir {
                path: dir.to_path_buf(),
                source,
            })
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|source| ProfileStoreError::CreateDir {
            path: dir.to_path_buf(),
            source,
        })
    }
}

pub(crate) fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), ProfileStoreError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(&tmp).map_err(|source| ProfileStoreError::Io {
        operation: "create temp file",
        path: tmp.clone(),
        source,
    })?;
    file.write_all(bytes)
        .map_err(|source| ProfileStoreError::Io {
            operation: "write",
            path: tmp.clone(),
            source,
        })?;
    file.sync_all().map_err(|source| ProfileStoreError::Io {
        operation: "sync",
        path: tmp.clone(),
        source,
    })?;
    drop(file);
    #[cfg(unix)]
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, path).map_err(|source| ProfileStoreError::Io {
        operation: "rename into",
        path: path.to_path_buf(),
        source,
    })
}

/// Atomic `0600` JSON store for `<agent_dir>/auth.json` with an optional read fallback.
///
/// Writes always target the primary path by writing and syncing a `0600` temporary file
/// before renaming it into place, creating missing parent directories with mode `0700` on
/// Unix. Reads check the primary file first and fall back to the secondary path when
/// configured.
///
/// # Examples
///
/// ```rust,no_run
/// use allen_credentials::profile_store::AuthFileStore;
/// use allen_credentials::{ProviderKey, SecretString};
///
/// # fn demo() -> Result<(), Box<dyn std::error::Error>> {
/// let store = AuthFileStore::file("/path/to/agent/auth.json");
/// let provider = ProviderKey::try_new("anthropic")?;
/// let key = SecretString::try_new("sk-ant-example")?;
/// store.write_api_key(&provider, &key)?;
/// assert_eq!(
///     store.read_api_key("anthropic")?.map(|s| s.expose_secret().to_owned()),
///     Some("sk-ant-example".to_owned())
/// );
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct AuthFileStore {
    primary: PathBuf,
    fallback: Option<PathBuf>,
}

impl AuthFileStore {
    /// Creates a store backed by a single `auth.json` file at `path`.
    #[must_use]
    pub fn file(path: impl Into<PathBuf>) -> Self {
        Self {
            primary: path.into(),
            fallback: None,
        }
    }

    /// Creates a store that writes to `primary` and falls back to `fallback` on reads
    /// when `primary` does not contain an entry for the requested provider.
    #[must_use]
    pub fn layered(primary: impl Into<PathBuf>, fallback: impl Into<PathBuf>) -> Self {
        Self {
            primary: primary.into(),
            fallback: Some(fallback.into()),
        }
    }

    fn load_map(path: &Path) -> Result<Map<String, Value>, ProfileStoreError> {
        if !path.exists() {
            return Ok(Map::new());
        }
        let raw = fs::read_to_string(path).map_err(|source| ProfileStoreError::Io {
            operation: "read",
            path: path.to_path_buf(),
            source,
        })?;
        if raw.trim().is_empty() {
            return Ok(Map::new());
        }
        let val: Value =
            serde_json::from_str(&raw).map_err(|source| ProfileStoreError::InvalidJson {
                path: path.to_path_buf(),
                source,
            })?;
        match val {
            Value::Object(map) => Ok(map),
            _ => Err(ProfileStoreError::NonObjectJson {
                path: path.to_path_buf(),
            }),
        }
    }

    /// Reads the raw JSON entry for `provider` from the primary file, then the fallback file.
    ///
    /// Normalizes `provider` through [`ProviderKey::try_new`] before lookup. Missing or
    /// whitespace-only files return `Ok(None)`.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`ProfileStoreError::InvalidProviderKey`] when `provider` is invalid.
    /// - [`ProfileStoreError::Io`] on filesystem read failures.
    /// - [`ProfileStoreError::InvalidJson`] or [`ProfileStoreError::NonObjectJson`] when
    ///   an existing file is corrupt.
    pub fn read(&self, provider: &str) -> Result<Option<Value>, ProfileStoreError> {
        let key =
            ProviderKey::try_new(provider).map_err(|_| ProfileStoreError::InvalidProviderKey)?;
        let primary = Self::load_map(&self.primary)?;
        if let Some(entry) = primary.get(key.as_str()) {
            return Ok(Some(entry.clone()));
        }
        if let Some(ref fb) = self.fallback
            && fb != &self.primary
        {
            let fallback_map = Self::load_map(fb)?;
            if let Some(entry) = fallback_map.get(key.as_str()) {
                return Ok(Some(entry.clone()));
            }
        }
        Ok(None)
    }

    /// Reads the API key configured for `provider`, accepting string entries or objects
    /// with `"type": "api_key"` (or no `"type"` field) and a `"key"`, `"apiKey"`, or
    /// `"api_key"` field.
    ///
    /// Returns `Ok(None)` when no entry exists or when the entry has a non-`api_key` type
    /// (such as an OAuth record). Propagates corrupt `auth.json` and I/O permission
    /// failures instead of swallowing them as `None`.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::read`], plus [`ProfileStoreError::InvalidSecret`]
    /// if the stored key fails [`SecretString`] validation.
    pub fn read_api_key(&self, provider: &str) -> Result<Option<SecretString>, ProfileStoreError> {
        let Some(entry) = self.read(provider)? else {
            return Ok(None);
        };
        if let Some(s) = entry.as_str() {
            let trimmed = s.trim();
            return match trimmed.is_empty() {
                true => Ok(None),
                false => Ok(Some(SecretString::try_new(trimmed)?)),
            };
        }
        let is_api_key = entry
            .get("type")
            .and_then(Value::as_str)
            .is_none_or(|t| t == "api_key");
        if !is_api_key {
            return Ok(None);
        }
        let raw = entry
            .get("key")
            .or_else(|| entry.get("apiKey"))
            .or_else(|| entry.get("api_key"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|k| !k.is_empty());
        match raw {
            Some(k) => Ok(Some(SecretString::try_new(k)?)),
            None => Ok(None),
        }
    }

    /// Atomically writes an `api_key` entry for `provider` into the primary `auth.json` file.
    ///
    /// Preserves entries for all other providers in the primary file and writes with mode
    /// `0600` on Unix.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`ProfileStoreError::InvalidSecret`] if `api_key` is whitespace-only.
    /// - [`ProfileStoreError::InvalidJson`] or [`ProfileStoreError::NonObjectJson`] if the
    ///   existing primary file is corrupt.
    /// - [`ProfileStoreError::CreateDir`], [`ProfileStoreError::EncodeJson`], or
    ///   [`ProfileStoreError::Io`] if persisting the updated file fails.
    pub fn write_api_key(
        &self,
        provider: &ProviderKey,
        api_key: &SecretString,
    ) -> Result<(), ProfileStoreError> {
        let trimmed = api_key.expose_secret().trim();
        if trimmed.is_empty() {
            return Err(ProfileStoreError::InvalidSecret(SecretError::Empty));
        }
        let mut map = Self::load_map(&self.primary)?;
        map.insert(
            provider.as_str().to_owned(),
            json!({
                "type": "api_key",
                "key": trimmed,
            }),
        );
        let bytes = serde_json::to_vec_pretty(&Value::Object(map)).map_err(|source| {
            ProfileStoreError::EncodeJson {
                target: "auth.json",
                source,
            }
        })?;
        write_atomic_private(&self.primary, &bytes)
    }

    /// Removes `provider` from the primary `auth.json` file if present.
    ///
    /// Returns `Ok(true)` if an entry was removed and persisted, or `Ok(false)` if the
    /// primary file had no entry for `provider` (leaving the file untouched). Does not
    /// modify any configured fallback file.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileStoreError::InvalidProviderKey`], [`ProfileStoreError::InvalidJson`],
    /// [`ProfileStoreError::NonObjectJson`], [`ProfileStoreError::EncodeJson`],
    /// [`ProfileStoreError::CreateDir`], or [`ProfileStoreError::Io`] on validation, parse,
    /// or write failures.
    pub fn remove(&self, provider: &str) -> Result<bool, ProfileStoreError> {
        let key =
            ProviderKey::try_new(provider).map_err(|_| ProfileStoreError::InvalidProviderKey)?;
        let mut map = Self::load_map(&self.primary)?;
        let removed = map.remove(key.as_str()).is_some();
        if removed {
            let bytes = serde_json::to_vec_pretty(&Value::Object(map)).map_err(|source| {
                ProfileStoreError::EncodeJson {
                    target: "auth.json",
                    source,
                }
            })?;
            write_atomic_private(&self.primary, &bytes)?;
        }
        Ok(removed)
    }
}

/// Origin of the model entries held in a [`LoadedModelCatalog`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CatalogSource {
    /// At least one valid model entry was loaded from `<agent_dir>/models-store.json` or
    /// `<agent_dir>/models.json`.
    ProfileFiles,
    /// Neither profile file supplied valid entries, so built-in fallback models were used.
    BuiltinFallback,
}

/// Result of [`ProfileModelCatalog::load_authoritative`], pairing the loaded catalog
/// with the [`CatalogSource`] that supplied its entries.
#[derive(Clone, Debug)]
pub struct LoadedModelCatalog {
    /// Resolved model catalog keyed by `<provider>/<model_id>` spec.
    pub catalog: ProfileModelCatalog,
    /// Indicates whether the entries came from profile files or built-in fallbacks.
    pub source: CatalogSource,
}

/// Authoritative profile model catalog combining `<agent_dir>/models-store.json`,
/// `<agent_dir>/models.json`, and built-in fallback models from `allen-model`.
///
/// Entries are indexed deterministically by `<provider>/<model_id>` (`CatalogModelRecord::spec`).
///
/// # Examples
///
/// ```rust
/// use allen_credentials::profile_store::ProfileModelCatalog;
///
/// let catalog = ProfileModelCatalog::builtin_fallback();
/// assert!(catalog.resolve("anthropic", "claude-sonnet-4-5").is_some());
/// // Strict provider lookup never crosses provider boundaries.
/// assert!(catalog.resolve("openai", "claude-sonnet-4-5").is_none());
/// // Cross-provider lookup must be requested explicitly.
/// assert!(catalog.resolve_any_provider("claude-sonnet-4-5").is_some());
/// ```
#[derive(Clone, Debug, Default)]
pub struct ProfileModelCatalog {
    entries: BTreeMap<String, CatalogModelRecord>,
}

impl ProfileModelCatalog {
    /// Builds a catalog populated with every built-in fallback model from `allen-model`.
    #[must_use]
    pub fn builtin_fallback() -> Self {
        let mut entries = BTreeMap::new();
        for rec in all_builtin_fallback_models() {
            entries.insert(rec.spec(), rec);
        }
        Self { entries }
    }

    /// Loads `<agent_dir>/models-store.json` and overlays `<agent_dir>/models.json`.
    ///
    /// Reports [`CatalogSource::ProfileFiles`] when at least one profile file supplied
    /// valid model entries, or falls back to [`Self::builtin_fallback`] with
    /// [`CatalogSource::BuiltinFallback`] when both files are missing, empty, or invalid.
    #[must_use]
    pub fn load_authoritative(agent_dir: &Path) -> LoadedModelCatalog {
        let mut entries = BTreeMap::new();
        let mut from_files = false;

        // 1. models-store.json: `{ "<provider>": { "models": [ ... ] } }`
        let store_path = agent_dir.join("models-store.json");
        if let Ok(raw) = fs::read_to_string(&store_path)
            && let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&raw)
        {
            for (provider_key, block) in root {
                if let Some(arr) = block.get("models").and_then(Value::as_array) {
                    for item in arr {
                        if let Some(rec) = parse_loose_record(item, Some(&provider_key)) {
                            entries.insert(rec.spec(), rec);
                            from_files = true;
                        }
                    }
                }
            }
        }

        // 2. models.json: `{ "<provider>/<id>": { ... } }` or `{ "providers": { ... } }`
        let models_path = agent_dir.join("models.json");
        if let Ok(raw) = fs::read_to_string(&models_path)
            && let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&raw)
        {
            for (key, val) in root {
                if key == "providers"
                    && let Some(prov_map) = val.as_object()
                {
                    for (prov_name, prov_val) in prov_map {
                        if let Some(models) = prov_val.get("models").and_then(Value::as_array) {
                            for item in models {
                                if let Some(rec) = parse_loose_record(item, Some(prov_name)) {
                                    entries.insert(rec.spec(), rec);
                                    from_files = true;
                                }
                            }
                        }
                    }
                } else if let Some(rec) =
                    parse_loose_record(&val, key.split_once('/').map(|(p, _)| p))
                {
                    entries.insert(rec.spec(), rec);
                    from_files = true;
                }
            }
        }

        if entries.is_empty() || !from_files {
            return LoadedModelCatalog {
                catalog: Self::builtin_fallback(),
                source: CatalogSource::BuiltinFallback,
            };
        }
        if !entries
            .values()
            .any(|rec| rec.provider.eq_ignore_ascii_case("openai-codex"))
        {
            for rec in builtin_fallback_models(NativeProviderId::OpenAiCodex) {
                entries.insert(rec.spec(), rec);
            }
        }
        LoadedModelCatalog {
            catalog: Self { entries },
            source: CatalogSource::ProfileFiles,
        }
    }

    /// Iterates over all catalog records in deterministic `<provider>/<model_id>` order.
    #[must_use = "catalog entries iterator is lazy and must be consumed"]
    pub fn entries(&self) -> impl Iterator<Item = &CatalogModelRecord> {
        self.entries.values()
    }

    /// Looks up a model record by its full `"<provider>/<model_id>"` spec string.
    #[must_use]
    pub fn get_by_spec(&self, spec: &str) -> Option<&CatalogModelRecord> {
        self.entries.get(spec)
    }

    /// Resolves `(provider, model_id)` strictly within `provider`, never falling back to
    /// another provider that shares the same model identifier.
    #[must_use]
    pub fn resolve(&self, provider: &str, model_id: &str) -> Option<&CatalogModelRecord> {
        let spec = format!("{provider}/{model_id}");
        self.entries.get(&spec)
    }

    /// Resolves `model_id` across any provider in the catalog in deterministic spec order.
    #[must_use]
    pub fn resolve_any_provider(&self, model_id: &str) -> Option<&CatalogModelRecord> {
        self.entries.values().find(|m| m.id == model_id)
    }

    /// Atomically replaces all models for `provider` in `<agent_dir>/models-store.json`
    /// and `<agent_dir>/models.json` while preserving entries belonging to other providers.
    ///
    /// Enriches each incoming record with built-in metadata via `merge_builtin_model_metadata`
    /// and preserves prior non-zero per-model pricing when a live sync reports zero cost.
    /// Returns the number of merged model records written for `provider`.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileStoreError::CreateDir`], [`ProfileStoreError::EncodeJson`], or
    /// [`ProfileStoreError::Io`] if creating `agent_dir`, serializing JSON, or atomically
    /// writing either catalog file fails.
    pub fn prune_and_merge_provider(
        agent_dir: &Path,
        provider: NativeProviderId,
        records: &[CatalogModelRecord],
    ) -> Result<usize, ProfileStoreError> {
        ensure_private_dir(agent_dir)?;
        let prov_str = provider.as_str();

        // Update models-store.json
        let store_path = agent_dir.join("models-store.json");
        let mut store_map = fs::read_to_string(&store_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();

        // Collect existing provider records so non-zero pricing is preserved if live sync returns 0.
        let mut existing_by_id: BTreeMap<String, CatalogModelRecord> = BTreeMap::new();
        if let Some(arr) = store_map
            .get(prov_str)
            .and_then(|block| block.get("models"))
            .and_then(Value::as_array)
        {
            for item in arr {
                if let Some(prev) = parse_loose_record(item, Some(prov_str)) {
                    existing_by_id.insert(prev.id.clone(), prev);
                }
            }
        }

        let merged_records: Vec<CatalogModelRecord> = records
            .iter()
            .cloned()
            .map(|mut rec| {
                merge_builtin_model_metadata(&mut rec);
                if rec.cost.input == 0.0
                    && rec.cost.output == 0.0
                    && let Some(prev) = existing_by_id.get(&rec.id)
                    && !prev.cost.is_zero()
                {
                    rec.cost = prev.cost;
                }
                rec
            })
            .collect();

        store_map.insert(
            prov_str.to_owned(),
            json!({
                "models": &merged_records,
            }),
        );
        let store_bytes =
            serde_json::to_vec_pretty(&Value::Object(store_map)).map_err(|source| {
                ProfileStoreError::EncodeJson {
                    target: "models-store.json",
                    source,
                }
            })?;
        write_atomic_private(&store_path, &store_bytes)?;

        // Update models.json
        let models_path = agent_dir.join("models.json");
        let mut models_map = fs::read_to_string(&models_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        let prefix = format!("{prov_str}/");
        models_map.retain(|k, v| {
            !k.starts_with(&prefix) && v.get("provider").and_then(Value::as_str) != Some(prov_str)
        });
        for rec in &merged_records {
            models_map.insert(rec.spec(), rec.to_json_value());
        }
        let models_bytes =
            serde_json::to_vec_pretty(&Value::Object(models_map)).map_err(|source| {
                ProfileStoreError::EncodeJson {
                    target: "models.json",
                    source,
                }
            })?;
        write_atomic_private(&models_path, &models_bytes)?;

        Ok(merged_records.len())
    }
}

fn parse_loose_record(val: &Value, default_provider: Option<&str>) -> Option<CatalogModelRecord> {
    let obj = val.as_object()?;
    let id = obj.get("id").and_then(Value::as_str)?.trim();
    if id.is_empty() {
        return None;
    }
    let provider = obj
        .get("provider")
        .and_then(Value::as_str)
        .or(default_provider)?
        .trim();
    if provider.is_empty() {
        return None;
    }
    let native = NativeProviderId::from_alias(provider);
    let default_api = native
        .map(|p| p.spec().api)
        .unwrap_or(WireProtocol::OpenAiCompletions);
    let default_base = native
        .map(|p| p.spec().default_base_url)
        .unwrap_or("https://openrouter.ai/api/v1");
    let api = match obj.get("api") {
        Some(v) => {
            let raw = v.as_str()?.trim();
            if raw.is_empty() {
                default_api
            } else {
                WireProtocol::parse(raw)?
            }
        }
        None => default_api,
    };
    let base_url = obj
        .get("baseUrl")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(default_base)
        .to_owned();
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(id)
        .to_owned();
    let reasoning = obj
        .get("reasoning")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let input = obj
        .get("input")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_else(|| vec!["text".to_owned()]);
    let cost = obj
        .get("cost")
        .and_then(|c| serde_json::from_value(c.clone()).ok())
        .unwrap_or_default();
    let context_window = obj
        .get("contextWindow")
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .unwrap_or(128_000);
    let max_tokens = obj
        .get("maxTokens")
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .unwrap_or(16_384);
    Some(CatalogModelRecord {
        id: id.to_owned(),
        name,
        api,
        provider: provider.to_owned(),
        base_url,
        reasoning,
        input,
        cost,
        context_window,
        max_tokens,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_model::catalog::builtin_fallback_models;

    #[test]
    fn auth_file_store_propagates_corrupt_json_and_round_trips_secret() {
        let dir =
            std::env::temp_dir().join(format!("allen-auth-store-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let auth_path = dir.join("auth.json");
        let store = AuthFileStore::file(&auth_path);

        // Missing file -> Ok(None)
        assert_eq!(store.read_api_key("openai").unwrap(), None);

        // Corrupt JSON -> Err(InvalidJson), never swallowed as Ok(None)!
        fs::write(&auth_path, "{corrupt json").unwrap();
        assert!(matches!(
            store.read_api_key("openai"),
            Err(ProfileStoreError::InvalidJson { .. })
        ));

        // Valid write & read
        fs::remove_file(&auth_path).unwrap();
        let prov = ProviderKey::try_new("OpenAI").unwrap();
        let secret = SecretString::try_new("sk-test-123").unwrap();
        store.write_api_key(&prov, &secret).unwrap();
        let read_back = store.read_api_key("openai").unwrap().unwrap();
        assert_eq!(read_back.expose_secret(), "sk-test-123");
        assert!(store.remove("openai").unwrap());
        assert_eq!(store.read_api_key("openai").unwrap(), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn profile_model_catalog_enforces_strict_provider_resolve_and_reports_source() {
        let dir =
            std::env::temp_dir().join(format!("allen-catalog-store-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let fallback = ProfileModelCatalog::load_authoritative(&dir);
        assert_eq!(fallback.source, CatalogSource::BuiltinFallback);

        // Strict provider match must NOT fall back across providers
        assert!(
            fallback
                .catalog
                .resolve("anthropic", "claude-sonnet-4-5")
                .is_some()
        );
        assert!(
            fallback
                .catalog
                .resolve("openai", "claude-sonnet-4-5")
                .is_none()
        );
        assert!(
            fallback
                .catalog
                .resolve_any_provider("claude-sonnet-4-5")
                .is_some()
        );

        // Persisting provider records switches source to ProfileFiles
        let openai_models = builtin_fallback_models(NativeProviderId::OpenAi);
        let written = ProfileModelCatalog::prune_and_merge_provider(
            &dir,
            NativeProviderId::OpenAi,
            &openai_models,
        )
        .unwrap();
        assert_eq!(written, openai_models.len());

        let loaded = ProfileModelCatalog::load_authoritative(&dir);
        assert_eq!(loaded.source, CatalogSource::ProfileFiles);
        assert!(loaded.catalog.resolve("openai", "gpt-5").is_some());
        assert!(loaded.catalog.resolve("anthropic", "gpt-5").is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_and_merge_provider_preserves_builtin_and_prior_pricing() {
        let dir =
            std::env::temp_dir().join(format!("allen-catalog-pricing-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Seed a previously-priced custom OpenAI model so a later zero-cost live sync cannot wipe it.
        let seeded = vec![CatalogModelRecord {
            id: "custom-org-model".to_owned(),
            name: "Custom Org Model".to_owned(),
            api: WireProtocol::OpenAiResponses,
            provider: "openai".to_owned(),
            base_url: "https://api.openai.com/v1".to_owned(),
            reasoning: false,
            input: vec!["text".to_owned()],
            cost: allen_model::catalog::CatalogModelCost {
                input: 4.5,
                output: 12.0,
                cache_read: 0.0,
                cache_write: 0.0,
            },
            context_window: 256_000,
            max_tokens: 32_768,
        }];
        ProfileModelCatalog::prune_and_merge_provider(&dir, NativeProviderId::OpenAi, &seeded)
            .unwrap();

        // Simulate a live sync returning zero-cost records and placeholder default limits.
        let live_zero_cost = vec![
            CatalogModelRecord {
                id: "gpt-5".to_owned(),
                name: "gpt-5".to_owned(),
                api: WireProtocol::OpenAiResponses,
                provider: "openai".to_owned(),
                base_url: "https://api.openai.com/v1".to_owned(),
                reasoning: true,
                input: vec!["text".to_owned()],
                cost: allen_model::catalog::CatalogModelCost::default(),
                context_window: 128_000,
                max_tokens: 16_384,
            },
            CatalogModelRecord {
                id: "custom-org-model".to_owned(),
                name: "Custom Org Model".to_owned(),
                api: WireProtocol::OpenAiResponses,
                provider: "openai".to_owned(),
                base_url: "https://api.openai.com/v1".to_owned(),
                reasoning: false,
                input: vec!["text".to_owned()],
                cost: allen_model::catalog::CatalogModelCost::default(),
                context_window: 256_000,
                max_tokens: 32_768,
            },
        ];
        ProfileModelCatalog::prune_and_merge_provider(
            &dir,
            NativeProviderId::OpenAi,
            &live_zero_cost,
        )
        .unwrap();

        let loaded = ProfileModelCatalog::load_authoritative(&dir);
        let gpt5 = loaded.catalog.resolve("openai", "gpt-5").unwrap();
        assert_eq!(gpt5.cost.input, 1.25);
        assert_eq!(gpt5.cost.output, 10.0);
        assert_eq!(gpt5.context_window, 400_000);
        assert_eq!(gpt5.max_tokens, 128_000);

        let custom = loaded
            .catalog
            .resolve("openai", "custom-org-model")
            .unwrap();
        assert_eq!(custom.cost.input, 4.5);
        assert_eq!(custom.cost.output, 12.0);

        let _ = fs::remove_dir_all(&dir);
    }
}
