//! Profile settings store backed by `<agent_dir>/settings.json`.
//!
//! [`SettingsService`] reads and atomically writes user or organization settings with
//! SHA-256 compare-and-swap revisions (`stale_revision` on concurrent edits) and populates
//! model and provider pickers from the local model catalog.

use crate::model_catalog::profile_model_options;
use allen_protocol::contracts::{Digest, PublicText, SettingField, SettingsView};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

const SETTINGS_FILE: &str = "settings.json";

static SETTINGS_WRITE_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

fn lock_for_settings_path(path: &Path) -> Arc<Mutex<()>> {
    let table = SETTINGS_WRITE_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = table.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(path.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

/// Reads and atomically updates `<agent_dir>/settings.json` with revision CAS.
///
/// Writes serialize per settings path through an in-process mutex, write to a mode `0600`
/// sibling temporary file, fsync, and atomically rename over `settings.json`.
///
/// # Examples
///
/// ```
/// use allen_harness::settings::SettingsService;
/// use serde_json::Value;
///
/// let dir = std::env::temp_dir().join(format!("allen-settings-doc-{}", std::process::id()));
/// let service = SettingsService::for_agent_dir(&dir);
/// let initial = service.read().expect("read defaults");
/// let updated = service
///     .write("todo.eager", Some(Value::Bool(false)), &initial.revision)
///     .expect("update setting");
/// assert_ne!(updated.revision, initial.revision);
///
/// let err = service
///     .write("todo.eager", Some(Value::Bool(true)), &initial.revision)
///     .expect_err("stale revision rejected");
/// assert_eq!(err.code, "stale_revision");
/// let _ = std::fs::remove_dir_all(&dir);
/// ```
#[derive(Clone, Debug)]
pub struct SettingsService {
    agent_dir: PathBuf,
}

/// Startup settings snapshot together with any resolver diagnostic messages.
pub struct LaunchSettings {
    /// Resolved settings fields and their current SHA-256 revision.
    pub view: SettingsView,
    /// Non-fatal diagnostics collected while resolving startup settings, if any.
    pub resolver_errors: Option<Vec<String>>,
}

/// Structured failure returned by [`SettingsService::read`], [`SettingsService::read_launch`],
/// and [`SettingsService::write`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsFailure {
    /// Machine-readable error code (`"unknown_key"`, `"invalid_value"`, `"stale_revision"`,
    /// `"invalid_settings"`, or `"unavailable"`).
    pub code: String,
    /// Human-readable description of why the operation failed.
    pub message: String,
}

impl SettingsFailure {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

struct FieldSpec {
    key: &'static str,
    label: &'static str,
    section: &'static str,
    description: &'static str,
    kind: &'static str,
    editor: &'static str,
    default_fn: fn() -> Value,
    options_fn: Option<fn() -> Vec<Value>>,
    schema_fn: fn() -> Value,
    restart_required: bool,
}

fn schema_fields() -> Vec<FieldSpec> {
    vec![
        FieldSpec {
            key: "model.provider",
            label: "Default Provider",
            section: "Model",
            description: "Provider for the default Rust model. Set model.provider and model.id to match a record in models.json or models-store.json.",
            kind: "string",
            editor: "select",
            default_fn: || Value::String("openrouter".into()),
            options_fn: None,
            schema_fn: || json!({ "type": "string", "hidden": true }),
            restart_required: false,
        },
        FieldSpec {
            key: "model.id",
            label: "Default Model",
            section: "Model",
            description: "The default model for new Rust sessions across all configured providers (provider/id).",
            kind: "string",
            editor: "select",
            default_fn: || Value::String("openrouter/anthropic/claude-sonnet-4-5".into()),
            options_fn: None,
            schema_fn: || json!({ "type": "string" }),
            restart_required: false,
        },
        FieldSpec {
            key: "model.thinking",
            label: "Thinking Level",
            section: "Model",
            description: "Default reasoning effort level for reasoning-capable models.",
            kind: "enum",
            editor: "select",
            default_fn: || Value::String("off".into()),
            options_fn: Some(|| {
                vec![
                    json!("off"),
                    json!("minimal"),
                    json!("low"),
                    json!("medium"),
                    json!("high"),
                ]
            }),
            schema_fn: || json!({ "type": "enum", "values": ["off", "minimal", "low", "medium", "high"] }),
            restart_required: false,
        },
        FieldSpec {
            key: "guards.enabled",
            label: "Command & Path Guards",
            section: "Safety",
            description: "Require approval before risky shell commands and block protected file writes.",
            kind: "boolean",
            editor: "toggle",
            default_fn: || Value::Bool(true),
            options_fn: None,
            schema_fn: || json!({ "type": "boolean" }),
            restart_required: false,
        },
        FieldSpec {
            key: "todo.eager",
            label: "Eager Checklist Tracking",
            section: "Workflow",
            description: "Automatically track multi-step plans and progress items.",
            kind: "boolean",
            editor: "toggle",
            default_fn: || Value::Bool(true),
            options_fn: None,
            schema_fn: || json!({ "type": "boolean" }),
            restart_required: false,
        },
        FieldSpec {
            key: "compaction.enabled",
            label: "Context Compaction",
            section: "Context",
            description: "Automatically compact long conversation histories before hitting context limits.",
            kind: "boolean",
            editor: "toggle",
            default_fn: || Value::Bool(true),
            options_fn: None,
            schema_fn: || json!({ "type": "boolean" }),
            restart_required: false,
        },
        FieldSpec {
            key: "compaction.reserveTokens",
            label: "Compaction Reserve Tokens",
            section: "Context",
            description: "Tokens reserved for output and safety headroom before triggering compaction.",
            kind: "integer",
            editor: "number",
            default_fn: || json!(16384),
            options_fn: None,
            schema_fn: || {
                json!({
                    "type": "integer",
                    "advanced": true,
                    "unit": "tokens",
                    "min": 0,
                    "piDefault": "16384",
                    "presets": [8192, 16384, 32768, 65536]
                })
            },
            restart_required: false,
        },
        FieldSpec {
            key: "theme",
            label: "Appearance Theme",
            section: "Appearance",
            description: "Color theme for terminal and desktop clients.",
            kind: "enum",
            editor: "select",
            default_fn: || Value::String("system".into()),
            options_fn: Some(|| vec![json!("system"), json!("light"), json!("dark")]),
            schema_fn: || json!({ "type": "enum", "values": ["system", "light", "dark"] }),
            restart_required: false,
        },
    ]
}

impl SettingsService {
    /// Creates a [`SettingsService`] rooted at `agent_dir`.
    pub fn for_agent_dir(agent_dir: impl Into<PathBuf>) -> Self {
        Self {
            agent_dir: agent_dir.into(),
        }
    }

    /// Creates a [`SettingsService`] when `agent_dir` is an absolute path, ignoring `_repo_root`.
    ///
    /// Returns `None` if `agent_dir` is relative.
    pub fn from_repo(_repo_root: &Path, agent_dir: &Path) -> Option<Self> {
        if !agent_dir.is_absolute() {
            return None;
        }
        Some(Self::for_agent_dir(agent_dir))
    }

    fn settings_path(&self) -> PathBuf {
        self.agent_dir.join(SETTINGS_FILE)
    }

    fn load_overrides(&self) -> Result<(Map<String, Value>, Digest), SettingsFailure> {
        let path = self.settings_path();
        let raw_bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => b"{}".to_vec(),
            Err(err) => {
                return Err(SettingsFailure::new(
                    "unavailable",
                    format!("cannot read settings.json: {err}"),
                ));
            }
        };
        let parsed: Value = if raw_bytes.iter().all(|b| b.is_ascii_whitespace()) {
            json!({})
        } else {
            serde_json::from_slice(&raw_bytes).map_err(|err| {
                SettingsFailure::new(
                    "invalid_settings",
                    format!("malformed settings.json: {err}"),
                )
            })?
        };
        let map = parsed.as_object().cloned().ok_or_else(|| {
            SettingsFailure::new("invalid_settings", "settings.json must be an object")
        })?;
        let canonical = serde_json::to_vec(&Value::Object(map.clone())).unwrap_or_default();
        let digest = Digest::try_from(allen_protocol::hex_lower(&Sha256::digest(&canonical)))
            .map_err(|e| SettingsFailure::new("unavailable", e))?;
        Ok((map, digest))
    }

    fn save_overrides(&self, map: &Map<String, Value>) -> Result<(), SettingsFailure> {
        #[cfg(unix)]
        if !self.agent_dir.is_dir() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.agent_dir)
                .map_err(|e| {
                    SettingsFailure::new("unavailable", format!("create profile dir: {e}"))
                })?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&self.agent_dir)
            .map_err(|e| SettingsFailure::new("unavailable", format!("create profile dir: {e}")))?;

        let path = self.settings_path();
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
        let bytes = serde_json::to_vec_pretty(&Value::Object(map.clone()))
            .map_err(|e| SettingsFailure::new("unavailable", format!("encode settings: {e}")))?;
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&tmp).map_err(|e| {
            SettingsFailure::new("unavailable", format!("write temp settings: {e}"))
        })?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| SettingsFailure::new("unavailable", format!("sync temp settings: {e}")))?;
        drop(file);
        #[cfg(unix)]
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        fs::rename(&tmp, &path)
            .map_err(|e| SettingsFailure::new("unavailable", format!("replace settings.json: {e}")))
    }

    /// Reads every resolved setting and its current SHA-256 revision.
    ///
    /// # Errors
    ///
    /// Returns [`SettingsFailure`] with code `"invalid_settings"` when `settings.json` is
    /// not a JSON object or cannot be parsed, or `"unavailable"` when the file cannot be read.
    pub fn read(&self) -> Result<SettingsView, SettingsFailure> {
        let (overrides, revision) = self.load_overrides()?;
        let (mut providers, mut model_specs) = profile_model_options(&self.agent_dir);

        let current_provider = overrides
            .get("model.provider")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(ref p) = current_provider {
            let v = Value::String(p.clone());
            if !providers.contains(&v) {
                providers.push(v);
            }
        }
        providers.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        providers.dedup();

        let current_model = overrides
            .get("model.id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(ref id) = current_model {
            let spec = match current_provider.as_deref() {
                Some(p) if !id.contains('/') => format!("{p}/{id}"),
                _ => id.clone(),
            };
            let v = Value::String(spec);
            if !model_specs.contains(&v) {
                model_specs.push(v);
            }
        }
        model_specs.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        model_specs.dedup();

        let fields = schema_fields()
            .into_iter()
            .map(|spec| {
                let (value, provenance) = match overrides.get(spec.key) {
                    Some(v) => (v.clone(), "profile".to_owned()),
                    None => ((spec.default_fn)(), "default".to_owned()),
                };
                let options = match spec.key {
                    "model.provider" => Some(providers.clone()),
                    "model.id" => Some(model_specs.clone()),
                    _ => spec.options_fn.map(|f| f()),
                };
                SettingField {
                    key: spec.key.to_owned(),
                    label: PublicText(spec.label.to_owned()),
                    schema: (spec.schema_fn)(),
                    value,
                    provenance,
                    locked: false,
                    restart_required: spec.restart_required,
                    section: Some(spec.section.to_owned()),
                    description: Some(PublicText(spec.description.to_owned())),
                    kind: Some(spec.kind.to_owned()),
                    editor: Some(spec.editor.to_owned()),
                    options,
                    secret: false,
                }
            })
            .collect();

        Ok(SettingsView { revision, fields })
    }

    /// Reads startup settings together with resolver diagnostics.
    ///
    /// # Errors
    ///
    /// Propagates any [`SettingsFailure`] returned by [`SettingsService::read`].
    pub fn read_launch(&self) -> Result<LaunchSettings, SettingsFailure> {
        let view = self.read()?;
        Ok(LaunchSettings {
            view,
            resolver_errors: Some(Vec::new()),
        })
    }

    /// Applies one setting update (or resets the key to its default when `value` is `None`)
    /// after verifying `settings_revision` matches the current file digest.
    ///
    /// Updating `"model.id"` with a `"provider/model"` spec also updates `"model.provider"`.
    ///
    /// # Errors
    ///
    /// Returns [`SettingsFailure`] with code `"unknown_key"` for unrecognized keys,
    /// `"stale_revision"` when the file changed concurrently, `"invalid_value"` when the
    /// value fails schema validation, or `"unavailable"` on filesystem I/O errors.
    pub fn write(
        &self,
        key: &str,
        value: Option<Value>,
        settings_revision: &Digest,
    ) -> Result<SettingsView, SettingsFailure> {
        let specs = schema_fields();
        let Some(spec) = specs.iter().find(|s| s.key == key) else {
            return Err(SettingsFailure::new(
                "unknown_key",
                format!("unknown setting key {key:?}"),
            ));
        };
        let path_lock = lock_for_settings_path(&self.settings_path());
        let _write_guard = path_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (mut overrides, current_rev) = self.load_overrides()?;
        if current_rev != *settings_revision {
            return Err(SettingsFailure::new(
                "stale_revision",
                "settings changed concurrently; reload and retry",
            ));
        }
        match value {
            Some(val) => {
                validate_value(spec, &val)?;
                if key == "model.id"
                    && let Some(spec_str) = val.as_str()
                    && let Some((prov, _)) = spec_str.split_once('/')
                {
                    overrides.insert("model.provider".to_owned(), Value::String(prov.to_owned()));
                }
                overrides.insert(key.to_owned(), val);
            }
            None => {
                overrides.remove(key);
            }
        }
        self.save_overrides(&overrides)?;
        self.read()
    }
}

fn validate_value(spec: &FieldSpec, value: &Value) -> Result<(), SettingsFailure> {
    match spec.kind {
        "boolean" => {
            if !value.is_boolean() {
                return Err(SettingsFailure::new("invalid_value", "expected boolean"));
            }
        }
        "integer" => {
            if value.as_u64().is_none() {
                return Err(SettingsFailure::new(
                    "invalid_value",
                    "expected non-negative integer",
                ));
            }
        }
        "string" => {
            if !value.is_string() {
                return Err(SettingsFailure::new("invalid_value", "expected string"));
            }
        }
        "enum" => {
            let allowed = spec.options_fn.map(|f| f()).unwrap_or_default();
            if !allowed.contains(value) {
                return Err(SettingsFailure::new(
                    "invalid_value",
                    "value not in allowed enum options",
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn native_settings_service_reads_writes_and_rejects_stale_revisions() {
        let scratch = std::env::temp_dir().join(format!(
            "allen-native-settings-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let service = SettingsService::for_agent_dir(&scratch);
        let initial = service.read().expect("initial settings read");
        let todo = initial
            .fields
            .iter()
            .find(|f| f.key == "todo.eager")
            .expect("todo.eager");
        assert_eq!(todo.value, Value::Bool(true));

        let updated = service
            .write("todo.eager", Some(Value::Bool(false)), &initial.revision)
            .expect("write succeeds");
        assert_ne!(updated.revision, initial.revision);
        assert_eq!(
            updated
                .fields
                .iter()
                .find(|f| f.key == "todo.eager")
                .unwrap()
                .value,
            Value::Bool(false)
        );

        let stale = service
            .write("todo.eager", Some(Value::Bool(true)), &initial.revision)
            .expect_err("stale revision must be rejected");
        assert_eq!(stale.code, "stale_revision");

        let _ = fs::remove_dir_all(&scratch);
    }
}
