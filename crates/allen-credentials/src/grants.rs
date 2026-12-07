//! Loads write-only [`allen_http::grants::CredentialGrant`] stores from JSON configs and
//! `0600` profile files using safe `$ENV_VAR` expansion without shell substitution.

use crate::{CredentialError, resolve_config_value};
use allen_http::grants::{
    CredentialGrant, GrantAllowPolicy, GrantError, GrantKind, GrantName, InMemoryGrantStore,
    OriginPattern,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Maximum permitted byte length of a JSON grants bundle read by [`load_grant_store_from_file`] (`1 MiB`).
pub const MAX_GRANT_FILE_BYTES: usize = 1024 * 1024;

/// Failure returned when loading an [`InMemoryGrantStore`] from JSON or a grant file.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum GrantFileError {
    /// Reading or inspecting the grant file failed.
    #[error("failed to read grants file {}: {source}", .path.display())]
    Io {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying OS I/O error.
        source: std::io::Error,
    },
    /// Target path is a symbolic link rather than a confined regular file.
    #[error("grants file {} must not be a symbolic link", .path.display())]
    SymlinkNotAllowed {
        /// Symbolic link path that was refused.
        path: PathBuf,
    },
    /// Target path is a directory, FIFO, socket, or device instead of a regular file.
    #[error("grants path {} must be a regular file", .path.display())]
    NotRegularFile {
        /// Non-regular path that was refused.
        path: PathBuf,
    },
    /// Target file permissions expose group/other access or setuid/setgid bits on Unix.
    #[error(
        "grants file {} has insecure permissions {mode:#05o}; require owner-only access (mode & 0o077 == 0, such as 0o600 or 0o400)",
        .path.display()
    )]
    InsecurePermissions {
        /// File path whose permissions failed validation.
        path: PathBuf,
        /// Observed Unix permission bits (`mode & 0o7777`).
        mode: u32,
    },
    /// Target file exceeds [`MAX_GRANT_FILE_BYTES`].
    #[error(
        "grants file {} exceeds maximum allowed size ({size_bytes} > {max_bytes} bytes)",
        .path.display()
    )]
    FileTooLarge {
        /// File path that exceeded the size cap.
        path: PathBuf,
        /// Observed byte length.
        size_bytes: u64,
        /// Configured upper bound ([`MAX_GRANT_FILE_BYTES`]).
        max_bytes: usize,
    },
    /// Parsing the grant JSON failed.
    #[error("invalid grants JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    /// Top-level JSON value was not an object.
    #[error("grants JSON must be an object")]
    NonObjectJson,
    /// Expanding or validating a secret value failed.
    #[error(transparent)]
    Credential(#[from] CredentialError),
    /// Validating a grant name, origin, kind, or caller allowlist failed.
    #[error(transparent)]
    Grant(#[from] GrantError),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantEntryWire {
    kind: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    param: Option<String>,
    #[serde(default)]
    username: Option<String>,
    origins: Vec<String>,
    #[serde(default)]
    allowed_callers: Vec<String>,
    secret: String,
}

fn build_grant_kind(entry: &GrantEntryWire) -> Result<GrantKind, GrantFileError> {
    match entry.kind.trim().to_ascii_lowercase().as_str() {
        "bearer" => Ok(GrantKind::Bearer),
        "header" => {
            let name = entry.name.as_deref().ok_or_else(|| {
                GrantError::InvalidKind("header grant entry requires `name`".to_owned())
            })?;
            Ok(GrantKind::header(name)?)
        }
        "query" => {
            let param = entry.param.as_deref().ok_or_else(|| {
                GrantError::InvalidKind("query grant entry requires `param`".to_owned())
            })?;
            Ok(GrantKind::query(param)?)
        }
        "basic" => {
            let username = entry.username.as_deref().ok_or_else(|| {
                GrantError::InvalidKind("basic grant entry requires `username`".to_owned())
            })?;
            Ok(GrantKind::basic(username)?)
        }
        other => Err(GrantError::InvalidKind(format!(
            "unsupported grant kind '{other}'; expected bearer, header, query, or basic"
        ))
        .into()),
    }
}

/// Parses a JSON grant specification into a populated [`InMemoryGrantStore`].
///
/// Accepts either `{ "grants": { "<name>": { ... } } }` or `{ "<name>": { ... } }`.
/// Every `secret` field passes through [`resolve_config_value`], expanding `$VAR` / `${VAR}`
/// environment references while rejecting shell command substitution (`$(...)` or backticks).
///
/// # Errors
///
/// Returns [`GrantFileError`] on malformed JSON, forbidden shell substitution, missing
/// environment variables, or invalid grant names/origins/kinds/callers.
pub fn load_grant_store_from_json(raw: &str) -> Result<InMemoryGrantStore, GrantFileError> {
    let val: serde_json::Value = serde_json::from_str(raw)?;
    let obj = val.as_object().ok_or(GrantFileError::NonObjectJson)?;
    let entries_val = if obj.len() == 1
        && let Some(inner) = obj.get("grants").and_then(|v| v.as_object())
        && !inner.contains_key("kind")
        && !inner.contains_key("secret")
    {
        serde_json::Value::Object(inner.clone())
    } else {
        serde_json::Value::Object(obj.clone())
    };
    let map: BTreeMap<String, GrantEntryWire> = serde_json::from_value(entries_val)?;
    let store = InMemoryGrantStore::new();
    for (name_raw, entry) in map {
        let name = GrantName::try_new(name_raw)?;
        let kind = build_grant_kind(&entry)?;
        let mut origins = Vec::with_capacity(entry.origins.len());
        for origin_raw in entry.origins {
            origins.push(OriginPattern::try_new(origin_raw)?);
        }
        let allow = GrantAllowPolicy::only(entry.allowed_callers)?;
        let secret = resolve_config_value(&entry.secret)?;
        let grant = CredentialGrant::try_new(name, kind, origins, allow, secret)?;
        store.insert_sync(grant);
    }
    Ok(store)
}

/// Reads `path` and loads its JSON credential grants into an [`InMemoryGrantStore`].
///
/// Enforces fail-closed file hygiene before parsing:
/// - Rejects symbolic links (`symlink_metadata`) and non-regular files.
/// - On Unix, verifies `(dev, ino)` continuity between `lstat` and `fstat` and rejects any
///   file with group/other permissions (`mode & 0o077 != 0`) or setuid/setgid bits (`0o6000`).
/// - Rejects files larger than [`MAX_GRANT_FILE_BYTES`] (`1 MiB`).
///
/// # Errors
///
/// Returns [`GrantFileError`] on symlink/file-type/permission/size violations, I/O errors, or
/// validation errors from [`load_grant_store_from_json`].
pub fn load_grant_store_from_file(path: &Path) -> Result<InMemoryGrantStore, GrantFileError> {
    let lmeta = std::fs::symlink_metadata(path).map_err(|source| GrantFileError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(GrantFileError::SymlinkNotAllowed {
            path: path.to_path_buf(),
        });
    }
    if !lmeta.file_type().is_file() {
        return Err(GrantFileError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }

    let file = std::fs::File::open(path).map_err(|source| GrantFileError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let fmeta = file.metadata().map_err(|source| GrantFileError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !fmeta.file_type().is_file() {
        return Err(GrantFileError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }

    #[cfg(unix)]
    {
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(GrantFileError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "grants file identity changed while opening",
                ),
            });
        }
        let mode = fmeta.permissions().mode() & 0o7777;
        if (mode & 0o6077) != 0 {
            return Err(GrantFileError::InsecurePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }

    let declared_len = fmeta.len();
    if declared_len > MAX_GRANT_FILE_BYTES as u64 {
        return Err(GrantFileError::FileTooLarge {
            path: path.to_path_buf(),
            size_bytes: declared_len,
            max_bytes: MAX_GRANT_FILE_BYTES,
        });
    }

    let mut raw = String::new();
    file.take((MAX_GRANT_FILE_BYTES as u64).saturating_add(1))
        .read_to_string(&mut raw)
        .map_err(|source| GrantFileError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if raw.len() > MAX_GRANT_FILE_BYTES {
        return Err(GrantFileError::FileTooLarge {
            path: path.to_path_buf(),
            size_bytes: raw.len() as u64,
            max_bytes: MAX_GRANT_FILE_BYTES,
        });
    }

    load_grant_store_from_json(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use allen_http::grants::CredentialGrantStore;
    use std::io::Write as _;

    #[tokio::test]
    async fn loads_grants_from_json_and_rejects_shell_substitution() {
        let json = r#"{
            "grants": {
                "service-read": {
                    "kind": "header",
                    "name": "X-Service-Token",
                    "origins": ["https://api.example.com:443"],
                    "allowed_callers": ["worker-a"],
                    "secret": "demo-credential-token-xyz"
                }
            }
        }"#;
        let store = load_grant_store_from_json(json).unwrap();
        let policies = store.list_policies().await.unwrap();
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].name.as_str(), "service-read");
        assert_eq!(policies[0].origins[0].as_str(), "https://api.example.com");
        assert!(policies[0].allow.allows("worker-a"));
        assert!(!format!("{store:?}").contains("demo-credential-token-xyz"));

        let bad_shell = r#"{
            "bad": {
                "kind": "bearer",
                "origins": ["https://api.example.com"],
                "allowed_callers": ["worker-a"],
                "secret": "$(cat /etc/passwd)"
            }
        }"#;
        let err = load_grant_store_from_json(bad_shell).unwrap_err();
        assert!(matches!(
            err,
            GrantFileError::Credential(CredentialError::ForbiddenShellSubstitution)
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn load_grant_store_from_file_enforces_0600_non_symlink_regular_file_and_size_cap() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let dir = tempfile::tempdir().unwrap();
        let valid_json = r#"{
            "grants": {
                "service-read": {
                    "kind": "bearer",
                    "origins": ["https://api.example.com"],
                    "allowed_callers": ["worker-a"],
                    "secret": "demo-file-secret-value"
                }
            }
        }"#;

        let ok_file = dir.path().join("grants-600.json");
        std::fs::write(&ok_file, valid_json).unwrap();
        std::fs::set_permissions(&ok_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let store = load_grant_store_from_file(&ok_file).unwrap();
        assert_eq!(store.list_policies().await.unwrap().len(), 1);

        let ro_file = dir.path().join("grants-400.json");
        std::fs::write(&ro_file, valid_json).unwrap();
        std::fs::set_permissions(&ro_file, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            load_grant_store_from_file(&ro_file)
                .unwrap()
                .list_policies()
                .await
                .unwrap()
                .len(),
            1
        );

        let wide_file = dir.path().join("grants-644.json");
        std::fs::write(&wide_file, valid_json).unwrap();
        std::fs::set_permissions(&wide_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_grant_store_from_file(&wide_file).unwrap_err();
        assert!(matches!(
            err,
            GrantFileError::InsecurePermissions { mode: 0o644, .. }
        ));

        let link_path = dir.path().join("grants-link.json");
        symlink(&ok_file, &link_path).unwrap();
        let link_err = load_grant_store_from_file(&link_path).unwrap_err();
        assert!(matches!(link_err, GrantFileError::SymlinkNotAllowed { .. }));

        let dir_err = load_grant_store_from_file(dir.path()).unwrap_err();
        assert!(matches!(dir_err, GrantFileError::NotRegularFile { .. }));

        let big_file = dir.path().join("grants-big.json");
        {
            let mut f = std::fs::File::create(&big_file).unwrap();
            f.write_all(&vec![b' '; MAX_GRANT_FILE_BYTES + 1]).unwrap();
        }
        std::fs::set_permissions(&big_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let big_err = load_grant_store_from_file(&big_file).unwrap_err();
        assert!(matches!(big_err, GrantFileError::FileTooLarge { .. }));
    }
}
