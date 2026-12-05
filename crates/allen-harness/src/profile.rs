//! Deterministic per-organization and per-user runtime profile directory resolution.
//!
//! Layout under a base `agent_dir` (for example `~/.local/share/allen/dev`):
//! - Standalone mode (`org_id = None`): `<agent_dir>/`
//! - Organization mode (`org_id = Some(id)`): `<agent_dir>/orgs/<id>/`
//! - Personal user overrides inside a profile: `<profile_dir>/users/<user_id>/`
//!
//! [`ensure_org_profile_dir`] seeds non-secret defaults (`settings.json`, `models.json`,
//! `models-store.json`) once when an organization profile directory is first initialized.
//! Credential files (`auth.json`) are never copied between organizations.

use std::fs;
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use thiserror::Error;

const MAX_SEGMENT_LEN: usize = 128;

/// Failure validating or materializing an organization or user runtime profile directory.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum ProfilePathError {
    /// Organization or user identifier failed path-safety segment validation.
    #[error("invalid {label} for runtime profile path")]
    InvalidSegment {
        /// Identifier label (`"org_id"` or `"user_id"`).
        label: &'static str,
    },
    /// Filesystem operation failed while creating or seeding a profile file or directory.
    #[error("profile path I/O failed at {}: {source}", path.display())]
    Io {
        /// Affected filesystem path.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: io::Error,
    },
}

/// Validates a path segment used for an `org_id` or `user_id` profile directory.
///
/// Accepts trimmed non-empty ASCII strings of up to 128 bytes containing only ASCII
/// alphanumeric characters, `.`, `_`, `-`, or `:`, and rejects `.` and `..`.
///
/// # Errors
///
/// Returns [`ProfilePathError::InvalidSegment`] naming `label` when `raw` is empty, exceeds
/// 128 bytes, is `.` or `..`, or contains path separators or disallowed bytes.
///
/// # Examples
///
/// ```rust
/// use allen_harness::profile::validate_profile_segment;
///
/// assert_eq!(validate_profile_segment("org_1", "org_id").unwrap(), "org_1");
/// assert!(validate_profile_segment("../escape", "org_id").is_err());
/// ```
pub fn validate_profile_segment<'a>(
    raw: &'a str,
    label: &'static str,
) -> Result<&'a str, ProfilePathError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SEGMENT_LEN
        || trimmed == "."
        || trimmed == ".."
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(ProfilePathError::InvalidSegment { label });
    }
    Ok(trimmed)
}

/// Resolves the runtime profile directory for an optional organization identifier.
///
/// Returns `base_agent_dir` unchanged when `org_id` is `None` or blank; otherwise returns
/// `<base_agent_dir>/orgs/<org_id>` after validating `org_id` with
/// [`validate_profile_segment`].
///
/// # Errors
///
/// Returns [`ProfilePathError::InvalidSegment`] if `org_id` fails [`validate_profile_segment`].
///
/// # Examples
///
/// ```rust
/// use allen_harness::profile::resolve_org_profile_dir;
/// use std::path::Path;
///
/// let base = Path::new("/tmp/allen-profile");
/// assert_eq!(resolve_org_profile_dir(base, None).unwrap(), base);
/// assert_eq!(
///     resolve_org_profile_dir(base, Some("org_1")).unwrap(),
///     base.join("orgs/org_1")
/// );
/// ```
pub fn resolve_org_profile_dir(
    base_agent_dir: &Path,
    org_id: Option<&str>,
) -> Result<PathBuf, ProfilePathError> {
    match org_id.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(base_agent_dir.to_path_buf()),
        Some(raw) => {
            let safe = validate_profile_segment(raw, "org_id")?;
            Ok(base_agent_dir.join("orgs").join(safe))
        }
    }
}

/// Resolves the per-user profile overlay directory `<profile_dir>/users/<user_id>`.
///
/// # Errors
///
/// Returns [`ProfilePathError::InvalidSegment`] if `user_id` fails [`validate_profile_segment`].
///
/// # Examples
///
/// ```rust
/// use allen_harness::profile::resolve_user_profile_dir;
/// use std::path::Path;
///
/// let dir = resolve_user_profile_dir(Path::new("/tmp/allen-profile"), "usr_42").unwrap();
/// assert_eq!(dir, Path::new("/tmp/allen-profile/users/usr_42"));
/// assert!(resolve_user_profile_dir(Path::new("/tmp/allen-profile"), "../bad").is_err());
/// ```
pub fn resolve_user_profile_dir(
    profile_dir: &Path,
    user_id: &str,
) -> Result<PathBuf, ProfilePathError> {
    let safe = validate_profile_segment(user_id, "user_id")?;
    Ok(profile_dir.join("users").join(safe))
}

fn seed_non_secret_file(src: &Path, dst: &Path) -> Result<(), ProfilePathError> {
    if dst.exists() || !src.is_file() {
        return Ok(());
    }
    let bytes = fs::read(src).map_err(|source| ProfilePathError::Io {
        path: src.to_path_buf(),
        source,
    })?;
    fs::write(dst, bytes).map_err(|source| ProfilePathError::Io {
        path: dst.to_path_buf(),
        source,
    })?;
    #[cfg(unix)]
    fs::set_permissions(dst, fs::Permissions::from_mode(0o600)).map_err(|source| {
        ProfilePathError::Io {
            path: dst.to_path_buf(),
            source,
        }
    })?;
    Ok(())
}

/// Ensures an organization's runtime profile directory exists (`0700` on Unix) and seeds
/// missing non-secret defaults (`settings.json`, `models.json`, `models-store.json`) from
/// `base_agent_dir` on first use.
///
/// Never copies `auth.json` or other credential files into tenant directories. When `org_id`
/// is `None` or blank, returns `base_agent_dir` without creating subdirectories.
///
/// # Errors
///
/// Returns an error if `org_id` fails validation, creating the directory fails, or seeding a
/// non-secret file fails.
///
/// # Examples
///
/// ```rust
/// use allen_harness::profile::ensure_org_profile_dir;
///
/// let base = std::env::temp_dir().join(format!("allen-harness-doc-profile-{}", std::process::id()));
/// std::fs::create_dir_all(&base).unwrap();
/// std::fs::write(base.join("settings.json"), r#"{"model.id":"claude-sonnet-4"}"#).unwrap();
/// std::fs::write(base.join("auth.json"), r#"{"anthropic":{"type":"api_key","key":"host"}}"#).unwrap();
///
/// let org_dir = ensure_org_profile_dir(&base, Some("org_demo")).unwrap();
/// assert!(org_dir.join("settings.json").is_file());
/// assert!(!org_dir.join("auth.json").exists());
///
/// let _ = std::fs::remove_dir_all(&base);
/// ```
pub fn ensure_org_profile_dir(
    base_agent_dir: &Path,
    org_id: Option<&str>,
) -> Result<PathBuf, ProfilePathError> {
    let dir = resolve_org_profile_dir(base_agent_dir, org_id)?;
    if dir == base_agent_dir {
        return Ok(dir);
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(&dir)
        .map_err(|source| ProfilePathError::Io {
            path: dir.clone(),
            source,
        })?;
    #[cfg(unix)]
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    for name in ["settings.json", "models.json", "models-store.json"] {
        seed_non_secret_file(&base_agent_dir.join(name), &dir.join(name))?;
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("allen-profile-paths-{label}-"))
            .tempdir()
            .unwrap()
    }

    #[test]
    fn resolves_and_validates_org_and_user_profile_paths() {
        let base = Path::new("/tmp/allen-profile");
        assert_eq!(resolve_org_profile_dir(base, None).unwrap(), base);
        assert_eq!(
            resolve_org_profile_dir(base, Some("org_1")).unwrap(),
            base.join("orgs/org_1")
        );
        assert!(resolve_org_profile_dir(base, Some("../escape")).is_err());
        assert!(resolve_org_profile_dir(base, Some("org/nested")).is_err());
        assert!(resolve_org_profile_dir(base, Some("..")).is_err());
        assert_eq!(
            resolve_user_profile_dir(&base.join("orgs/org_1"), "usr_42").unwrap(),
            base.join("orgs/org_1/users/usr_42")
        );
        assert!(resolve_user_profile_dir(base, "../bad").is_err());
    }

    #[test]
    fn ensure_org_profile_seeds_non_secret_files_and_never_copies_auth() {
        let temp = temp_dir("seed");
        let base = temp.path();
        fs::write(
            base.join("settings.json"),
            r#"{"model.id":"claude-sonnet-4"}"#,
        )
        .unwrap();
        fs::write(base.join("models.json"), r#"{}"#).unwrap();
        fs::write(
            base.join("auth.json"),
            r#"{"anthropic":{"type":"api_key","key":"host-only"}}"#,
        )
        .unwrap();

        let org_dir = ensure_org_profile_dir(base, Some("org_alpha")).unwrap();
        assert_eq!(org_dir, base.join("orgs/org_alpha"));
        assert!(org_dir.join("settings.json").is_file());
        assert!(org_dir.join("models.json").is_file());
        assert!(
            !org_dir.join("auth.json").exists(),
            "host auth.json must never be duplicated into tenant profile directories"
        );
    }
}
