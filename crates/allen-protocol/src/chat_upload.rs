//! Wire types and request-digest helpers for sandboxed Chat-mode attachment uploads.

use crate::contracts::{Digest, SessionId, TenantId, WorkspaceId};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::borrow::Cow;

/// Maximum JSON request body accepted by HTTP and socket chat uploads (256 KiB).
pub const HTTP_BODY_LIMIT: usize = 262_144;
/// Reserved JSON framing overhead (`{"v":1,"name":"","data":""}`).
pub const HTTP_JSON_OVERHEAD: usize = 27;
/// Maximum decoded binary attachment payload size permitted under [`HTTP_BODY_LIMIT`].
pub const MAX_DECODED_BYTES: usize = (HTTP_BODY_LIMIT - HTTP_JSON_OVERHEAD) / 4 * 3;
/// Domain separation prefix hashed into every upload request digest.
pub const DIGEST_DOMAIN: &[u8] = b"allen-chat-upload-v1\0";
/// Root directory name holding per-session chat workspaces.
pub const CHATS: &str = "chats";
/// Subdirectory name inside a chat workspace holding uploaded attachments.
pub const UPLOADS: &str = "uploads";

/// Tenant, workspace, and session triple scoping a chat attachment upload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ChatUploadScope {
    /// Tenant owning the target chat session.
    pub tenant_id: TenantId,
    /// Workspace identifier bound to the chat session.
    pub workspace_id: WorkspaceId,
    /// Chat session receiving the uploaded attachment.
    pub session_id: SessionId,
}

/// Idempotency key binding an upload identifier to its scope and content digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ChatUploadKey {
    /// Session scope authorized to store this attachment.
    pub scope: ChatUploadScope,
    /// Lowercase UUIDv4 uniquely identifying the upload attempt.
    pub upload_id: String,
    /// Domain-separated SHA-256 digest covering scope, original filename, and base64 payload.
    pub request_digest: Digest,
}

impl ChatUploadKey {
    /// Returns `true` when `upload_id` is a valid lowercase RFC 4122 UUIDv4.
    #[must_use]
    pub fn valid_id(&self) -> bool {
        let id = self.upload_id.as_bytes();
        id.len() == 36
            && id.iter().enumerate().all(|(index, &byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                14 => byte == b'4',
                19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
                _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
            })
    }
}

/// Request payload carrying one base64-encoded attachment for a chat session.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ChatUploadRequest {
    /// Scope, upload UUID, and request digest authenticating this upload.
    pub key: ChatUploadKey,
    /// Client-supplied filename before server-side basename sanitization.
    pub name: String,
    /// Standard base64-encoded file contents within the upload size ceiling.
    pub data: String,
}

/// Terminal or status-lookup result for a [`ChatUploadRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ChatUploadOutcome {
    /// The attachment was stored inside the session's uploads directory.
    Saved {
        /// Sanitized filename stored on disk.
        name: String,
        /// Exact decoded byte count written to disk.
        size: u32,
    },
    /// The server rejected the upload due to invalid scope, size, digest, or filesystem policy.
    Refused,
    /// No upload receipt exists for the queried [`ChatUploadKey`] (or its state could not be proven).
    Unknown,
}

/// Wire response pairing a [`ChatUploadKey`] with its [`ChatUploadOutcome`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ChatUploadResult {
    /// Upload key echoed from the request.
    pub key: ChatUploadKey,
    /// Whether the attachment was saved, refused, or not found.
    pub outcome: ChatUploadOutcome,
}

/// Initializes a domain-separated SHA-256 hasher over `(key.scope, name)`.
#[must_use]
pub fn request_hasher(key: &ChatUploadKey, name: &str) -> Sha256 {
    let mut hash = Sha256::new();
    hash.update(DIGEST_DOMAIN);
    for part in [
        key.scope.tenant_id.as_str(),
        key.scope.workspace_id.as_str(),
        key.scope.session_id.as_str(),
        name,
    ] {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    hash
}

/// Computes the canonical [`Digest`] for an upload request `(key.scope, name, data)`.
#[must_use]
pub fn request_digest(key: &ChatUploadKey, name: &str, data: &str) -> Option<Digest> {
    let mut hash = request_hasher(key, name);
    hash.update(data.as_bytes());
    Digest::try_from(crate::hex_lower(&hash.finalize())).ok()
}

/// Sanitizes a client-supplied attachment filename to a safe basename bounded to 200 UTF-16 units.
#[must_use]
pub fn normalized_name(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or_default();
    let filtered = if base.contains(['\0', '\r', '\n']) {
        Cow::Owned(
            base.chars()
                .filter(|c| !matches!(c, '\0' | '\r' | '\n'))
                .collect::<String>(),
        )
    } else {
        Cow::Borrowed(base)
    };
    let base =
        filtered.trim_matches(|c: char| (c.is_whitespace() && c != '\u{0085}') || c == '\u{feff}');
    if base.is_empty() || matches!(base, "." | "..") {
        return "file".into();
    }
    let mut units = 0;
    for (index, c) in base.char_indices() {
        units += c.len_utf16();
        if units > 200 {
            let mut name = base[..index].to_owned();
            if units == 201 && c.len_utf16() == 2 {
                name.push(char::REPLACEMENT_CHARACTER);
            }
            return name;
        }
    }
    if base.len() == filtered.len() {
        filtered.into_owned()
    } else {
        base.to_owned()
    }
}
