//! Wire types for read-only workspace directory listing, preview, and raw-file streaming.

use crate::contracts::WorkspaceId;
use serde::{Deserialize, Serialize};

/// Session capability name advertising workspace browsing support.
pub const WORKSPACE_BROWSE_CAPABILITY: &str = "workspace_browse";

/// Request to list, preview, or stream a file inside an approved workspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WorkspaceBrowseRequest {
    /// Registered workspace identifier to browse.
    pub workspace_id: WorkspaceId,
    /// Specific read-only browse operation to execute.
    pub selector: WorkspaceBrowseSelector,
}

/// Read-only operation performed inside a registered workspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum WorkspaceBrowseSelector {
    /// Lists direct directory entries under a workspace-relative `path`.
    List {
        /// Relative path inside the workspace (`""` for the workspace root).
        path: String,
    },
    /// Returns metadata and bounded preview content for a regular file.
    Preview {
        /// Relative path to the file inside the workspace.
        path: String,
    },
    /// Opens an image or binary file on this client connection for chunked reading.
    RawOpen {
        /// Relative path to the file inside the workspace.
        path: String,
    },
    /// Reads the next chunk starting at `offset` from the connection's currently open raw file.
    RawRead {
        /// Zero-based byte offset within the open file.
        offset: u32,
    },
    /// Closes the connection's currently open raw file descriptor, if any.
    RawClose,
}

/// Kind of filesystem entry returned by [`WorkspaceBrowseSelector::List`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceBrowseEntryKind {
    /// A subdirectory inside the workspace.
    Directory,
    /// A regular file inside the workspace.
    File,
}

/// Single entry returned inside a [`WorkspaceBrowseResult::Directory`] listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct WorkspaceBrowseEntry {
    /// Entry basename without directory separators.
    pub name: String,
    /// Whether this entry is a directory or a regular file.
    pub kind: WorkspaceBrowseEntryKind,
}

/// Preview classification for a file returned by [`WorkspaceBrowseSelector::Preview`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum WorkspaceBrowseContent {
    /// UTF-8 text preview encoded in standard base64.
    Text {
        /// Base64-encoded preview bytes.
        bytes_base64: String,
        /// Whether the file exceeded the preview byte cap and was truncated.
        truncated: bool,
    },
    /// Non-text binary file whose raw contents are omitted from previews.
    Binary,
    /// Recognized image file that clients can fetch via [`WorkspaceBrowseSelector::RawOpen`].
    Image,
}

/// Response returned for a [`WorkspaceBrowseRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum WorkspaceBrowseResult {
    /// The workspace, path, or file was missing, symlinked, inaccessible, or outside bounds.
    Unavailable,
    /// Sorted directory listing capped at the server's entry limit.
    Directory {
        /// Regular files and subdirectories found at the requested path.
        entries: Vec<WorkspaceBrowseEntry>,
    },
    /// File metadata and bounded preview payload.
    Preview {
        /// File basename.
        name: String,
        /// Total file size in bytes (capped at JavaScript's safe integer range).
        size: u64,
        /// Classified preview content.
        content: WorkspaceBrowseContent,
    },
    /// Confirmation that a raw file handle is open on this connection for chunked reads.
    RawOpened {
        /// Total byte length of the opened file.
        size: u32,
        /// Detected MIME type (such as `"image/png"`).
        mime_type: String,
    },
    /// Single chunk returned by [`WorkspaceBrowseSelector::RawRead`].
    RawChunk {
        /// Byte offset at which this chunk starts.
        offset: u32,
        /// Base64-encoded chunk bytes.
        bytes_base64: String,
        /// Whether this chunk reached the end of the file.
        eof: bool,
    },
    /// Confirmation that the connection's open raw file handle was closed.
    RawClosed,
}
