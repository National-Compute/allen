//! Pure wire contracts, generic protocol envelopes, client delta validation, and admission
//! preflight shared across Allen host and client crates.
//!
//! This crate depends only on [`allen_types`], `serde`, `serde_json`, `sha2`,
//! and optional `schemars`. It contains zero async runtime (`tokio`), zero SQL drivers, zero HTTP
//! servers, and zero filesystem I/O, and compiles cleanly to `wasm32-unknown-unknown`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod admission;
pub mod authority;
pub mod chat_upload;
pub mod clients;
pub mod contracts;
pub mod native_authority;
pub mod native_console;
pub mod native_history;
pub mod protocol;
pub mod workspace_browse;

use sha2::{Digest as _, Sha256};

/// Formats `bytes` as lowercase hexadecimal ASCII without separators.
#[must_use]
pub fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes the lowercase 64-character hex SHA-256 [`contracts::Digest`] of `bytes`.
///
/// # Examples
///
/// ```
/// use allen_protocol::sha256_digest;
///
/// let digest = sha256_digest(b"allen");
/// assert_eq!(digest.as_str().len(), 64);
/// ```
#[must_use]
pub fn sha256_digest(bytes: &[u8]) -> contracts::Digest {
    contracts::Digest::try_from(hex_lower(&Sha256::digest(bytes))).expect("64 lowercase hex chars")
}
