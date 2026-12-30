//! Shared pure-Rust text, digest, and hexadecimal encoding helpers.

use sha2::{Digest as _, Sha256};
use std::fmt::Write as _;

/// Formats `bytes` as lowercase hexadecimal ASCII without separators.
#[must_use]
pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes the lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

/// Returns the largest UTF-8 char-boundary prefix of `input` whose byte length is at most
/// `max_bytes`, together with a flag indicating whether truncation occurred.
#[must_use]
pub fn truncate_utf8_prefix(input: &str, max_bytes: usize) -> (&str, bool) {
    if input.len() <= max_bytes {
        return (input, false);
    }
    (&input[..input.floor_char_boundary(max_bytes)], true)
}

/// Returns the largest UTF-8 char-boundary suffix of `input` whose byte length is at most
/// `max_bytes`, together with a flag indicating whether truncation occurred.
#[must_use]
pub fn truncate_utf8_suffix(input: &str, max_bytes: usize) -> (&str, bool) {
    if input.len() <= max_bytes {
        return (input, false);
    }
    let start = input.ceil_char_boundary(input.len() - max_bytes);
    (&input[start..], true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_lower_encodes_empty_and_bytes() {
        assert_eq!(hex_lower(b""), "");
        assert_eq!(hex_lower(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn truncate_utf8_prefix_respects_boundaries() {
        assert_eq!(truncate_utf8_prefix("", 10), ("", false));
        assert_eq!(truncate_utf8_prefix("hello", 5), ("hello", false));
        assert_eq!(truncate_utf8_prefix("hello", 10), ("hello", false));
        assert_eq!(truncate_utf8_prefix("hello", 0), ("", true));

        // '🚀' is 4 bytes, '日本' is 6 bytes, 'é' is 2 bytes.
        let s = "a🚀日本é";
        assert_eq!(truncate_utf8_prefix(s, 1), ("a", true));
        assert_eq!(truncate_utf8_prefix(s, 4), ("a", true));
        assert_eq!(truncate_utf8_prefix(s, 5), ("a🚀", true));
        assert_eq!(truncate_utf8_prefix(s, 7), ("a🚀", true));
        assert_eq!(truncate_utf8_prefix(s, 8), ("a🚀日", true));
        assert_eq!(truncate_utf8_prefix(s, s.len()), (s, false));
    }

    #[test]
    fn truncate_utf8_suffix_respects_boundaries() {
        assert_eq!(truncate_utf8_suffix("", 10), ("", false));
        assert_eq!(truncate_utf8_suffix("hello", 5), ("hello", false));
        assert_eq!(truncate_utf8_suffix("hello", 10), ("hello", false));
        assert_eq!(truncate_utf8_suffix("hello", 0), ("", true));

        // 'a' (1) + '🚀' (4) + '日' (3) + '本' (3) + 'é' (2) = 13 bytes.
        let s = "a🚀日本é";
        assert_eq!(truncate_utf8_suffix(s, 1), ("", true));
        assert_eq!(truncate_utf8_suffix(s, 2), ("é", true));
        assert_eq!(truncate_utf8_suffix(s, 4), ("é", true));
        assert_eq!(truncate_utf8_suffix(s, 5), ("本é", true));
        assert_eq!(truncate_utf8_suffix(s, 8), ("日本é", true));
        assert_eq!(truncate_utf8_suffix(s, 11), ("日本é", true));
        assert_eq!(truncate_utf8_suffix(s, 12), ("🚀日本é", true));
        assert_eq!(truncate_utf8_suffix(s, s.len()), (s, false));
    }
}
