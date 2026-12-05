//! Shared pure-Rust text and hexadecimal encoding helpers.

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

/// Returns the largest UTF-8 char-boundary prefix of `input` whose byte length is at most
/// `max_bytes`, together with a flag indicating whether truncation occurred.
#[must_use]
pub fn truncate_utf8_prefix(input: &str, max_bytes: usize) -> (&str, bool) {
    if input.len() <= max_bytes {
        return (input, false);
    }
    (&input[..input.floor_char_boundary(max_bytes)], true)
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
}
