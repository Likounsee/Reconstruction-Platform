//! Bounded parser for Unity text .meta GUID declarations.
//!
//! Only the top-level GUID field is interpreted. Import settings and all other
//! YAML content remain opaque; this parser never follows paths or loads assets.

use thiserror::Error;

const MAX_META_BYTES: usize = 1024 * 1024;
const GUID_HEX_LENGTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnityMetaGuid {
    pub guid: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UnityMetaError {
    #[error("Unity .meta file exceeds the {MAX_META_BYTES}-byte parsing limit")]
    TooLarge,
    #[error("Unity .meta file is not valid UTF-8")]
    InvalidUtf8,
    #[error("Unity .meta file has no top-level guid field")]
    MissingGuid,
    #[error("Unity .meta file contains more than one top-level guid field")]
    DuplicateGuid,
    #[error("Unity .meta GUID must contain exactly 32 hexadecimal characters")]
    InvalidGuid,
}

/// Parse the single top-level guid field from a Unity text .meta file.
///
/// Unity GUIDs are normalized to lowercase. A UTF-8 BOM and CRLF line endings
/// are accepted. Nested guid keys and unrelated YAML values are ignored.
pub fn parse_unity_meta_guid(bytes: &[u8]) -> Result<UnityMetaGuid, UnityMetaError> {
    if bytes.len() > MAX_META_BYTES {
        return Err(UnityMetaError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| UnityMetaError::InvalidUtf8)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut guid = None;

    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.chars().next().is_some_and(char::is_whitespace) {
            continue;
        }
        let Some(value) = line.strip_prefix("guid:") else {
            continue;
        };
        if guid.is_some() {
            return Err(UnityMetaError::DuplicateGuid);
        }
        let value = value.trim();
        if value.len() != GUID_HEX_LENGTH || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(UnityMetaError::InvalidGuid);
        }
        guid = Some(value.to_ascii_lowercase());
    }

    guid.map(|guid| UnityMetaGuid { guid }).ok_or(UnityMetaError::MissingGuid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_top_level_guid_and_normalizes_case() {
        let parsed = parse_unity_meta_guid(
            b"fileFormatVersion: 2\r\nguid: ABCDEF0123456789ABCDEF0123456789\r\n",
        ).unwrap();
        assert_eq!(parsed.guid, "abcdef0123456789abcdef0123456789");
    }

    #[test]
    fn accepts_utf8_bom_and_ignores_nested_guid_fields() {
        let parsed = parse_unity_meta_guid(
            b"\xef\xbb\xbffileFormatVersion: 2\nguid: 0123456789abcdef0123456789abcdef\n  importer:\n    guid: ignored\n",
        ).unwrap();
        assert_eq!(parsed.guid, "0123456789abcdef0123456789abcdef");
    }

    #[test]
    fn rejects_missing_duplicate_and_invalid_guid_fields() {
        assert_eq!(parse_unity_meta_guid(b"fileFormatVersion: 2\n"), Err(UnityMetaError::MissingGuid));
        assert_eq!(
            parse_unity_meta_guid(b"guid: 0123456789abcdef0123456789abcdef\nguid: 1123456789abcdef0123456789abcdef\n"),
            Err(UnityMetaError::DuplicateGuid),
        );
        assert_eq!(parse_unity_meta_guid(b"guid: not-a-guid\n"), Err(UnityMetaError::InvalidGuid));
    }

    #[test]
    fn rejects_oversized_and_non_utf8_documents() {
        assert_eq!(parse_unity_meta_guid(&vec![b'a'; MAX_META_BYTES + 1]), Err(UnityMetaError::TooLarge));
        assert_eq!(parse_unity_meta_guid(&[0xff]), Err(UnityMetaError::InvalidUtf8));
    }
}
