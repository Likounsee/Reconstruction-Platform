//! Conservative Unity SerializedFile header inspection.
//!
//! This first stage deliberately stops before version-dependent type-tree and
//! object-table decoding. It validates the file envelope and metadata prefix
//! without allocating based on untrusted counts or interpreting object payloads.

use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use thiserror::Error;

const LEGACY_HEADER_SIZE: u64 = 20;
const MODERN_HEADER_SIZE: u64 = 48;
const MAX_METADATA_SIZE: u32 = 64 * 1024 * 1024;
const MAX_UNITY_VERSION_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataEndianness {
    Little,
    Big,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitySerializedFileHeader {
    pub metadata_size: u64,
    pub file_size: u64,
    pub version: u32,
    pub data_offset: u64,
    pub endianness: MetadataEndianness,
    pub unity_version: String,
    pub target_platform: i32,
    pub enable_type_tree: Option<bool>,
    pub header_size: u64,
    pub metadata_offset: u64,
    pub metadata_end: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Error)]
pub enum UnitySerializedFileError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("unsupported Unity SerializedFile version {0}; this parser currently supports versions 9 through 50")]
    UnsupportedVersion(u32),
    #[error("invalid Unity SerializedFile: {0}")]
    InvalidFile(String),
}

fn invalid(reason: impl Into<String>) -> UnitySerializedFileError {
    UnitySerializedFileError::InvalidFile(reason.into())
}

fn read_u32(bytes: &[u8], endian: MetadataEndianness) -> u32 {
    let value: [u8; 4] = bytes[..4].try_into().expect("validated four-byte slice");
    match endian {
        MetadataEndianness::Little => u32::from_le_bytes(value),
        MetadataEndianness::Big => u32::from_be_bytes(value),
    }
}

/// Inspects the bounded header and metadata prefix of a Unity SerializedFile.
/// Versions 9–21 use the classic 20-byte header; versions 22+ use Unity's
/// 48-byte large-file header with 64-bit metadata/file/data offsets.
pub fn inspect_unity_serialized_file(
    path: impl AsRef<Path>,
) -> Result<UnitySerializedFileHeader, UnitySerializedFileError> {
    let path = path.as_ref();
    let mut file = File::open(path).map_err(|source| UnitySerializedFileError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let actual_size = file.metadata().map_err(|source| UnitySerializedFileError::Io {
        path: path.to_path_buf(),
        source,
    })?.len();

    if actual_size < LEGACY_HEADER_SIZE {
        return Err(invalid("file is shorter than the 20-byte classic header"));
    }

    let mut legacy = [0_u8; LEGACY_HEADER_SIZE as usize];
    file.read_exact(&mut legacy).map_err(|source| UnitySerializedFileError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let version = u32::from_be_bytes(legacy[8..12].try_into().expect("fixed header"));
    if !(9..=50).contains(&version) {
        return Err(UnitySerializedFileError::UnsupportedVersion(version));
    }

    let (metadata_size, file_size, data_offset, endianness, header_size) = if version < 22 {
        let metadata_size = u64::from(u32::from_be_bytes(
            legacy[0..4].try_into().expect("fixed header"),
        ));
        let file_size = u64::from(u32::from_be_bytes(
            legacy[4..8].try_into().expect("fixed header"),
        ));
        let data_offset = u64::from(u32::from_be_bytes(
            legacy[12..16].try_into().expect("fixed header"),
        ));
        let endianness = match legacy[16] {
            0 => MetadataEndianness::Little,
            1 => MetadataEndianness::Big,
            other => return Err(invalid(format!("invalid metadata endianness marker {other}"))),
        };
        if legacy[17..20] != [0, 0, 0] {
            return Err(invalid("reserved header bytes are not zero"));
        }
        let file_size = if file_size == u64::from(u32::MAX) {
            actual_size
        } else {
            file_size
        };
        if file_size > actual_size || actual_size - file_size > 1024 {
            return Err(invalid(format!(
                "declared file size {file_size} is inconsistent with actual size {actual_size}"
            )));
        }
        (metadata_size, file_size, data_offset, endianness, LEGACY_HEADER_SIZE)
    } else {
        if actual_size < MODERN_HEADER_SIZE {
            return Err(invalid("file is shorter than the 48-byte modern header"));
        }
        let mut modern = [0_u8; MODERN_HEADER_SIZE as usize];
        modern[..LEGACY_HEADER_SIZE as usize].copy_from_slice(&legacy);
        file.read_exact(&mut modern[LEGACY_HEADER_SIZE as usize..]).map_err(|source| {
            UnitySerializedFileError::Io { path: path.to_path_buf(), source }
        })?;

        // Unity's large-file header keeps the version at byte 8, reserves
        // bytes 12..16, then stores three 64-bit fields and endianness.
        let metadata_size = u64::from_be_bytes(
            modern[16..24].try_into().expect("fixed modern header"),
        );
        let file_size = u64::from_be_bytes(
            modern[24..32].try_into().expect("fixed modern header"),
        );
        let data_offset = u64::from_be_bytes(
            modern[32..40].try_into().expect("fixed modern header"),
        );
        let endianness = match modern[40] {
            0 => MetadataEndianness::Little,
            1 => MetadataEndianness::Big,
            other => return Err(invalid(format!("invalid metadata endianness marker {other}"))),
        };
        if modern[41..48] != [0; 7] {
            return Err(invalid("modern header reserved bytes are not zero"));
        }
        if modern[12..16] != [0; 4] {
            return Err(invalid("modern header reserved bytes are not zero"));
        }
        // Some Unity files include up to 1 KiB of trailing padding.
        if file_size > actual_size || actual_size - file_size > 1024 {
            return Err(invalid(format!(
                "declared file size {file_size} is inconsistent with actual size {actual_size}"
            )));
        }
        (metadata_size, file_size, data_offset, endianness, MODERN_HEADER_SIZE)
    };

    if metadata_size < 6 || metadata_size > u64::from(MAX_METADATA_SIZE) {
        return Err(invalid(format!(
            "metadata size {metadata_size} is outside the supported 6..={MAX_METADATA_SIZE} byte range"
        )));
    }

    let metadata_offset = header_size;
    let metadata_end = metadata_offset
        .checked_add(metadata_size)
        .ok_or_else(|| invalid("metadata end offset overflow"))?;
    if metadata_end > data_offset || data_offset > file_size || file_size > actual_size {
        return Err(invalid("metadata and data offsets are inconsistent with the file size"));
    }

    // Metadata reads are strictly bounded by metadata_end. A malformed
    // string or truncated field must never consume bytes from the data section.
    file.seek(SeekFrom::Start(metadata_offset)).map_err(|source| {
        UnitySerializedFileError::Io { path: path.to_path_buf(), source }
    })?;
    let mut metadata_cursor = metadata_offset;
    let mut version_bytes = Vec::new();
    loop {
        if metadata_cursor >= metadata_end {
            return Err(invalid("Unity version string is not terminated inside metadata"));
        }
        if version_bytes.len() >= MAX_UNITY_VERSION_BYTES {
            return Err(invalid("Unity version string exceeds the 64-byte safety limit"));
        }
        let mut byte = [0_u8; 1];
        file.read_exact(&mut byte).map_err(|source| {
            UnitySerializedFileError::Io { path: path.to_path_buf(), source }
        })?;
        metadata_cursor += 1;
        if byte[0] == 0 {
            break;
        }
        version_bytes.push(byte[0]);
    }
    if version_bytes.is_empty() {
        return Err(invalid("Unity version string is empty"));
    }
    let unity_version = String::from_utf8(version_bytes)
        .map_err(|_| invalid("Unity version string is not valid UTF-8"))?;

    // Target platform exists from SerializedFile version 8 onward.
    if metadata_end.saturating_sub(metadata_cursor) < 4 {
        return Err(invalid("metadata ends before the target platform field"));
    }
    let mut platform_bytes = [0_u8; 4];
    file.read_exact(&mut platform_bytes).map_err(|source| {
        UnitySerializedFileError::Io { path: path.to_path_buf(), source }
    })?;
    metadata_cursor += 4;
    let target_platform = read_u32(&platform_bytes, endianness) as i32;

    // EnableTypeTree was added in format version 13. Older supported
    // files do not contain this byte.
    let enable_type_tree = if version >= 13 {
        if metadata_cursor >= metadata_end {
            return Err(invalid("metadata ends before the EnableTypeTree flag"));
        }
        let mut flag = [0_u8; 1];
        file.read_exact(&mut flag).map_err(|source| {
            UnitySerializedFileError::Io { path: path.to_path_buf(), source }
        })?;
        match flag[0] {
            0 => Some(false),
            1 => Some(true),
            other => return Err(invalid(format!("invalid EnableTypeTree flag {other}"))),
        }
    } else {
        None
    };

    let mut warnings = Vec::new();
    if data_offset % 4 != 0 {
        warnings.push("data section is not four-byte aligned".into());
    }
    if file_size < actual_size {
        warnings.push(format!(
            "file contains {} trailing padding bytes beyond the declared size",
            actual_size - file_size
        ));
    }

    Ok(UnitySerializedFileHeader {
        metadata_size,
        file_size,
        version,
        data_offset,
        endianness,
        unity_version,
        target_platform,
        enable_type_tree,
        header_size,
        metadata_offset,
        metadata_end,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, time::{SystemTime, UNIX_EPOCH}};

    fn fixture(endianness: MetadataEndianness, version: u32) -> Vec<u8> {
        let unity_version = b"2022.3.1f1\0";
        let metadata_size = (unity_version.len() + 5) as u64;
        let header_size = if version < 22 { 20_u64 } else { 48_u64 };
        let data_offset = header_size + metadata_size;
        let file_size = data_offset + 4;
        let mut bytes = Vec::new();
        if version < 22 {
            bytes.extend_from_slice(&(metadata_size as u32).to_be_bytes());
            bytes.extend_from_slice(&(file_size as u32).to_be_bytes());
            bytes.extend_from_slice(&version.to_be_bytes());
            bytes.extend_from_slice(&(data_offset as u32).to_be_bytes());
            bytes.push(match endianness {
                MetadataEndianness::Little => 0,
                MetadataEndianness::Big => 1,
            });
            bytes.extend_from_slice(&[0; 3]);
        } else {
            // Modern header: unused legacy prefix, version, reserved bytes,
            // 64-bit metadata/file/data fields, endianness, seven reserved bytes.
            bytes.extend_from_slice(&[0; 8]);
            bytes.extend_from_slice(&version.to_be_bytes());
            bytes.extend_from_slice(&[0; 4]);
            bytes.extend_from_slice(&metadata_size.to_be_bytes());
            bytes.extend_from_slice(&file_size.to_be_bytes());
            bytes.extend_from_slice(&data_offset.to_be_bytes());
            bytes.push(match endianness {
                MetadataEndianness::Little => 0,
                MetadataEndianness::Big => 1,
            });
            bytes.extend_from_slice(&[0; 7]);
        }
        bytes.extend_from_slice(unity_version);
        let platform = match endianness {
            MetadataEndianness::Little => StandalonePlatform::value().to_le_bytes(),
            MetadataEndianness::Big => StandalonePlatform::value().to_be_bytes(),
        };
        bytes.extend_from_slice(&platform);
        bytes.push(1);
        bytes.extend_from_slice(&[0; 4]);
        bytes
    }

    struct StandalonePlatform;
    impl StandalonePlatform {
        fn value() -> i32 { StandalonePlatform::value_const() }
        const fn value_const() -> i32 { 13 }
    }

    fn temp_file(bytes: &[u8]) -> PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("unity-serialized-{nonce}.assets"));
        fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn reads_little_endian_metadata_prefix() {
        let path = temp_file(&fixture(MetadataEndianness::Little, 17));
        let result = inspect_unity_serialized_file(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(result.version, 17);
        assert_eq!(result.endianness, MetadataEndianness::Little);
        assert_eq!(result.target_platform, 13);
        assert_eq!(result.unity_version, "2022.3.1f1");
        assert_eq!(result.enable_type_tree, Some(true));
        assert_eq!(result.data_offset, 36);
    }

    #[test]
    fn reads_big_endian_metadata_prefix() {
        let path = temp_file(&fixture(MetadataEndianness::Big, 21));
        let result = inspect_unity_serialized_file(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(result.endianness, MetadataEndianness::Big);
        assert_eq!(result.target_platform, 13);
    }

    #[test]
    fn rejects_extended_and_unknown_versions_explicitly() {
        for version in [8, 51, 99] {
            let path = temp_file(&fixture(MetadataEndianness::Little, version));
            assert!(matches!(
                inspect_unity_serialized_file(&path),
                Err(UnitySerializedFileError::UnsupportedVersion(found)) if found == version
            ));
            fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn rejects_mismatched_file_size_and_invalid_endianness() {
        let mut bytes = fixture(MetadataEndianness::Little, 17);
        bytes[16] = 2;
        let path = temp_file(&bytes);
        assert!(matches!(inspect_unity_serialized_file(&path), Err(UnitySerializedFileError::InvalidFile(_))));
        fs::remove_file(path).unwrap();

        let mut bytes = fixture(MetadataEndianness::Little, 17);
        bytes[7] = 31;
        let path = temp_file(&bytes);
        assert!(matches!(inspect_unity_serialized_file(&path), Err(UnitySerializedFileError::InvalidFile(_))));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn reads_modern_64_bit_header() {
        for endianness in [MetadataEndianness::Little, MetadataEndianness::Big] {
            let path = temp_file(&fixture(endianness, 22));
            let result = inspect_unity_serialized_file(&path).unwrap();
            fs::remove_file(path).unwrap();
            assert_eq!(result.version, 22);
            assert_eq!(result.header_size, 48);
            assert_eq!(result.metadata_offset, 48);
            assert_eq!(result.metadata_end, 64);
            assert_eq!(result.file_size, 68);
            assert_eq!(result.data_offset, 64);
            assert_eq!(result.endianness, endianness);
            assert_eq!(result.target_platform, 13);
            assert_eq!(result.unity_version, "2022.3.1f1");
            assert_eq!(result.enable_type_tree, Some(true));
        }
    }

    #[test]
    fn omits_enable_type_tree_for_pre_v13_files() {
        let path = temp_file(&fixture(MetadataEndianness::Little, 12));
        let result = inspect_unity_serialized_file(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(result.enable_type_tree, None);
    }

    #[test]
    fn accepts_legacy_unknown_file_size_sentinel() {
        let mut bytes = fixture(MetadataEndianness::Little, 17);
        bytes[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        let path = temp_file(&bytes);
        let result = inspect_unity_serialized_file(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(result.file_size, bytes.len() as u64);
    }

    #[test]
    fn rejects_nonzero_modern_reserved_prefix_bytes() {
        let mut bytes = fixture(MetadataEndianness::Little, 22);
        bytes[12] = 1;
        let path = temp_file(&bytes);
        assert!(matches!(
            inspect_unity_serialized_file(&path),
            Err(UnitySerializedFileError::InvalidFile(_))
        ));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_metadata_strings_that_cross_the_metadata_boundary() {
        let mut bytes = fixture(MetadataEndianness::Little, 17);
        // The Unity version C-string begins at byte 20; remove its terminator.
        bytes[30] = b'X';
        let path = temp_file(&bytes);
        assert!(matches!(
            inspect_unity_serialized_file(&path),
            Err(UnitySerializedFileError::InvalidFile(_))
        ));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_metadata_that_is_too_short_for_its_prefix() {
        let mut bytes = fixture(MetadataEndianness::Little, 17);
        bytes[0..4].copy_from_slice(&5_u32.to_be_bytes());
        let path = temp_file(&bytes);
        assert!(matches!(
            inspect_unity_serialized_file(&path),
            Err(UnitySerializedFileError::InvalidFile(_))
        ));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_nonzero_modern_reserved_bytes() {
        let mut bytes = fixture(MetadataEndianness::Little, 22);
        bytes[47] = 1;
        let path = temp_file(&bytes);
        assert!(matches!(
            inspect_unity_serialized_file(&path),
            Err(UnitySerializedFileError::InvalidFile(_))
        ));
        fs::remove_file(path).unwrap();
    }

}
