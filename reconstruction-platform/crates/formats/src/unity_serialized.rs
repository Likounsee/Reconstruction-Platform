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

const HEADER_SIZE: u64 = 20;
const MAX_METADATA_SIZE: u32 = 64 * 1024 * 1024;
const MAX_TYPE_COUNT: u32 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataEndianness {
    Little,
    Big,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitySerializedFileHeader {
    pub metadata_size: u32,
    pub file_size: u32,
    pub version: u32,
    pub data_offset: u32,
    pub endianness: MetadataEndianness,
    pub target_platform: i32,
    pub serialized_type_count: u32,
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
    #[error("unsupported Unity SerializedFile version {0}; this parser currently supports versions 9 through 21")]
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
/// Versions 9–21 use the classic 32-bit file header; version 22's extended
/// 64-bit header is intentionally rejected until it has a dedicated parser.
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

    if actual_size < HEADER_SIZE {
        return Err(invalid("file is shorter than the 20-byte classic header"));
    }

    let mut header = [0_u8; HEADER_SIZE as usize];
    file.read_exact(&mut header).map_err(|source| UnitySerializedFileError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let metadata_size = u32::from_be_bytes(header[0..4].try_into().expect("fixed header"));
    let file_size = u32::from_be_bytes(header[4..8].try_into().expect("fixed header"));
    let version = u32::from_be_bytes(header[8..12].try_into().expect("fixed header"));
    let data_offset = u32::from_be_bytes(header[12..16].try_into().expect("fixed header"));

    if !(9..=21).contains(&version) {
        return Err(UnitySerializedFileError::UnsupportedVersion(version));
    }
    if u64::from(file_size) != actual_size {
        return Err(invalid(format!(
            "declared file size {file_size} does not match actual size {actual_size}"
        )));
    }
    if metadata_size < 8 || metadata_size > MAX_METADATA_SIZE {
        return Err(invalid(format!(
            "metadata size {metadata_size} is outside the supported 8..={MAX_METADATA_SIZE} byte range"
        )));
    }

    let endianness = match header[16] {
        0 => MetadataEndianness::Little,
        1 => MetadataEndianness::Big,
        other => return Err(invalid(format!("invalid metadata endianness marker {other}"))),
    };
    if header[17..20] != [0, 0, 0] {
        return Err(invalid("reserved header bytes are not zero"));
    }

    let metadata_offset = HEADER_SIZE;
    let metadata_end = metadata_offset
        .checked_add(u64::from(metadata_size))
        .ok_or_else(|| invalid("metadata end offset overflow"))?;
    if metadata_end > u64::from(data_offset) || u64::from(data_offset) > actual_size {
        return Err(invalid("metadata and data offsets are inconsistent with the file size"));
    }

    // The metadata prefix is platform (i32) followed by serialized type count (i32).
    let mut prefix = [0_u8; 8];
    file.seek(SeekFrom::Start(metadata_offset)).map_err(|source| {
        UnitySerializedFileError::Io { path: path.to_path_buf(), source }
    })?;
    file.read_exact(&mut prefix).map_err(|source| {
        UnitySerializedFileError::Io { path: path.to_path_buf(), source }
    })?;
    let target_platform = read_u32(&prefix[0..4], endianness) as i32;
    let serialized_type_count = read_u32(&prefix[4..8], endianness);
    if serialized_type_count > MAX_TYPE_COUNT {
        return Err(invalid(format!(
            "serialized type count {serialized_type_count} exceeds safety limit {MAX_TYPE_COUNT}"
        )));
    }

    let mut warnings = Vec::new();
    if data_offset % 4 != 0 {
        warnings.push("data section is not four-byte aligned".into());
    }

    Ok(UnitySerializedFileHeader {
        metadata_size,
        file_size,
        version,
        data_offset,
        endianness,
        target_platform,
        serialized_type_count,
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
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&8_u32.to_be_bytes());
        bytes.extend_from_slice(&32_u32.to_be_bytes());
        bytes.extend_from_slice(&version.to_be_bytes());
        bytes.extend_from_slice(&28_u32.to_be_bytes());
        bytes.push(match endianness {
            MetadataEndianness::Little => 0,
            MetadataEndianness::Big => 1,
        });
        bytes.extend_from_slice(&[0; 3]);
        let platform = match endianness {
            MetadataEndianness::Little =>  StandalonePlatform::value().to_le_bytes(),
            MetadataEndianness::Big => StandalonePlatform::value().to_be_bytes(),
        };
        let type_count = match endianness {
            MetadataEndianness::Little => 3_u32.to_le_bytes(),
            MetadataEndianness::Big => 3_u32.to_be_bytes(),
        };
        bytes.extend_from_slice(&platform);
        bytes.extend_from_slice(&type_count);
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
        assert_eq!(result.serialized_type_count, 3);
        assert_eq!(result.data_offset, 28);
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
        for version in [8, 22, 99] {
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
}
