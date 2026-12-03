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
    #[error("Unity SerializedFile version {0} is not supported for metadata object-table parsing (supported: 19 through 26)")]
    UnsupportedMetadataVersion(u32),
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
        endianness: header.endianness,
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


const MAX_SERIALIZED_TYPES: usize = 100_000;
const MAX_SERIALIZED_OBJECTS: usize = 1_000_000;
const MAX_SCRIPT_TYPES: usize = 100_000;
const MAX_EXTERNAL_REFERENCES: usize = 100_000;
const MAX_TYPE_TREE_BYTES: usize = 16 * 1024 * 1024;
const MAX_TYPE_TREE_NODES: usize = 500_000;
const MAX_OBJECT_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;
const TYPE_TREE_BLOB_MAGIC: u32 = 0x7474_686d;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnityTypeTreeNode {
    pub version: u16,
    pub level: u8,
    pub type_flags: u8,
    pub type_name_offset: u32,
    pub field_name_offset: u32,
    pub byte_size: i32,
    pub index: i32,
    pub meta_flags: i32,
    pub ref_type_hash: u64,
    /// Resolved from the inline string buffer when this is not a common-string offset.
    pub type_name: Option<String>,
    /// Resolved from the inline string buffer when this is not a common-string offset.
    pub field_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitySerializedType {
    pub class_id: i32,
    pub is_stripped: bool,
    pub script_type_index: i16,
    pub script_id: Option<String>,
    pub old_type_hash: String,
    pub type_tree_content_hash: Option<String>,
    pub type_tree_format_version: Option<u32>,
    pub inline_type_tree: bool,
    pub type_tree_nodes: Vec<UnityTypeTreeNode>,
    pub type_tree_strings: Vec<u8>,
    pub type_dependencies: Vec<i32>,
    pub class_name: Option<String>,
    pub namespace: Option<String>,
    pub assembly_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitySerializedObject {
    pub path_id: i64,
    /// Absolute byte offset of this object's payload in the SerializedFile.
    pub data_offset: u64,
    pub size: u32,
    pub type_index: i32,
    /// Resolved Unity persistent class ID when the type index is valid.
    pub class_id: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnityScriptTypeReference {
    /// 0 refers to this SerializedFile; positive values index external references (1-based).
    pub file_id: i32,
    pub path_id: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnityExternalReference {
    pub guid: String,
    pub reference_type: i32,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitySharedTypeTree {
    pub content_hash: String,
    /// Zero means the blob is stored in an external TypeTree archive.
    pub serialized_size: u32,
    pub inline: bool,
    /// Raw inline blob; retained without interpreting version-specific internals.
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitySerializedFileObjects {
    pub unity_version: String,
    pub target_platform: i32,
    pub endianness: MetadataEndianness,
    pub enable_type_tree: bool,
    pub types: Vec<UnitySerializedType>,
    pub objects: Vec<UnitySerializedObject>,
    pub script_types: Vec<UnityScriptTypeReference>,
    pub external_references: Vec<UnityExternalReference>,
    pub reference_types: Vec<UnitySerializedType>,
    pub shared_type_trees: Vec<UnitySharedTypeTree>,
    pub metadata_bytes_consumed: usize,
}

struct MetadataReader<'a> {
    bytes: &'a [u8],
    position: usize,
    endianness: MetadataEndianness,
}

impl<'a> MetadataReader<'a> {
    fn new(bytes: &'a [u8], endianness: MetadataEndianness) -> Self {
        Self { bytes, position: 0, endianness }
    }

    fn position(&self) -> usize {
        self.position
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.position)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], UnitySerializedFileError> {
        let end = self.position.checked_add(length)
            .ok_or_else(|| invalid("metadata cursor overflow"))?;
        let slice = self.bytes.get(self.position..end)
            .ok_or_else(|| invalid("metadata is truncated while reading a field"))?;
        self.position = end;
        Ok(slice)
    }

    fn skip(&mut self, length: usize) -> Result<(), UnitySerializedFileError> {
        self.take(length).map(|_| ())
    }

    fn read_u8(&mut self) -> Result<u8, UnitySerializedFileError> {
        Ok(self.take(1)?[0])
    }

    fn read_i16(&mut self) -> Result<i16, UnitySerializedFileError> {
        let bytes: [u8; 2] = self.take(2)?.try_into().expect("two-byte slice");
        Ok(match self.endianness {
            MetadataEndianness::Little => i16::from_le_bytes(bytes),
            MetadataEndianness::Big => i16::from_be_bytes(bytes),
        })
    }

    fn read_u16(&mut self) -> Result<u16, UnitySerializedFileError> {
        Ok(self.read_i16()? as u16)
    }

    fn read_i32(&mut self) -> Result<i32, UnitySerializedFileError> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("four-byte slice");
        Ok(match self.endianness {
            MetadataEndianness::Little => i32::from_le_bytes(bytes),
            MetadataEndianness::Big => i32::from_be_bytes(bytes),
        })
    }

    fn read_u32(&mut self) -> Result<u32, UnitySerializedFileError> {
        Ok(self.read_i32()? as u32)
    }

    fn read_u64(&mut self) -> Result<u64, UnitySerializedFileError> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("eight-byte slice");
        Ok(match self.endianness {
            MetadataEndianness::Little => u64::from_le_bytes(bytes),
            MetadataEndianness::Big => u64::from_be_bytes(bytes),
        })
    }

    fn read_i64(&mut self) -> Result<i64, UnitySerializedFileError> {
        Ok(self.read_u64()? as i64)
    }

    fn read_cstring(&mut self, max_bytes: usize, allow_empty: bool) -> Result<String, UnitySerializedFileError> {
        let mut value = Vec::new();
        loop {
            if value.len() >= max_bytes {
                return Err(invalid("metadata string exceeds its safety limit"));
            }
            let byte = self.read_u8()?;
            if byte == 0 {
                break;
            }
            value.push(byte);
        }
        if value.is_empty() && !allow_empty {
            return Err(invalid("metadata contains an empty required string"));
        }
        String::from_utf8(value).map_err(|_| invalid("metadata string is not valid UTF-8"))
    }

    fn align_to_4(&mut self) -> Result<(), UnitySerializedFileError> {
        // SerializedFile aligns against the start of the metadata stream, not
        // against the absolute file offset.
        let padding = (4 - (self.position & 3)) & 3;
        self.skip(padding)
    }
}

fn hash128_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

const UNITY_COMMON_TYPE_TREE_STRINGS: &[&str] = &[
    "AABB", "AnimationClip", "AnimationCurve", "AnimationState", "Array", "Base",
    "BitField", "bitset", "bool", "char", "ColorRGBA", "Component", "data", "deque",
    "double", "dynamic_array", "FastPropertyName", "first", "float", "Font",
    "GameObject", "Generic Mono", "GradientNEW", "GUID", "GUIStyle", "int", "list",
    "long long", "map", "Matrix4x4f", "MdFour", "MonoBehaviour", "MonoScript",
    "m_ByteSize", "m_Curve", "m_EditorClassIdentifier", "m_EditorHideFlags",
    "m_Enabled", "m_ExtensionPtr", "m_GameObject", "m_Index", "m_IsArray",
    "m_IsStatic", "m_MetaFlag", "m_Name", "m_ObjectHideFlags", "m_PrefabInternal",
    "m_PrefabParentObject", "m_Script", "m_StaticEditorFlags", "m_Type", "m_Version",
    "Object", "pair", "PPtr<Component>", "PPtr<GameObject>", "PPtr<Material>",
    "PPtr<MonoBehaviour>", "PPtr<MonoScript>", "PPtr<Object>", "PPtr<Prefab>",
    "PPtr<Sprite>", "PPtr<TextAsset>", "PPtr<Texture>", "PPtr<Texture2D>",
    "PPtr<Transform>", "Prefab", "Quaternionf", "Rectf", "RectInt", "RectOffset",
    "second", "set", "short", "size", "SInt16", "SInt32", "SInt64", "SInt8",
    "staticvector", "string", "TextAsset", "TextMesh", "Texture", "Texture2D",
    "Transform", "TypelessData", "UInt16", "UInt32", "UInt64", "UInt8",
    "unsigned int", "unsigned long long", "unsigned short", "vector", "Vector2f",
    "Vector3f", "Vector4f", "m_ScriptingClassIdentifier", "Gradient", "Type*",
    "int2_storage", "int3_storage", "BoundsInt", "m_CorrespondingSourceObject",
    "m_PrefabInstance", "m_PrefabAsset", "FileSize", "Hash128", "RenderingLayerMask",
    "fixed_array", "EntityId", "LoadableObjectId", "LoadableSceneId",
];

fn common_type_tree_string(offset: u32) -> Option<String> {
    let mut current = 0_u32;
    for value in UNITY_COMMON_TYPE_TREE_STRINGS {
        if current == offset {
            return Some((*value).to_owned());
        }
        current = current.checked_add(value.len() as u32 + 1)?;
    }
    None
}

fn local_type_tree_string(buffer: &[u8], offset: u32) -> Option<String> {
    if offset & 0x8000_0000 != 0 {
        return common_type_tree_string(offset & 0x7fff_ffff);
    }
    let start = offset as usize;
    let tail = buffer.get(start..)?;
    let end = tail.iter().position(|byte| *byte == 0)?;
    std::str::from_utf8(&tail[..end]).ok().map(str::to_owned)
}

fn parse_type_tree_blob(
    bytes: &[u8],
    endianness: MetadataEndianness,
    has_blob_prefix: bool,
) -> Result<(Option<u32>, Vec<UnityTypeTreeNode>, Vec<u8>), UnitySerializedFileError> {
    let mut reader = MetadataReader::new(bytes, endianness);
    let format_version = if has_blob_prefix {
        let magic = reader.read_u32()?;
        if magic != TYPE_TREE_BLOB_MAGIC {
            return Err(invalid("TypeTree blob has an invalid magic value"));
        }
        Some(reader.read_u32()?)
    } else {
        None
    };

    let node_count = reader.read_u32()? as usize;
    let string_size = reader.read_u32()? as usize;
    if node_count > MAX_TYPE_TREE_NODES {
        return Err(invalid("TypeTree node count exceeds the safety limit"));
    }
    let node_bytes = node_count.checked_mul(32)
        .ok_or_else(|| invalid("TypeTree node byte count overflow"))?;
    let expected = node_bytes.checked_add(string_size)
        .ok_or_else(|| invalid("TypeTree blob size overflow"))?;
    if expected > MAX_TYPE_TREE_BYTES || expected > reader.remaining() {
        return Err(invalid("TypeTree node and string data exceed the bounded blob"));
    }

    let mut raw_nodes = Vec::with_capacity(node_count);
    for _ in 0..node_count {
        raw_nodes.push((
            reader.read_u16()?,
            reader.read_u8()?,
            reader.read_u8()?,
            reader.read_u32()?,
            reader.read_u32()?,
            reader.read_i32()?,
            reader.read_i32()?,
            reader.read_i32()?,
            reader.read_u64()?,
        ));
    }
    let strings = reader.take(string_size)?.to_vec();
    let nodes = raw_nodes.into_iter().map(
        |(version, level, type_flags, type_name_offset, field_name_offset, byte_size, index, meta_flags, ref_type_hash)| {
            UnityTypeTreeNode {
                version,
                level,
                type_flags,
                type_name_offset,
                field_name_offset,
                byte_size,
                index,
                meta_flags,
                ref_type_hash,
                type_name: local_type_tree_string(&strings, type_name_offset),
                field_name: local_type_tree_string(&strings, field_name_offset),
            }
        }
    ).collect();

    if reader.remaining() != 0 {
        return Err(invalid("TypeTree blob contains unexpected trailing bytes"));
    }
    Ok((format_version, nodes, strings))
}

fn read_serialized_type(
    reader: &mut MetadataReader<'_>,
    version: u32,
    enable_type_tree: bool,
    is_reference_type: bool,
) -> Result<UnitySerializedType, UnitySerializedFileError> {
    let class_id = reader.read_i32()?;
    let stripped = reader.read_u8()?;
    if stripped > 1 {
        return Err(invalid("serialized type has an invalid stripped-type flag"));
    }
    let script_type_index = reader.read_i16()?;

    let script_id = if class_id == -1 || class_id == 114 || script_type_index >= 0 {
        Some(hash128_hex(reader.take(16)?))
    } else {
        None
    };
    let old_type_hash = hash128_hex(reader.take(16)?);

    let mut type_tree_content_hash = None;
    let mut type_tree_format_version = None;
    let mut inline_type_tree = false;
    let mut type_tree_nodes = Vec::new();
    let mut type_tree_strings = Vec::new();

    if enable_type_tree {
        if version >= 23 {
            type_tree_content_hash = Some(hash128_hex(reader.take(16)?));
            let blob_size = reader.read_u32()? as usize;
            if blob_size > MAX_TYPE_TREE_BYTES {
                return Err(invalid("inline TypeTree blob exceeds the 16 MiB safety limit"));
            }
            if blob_size > 0 {
                let blob = reader.take(blob_size)?;
                let (format_version, nodes, strings) =
                    parse_type_tree_blob(blob, reader.endianness, true)?;
                type_tree_format_version = format_version;
                type_tree_nodes = nodes;
                type_tree_strings = strings;
                inline_type_tree = true;
            }
        } else {
            let node_count = reader.read_u32()? as usize;
            let string_size = reader.read_u32()? as usize;
            if node_count > MAX_TYPE_TREE_NODES {
                return Err(invalid("TypeTree node count exceeds the safety limit"));
            }
            let node_bytes = node_count.checked_mul(32)
                .ok_or_else(|| invalid("TypeTree node byte count overflow"))?;
            let blob_size = node_bytes.checked_add(string_size)
                .ok_or_else(|| invalid("TypeTree blob size overflow"))?;
            if blob_size > MAX_TYPE_TREE_BYTES {
                return Err(invalid("TypeTree blob exceeds the 16 MiB safety limit"));
            }
            let mut blob = Vec::with_capacity(blob_size + 8);
            match reader.endianness {
                MetadataEndianness::Little => {
                    blob.extend_from_slice(&(node_count as u32).to_le_bytes());
                    blob.extend_from_slice(&(string_size as u32).to_le_bytes());
                }
                MetadataEndianness::Big => {
                    blob.extend_from_slice(&(node_count as u32).to_be_bytes());
                    blob.extend_from_slice(&(string_size as u32).to_be_bytes());
                }
            }
            blob.extend_from_slice(reader.take(blob_size)?);
            let (_, nodes, strings) = parse_type_tree_blob(&blob, reader.endianness, false)?;
            type_tree_nodes = nodes;
            type_tree_strings = strings;
            inline_type_tree = true;
        }
    }

    let mut type_dependencies = Vec::new();
    let mut class_name = None;
    let mut namespace = None;
    let mut assembly_name = None;
    if version >= 21 {
        if is_reference_type {
            class_name = Some(reader.read_cstring(4096, false)?);
            namespace = Some(reader.read_cstring(4096, true)?);
            assembly_name = Some(reader.read_cstring(4096, false)?);
        } else {
            let dependency_count = reader.read_i32()?;
            if dependency_count < 0 || dependency_count as usize > MAX_SERIALIZED_TYPES {
                return Err(invalid(format!("invalid type dependency count {dependency_count}")));
            }
            let dependency_bytes = (dependency_count as usize).checked_mul(4)
                .ok_or_else(|| invalid("type dependency byte count overflow"))?;
            if dependency_bytes > reader.remaining() {
                return Err(invalid("type dependency list exceeds metadata bounds"));
            }
            type_dependencies.reserve(dependency_count as usize);
            for _ in 0..dependency_count {
                type_dependencies.push(reader.read_i32()?);
            }
        }
    }

    Ok(UnitySerializedType {
        class_id,
        is_stripped: stripped != 0,
        script_type_index,
        script_id,
        old_type_hash,
        type_tree_content_hash,
        type_tree_format_version,
        inline_type_tree,
        type_tree_nodes,
        type_tree_strings,
        type_dependencies,
        class_name,
        namespace,
        assembly_name,
    })
}

/// Parses Unity SerializedFile metadata for format versions 19–26:
/// regular types, TypeTrees, objects, MonoScript references, external files,
/// SerializeReference types, and Unity 6.7 shared TypeTree entries.
/// Object payloads are not decoded yet; their bounded byte ranges are returned.
pub fn read_unity_serialized_objects(
    path: impl AsRef<Path>,
) -> Result<UnitySerializedFileObjects, UnitySerializedFileError> {
    let path = path.as_ref();
    let header = inspect_unity_serialized_file(path)?;
    if !(19..=26).contains(&header.version) {
        return Err(UnitySerializedFileError::UnsupportedMetadataVersion(header.version));
    }

    let metadata_len = usize::try_from(header.metadata_size)
        .map_err(|_| invalid("metadata size does not fit this platform"))?;
    let mut metadata = vec![0_u8; metadata_len];
    let mut file = File::open(path).map_err(|source| UnitySerializedFileError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.seek(SeekFrom::Start(header.metadata_offset)).map_err(|source| {
        UnitySerializedFileError::Io { path: path.to_path_buf(), source }
    })?;
    file.read_exact(&mut metadata).map_err(|source| {
        UnitySerializedFileError::Io { path: path.to_path_buf(), source }
    })?;

    let mut reader = MetadataReader::new(&metadata, header.endianness);
    let unity_version = reader.read_cstring(MAX_UNITY_VERSION_BYTES, false)?;
    let target_platform = reader.read_i32()?;
    let enable_type_tree = match reader.read_u8()? {
        0 => false,
        1 => true,
        value => return Err(invalid(format!("invalid EnableTypeTree flag {value}"))),
    };

    let type_count = reader.read_i32()?;
    if type_count < 0 || type_count as usize > MAX_SERIALIZED_TYPES
        || (type_count as usize).saturating_mul(23) > reader.remaining()
    {
        return Err(invalid(format!("invalid serialized type count {type_count}")));
    }
    let mut types = Vec::with_capacity(type_count as usize);
    for _ in 0..type_count {
        types.push(read_serialized_type(&mut reader, header.version, enable_type_tree, false)?);
    }

    let object_count = reader.read_i32()?;
    if object_count < 0 || object_count as usize > MAX_SERIALIZED_OBJECTS
        || (object_count as usize).saturating_mul(20) > reader.remaining()
    {
        return Err(invalid(format!("invalid serialized object count {object_count}")));
    }
    let mut objects = Vec::with_capacity(object_count as usize);
    for _ in 0..object_count {
        reader.align_to_4()?;
        let path_id = reader.read_i64()?;
        let relative_offset = if header.version >= 22 {
            reader.read_u64()?
        } else {
            u64::from(reader.read_u32()?)
        };
        let size = reader.read_u32()?;
        let type_index = reader.read_i32()?;

        let absolute_offset = header.data_offset.checked_add(relative_offset)
            .ok_or_else(|| invalid("object data offset overflow"))?;
        let object_end = absolute_offset.checked_add(u64::from(size))
            .ok_or_else(|| invalid("object data range overflow"))?;
        if absolute_offset < header.data_offset || object_end > header.file_size {
            return Err(invalid(format!(
                "object {path_id} payload range is outside the data section"
            )));
        }
        let class_id = usize::try_from(type_index).ok()
            .and_then(|index| types.get(index))
            .map(|entry| entry.class_id);
        objects.push(UnitySerializedObject {
            path_id,
            data_offset: absolute_offset,
            size,
            type_index,
            class_id,
        });
    }

    // Every supported metadata version (19–26) stores the script table.
    let script_count = reader.read_i32()?;
    if script_count < 0 || script_count as usize > MAX_SCRIPT_TYPES
        || (script_count as usize).saturating_mul(12) > reader.remaining()
    {
        return Err(invalid(format!("invalid MonoScript reference count {script_count}")));
    }
    let mut script_types = Vec::with_capacity(script_count as usize);
    for _ in 0..script_count {
        let file_id = reader.read_i32()?;
        reader.align_to_4()?;
        let path_id = reader.read_i64()?;
        script_types.push(UnityScriptTypeReference { file_id, path_id });
    }

    let external_count = reader.read_i32()?;
    if external_count < 0 || external_count as usize > MAX_EXTERNAL_REFERENCES {
        return Err(invalid(format!("invalid external reference count {external_count}")));
    }
    let mut external_references = Vec::with_capacity(external_count as usize);
    for _ in 0..external_count {
        // Unity writes an empty reserved string before the GUID.
        let _reserved = reader.read_cstring(4096, true)?;
        let guid = hash128_hex(reader.take(16)?);
        let reference_type = reader.read_i32()?;
        let external_path = reader.read_cstring(16 * 1024, false)?;
        external_references.push(UnityExternalReference {
            guid,
            reference_type,
            path: external_path,
        });
    }

    let mut reference_types = Vec::new();
    if header.version >= 20 {
        let reference_type_count = reader.read_i32()?;
        if reference_type_count < 0 || reference_type_count as usize > MAX_SERIALIZED_TYPES {
            return Err(invalid(format!("invalid SerializeReference type count {reference_type_count}")));
        }
        reference_types.reserve(reference_type_count as usize);
        for _ in 0..reference_type_count {
            reference_types.push(read_serialized_type(
                &mut reader,
                header.version,
                enable_type_tree,
                true,
            )?);
        }
    }

    let mut shared_type_trees = Vec::new();
    if header.version >= 26 {
        let shared_count = reader.read_i32()?;
        if shared_count < 0 || shared_count as usize > MAX_SERIALIZED_TYPES {
            return Err(invalid(format!("invalid shared TypeTree count {shared_count}")));
        }
        shared_type_trees.reserve(shared_count as usize);
        for _ in 0..shared_count {
            let content_hash = hash128_hex(reader.take(16)?);
            let serialized_size = reader.read_u32()?;
            if serialized_size as usize > MAX_TYPE_TREE_BYTES {
                return Err(invalid("shared TypeTree blob exceeds the 16 MiB safety limit"));
            }
            let data = reader.take(serialized_size as usize)?.to_vec();
            shared_type_trees.push(UnitySharedTypeTree {
                content_hash,
                serialized_size,
                inline: serialized_size > 0,
                data,
            });
        }
    }

    Ok(UnitySerializedFileObjects {
        unity_version,
        target_platform,
        enable_type_tree,
        types,
        objects,
        script_types,
        external_references,
        reference_types,
        shared_type_trees,
        metadata_bytes_consumed: reader.position(),
    })
}

/// Reads one indexed Unity object payload by its PathID. The API returns raw
/// serialized bytes only; it does not execute scripts or interpret object data.
pub fn read_unity_serialized_object_payload(
    path: impl AsRef<Path>,
    path_id: i64,
) -> Result<Vec<u8>, UnitySerializedFileError> {
    let path = path.as_ref();
    let metadata = read_unity_serialized_objects(path)?;
    let object = metadata.objects.iter().find(|object| object.path_id == path_id)
        .ok_or_else(|| invalid(format!("object PathID {path_id} was not found")))?;
    let size = usize::try_from(object.size)
        .map_err(|_| invalid("object payload size does not fit this platform"))?;
    if size > MAX_OBJECT_PAYLOAD_BYTES {
        return Err(invalid(format!(
            "object payload exceeds the {} MiB extraction limit",
            MAX_OBJECT_PAYLOAD_BYTES / (1024 * 1024)
        )));
    }
    let end = object.data_offset.checked_add(u64::from(object.size))
        .ok_or_else(|| invalid("object payload range overflow"))?;

    let mut file = File::open(path).map_err(|source| UnitySerializedFileError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let actual_size = file.metadata().map_err(|source| UnitySerializedFileError::Io {
        path: path.to_path_buf(),
        source,
    })?.len();
    if end > actual_size {
        return Err(invalid("object payload range exceeds the current file size"));
    }
    file.seek(SeekFrom::Start(object.data_offset)).map_err(|source| {
        UnitySerializedFileError::Io { path: path.to_path_buf(), source }
    })?;
    let mut payload = vec![0_u8; size];
    file.read_exact(&mut payload).map_err(|source| {
        UnitySerializedFileError::Io { path: path.to_path_buf(), source }
    })?;
    Ok(payload)
}

#[cfg(test)]
mod object_table_tests {
    use super::*;
    use std::{fs, time::{SystemTime, UNIX_EPOCH}};

    fn little_u32(value: u32, out: &mut Vec<u8>) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn little_i32(value: i32, out: &mut Vec<u8>) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn fixture() -> Vec<u8> {
        let mut metadata = b"2022.3.1f1\0".to_vec();
        little_i32(13, &mut metadata);
        metadata.push(1);
        little_i32(1, &mut metadata);

        little_i32(1, &mut metadata);
        metadata.push(0);
        metadata.extend_from_slice(&(-1_i16).to_le_bytes());
        metadata.extend_from_slice(&[0; 16]);
        little_u32(0, &mut metadata);
        little_u32(0, &mut metadata);
        little_i32(0, &mut metadata);

        little_i32(1, &mut metadata);
        while metadata.len() % 4 != 0 {
            metadata.push(0);
        }
        metadata.extend_from_slice(&123_i64.to_le_bytes());
        metadata.extend_from_slice(&0_u64.to_le_bytes());
        little_u32(4, &mut metadata);
        little_i32(0, &mut metadata);

        // MonoScript references, external references, and SerializeReference types.
        little_i32(0, &mut metadata);
        little_i32(0, &mut metadata);
        little_i32(0, &mut metadata);

        while metadata.len() < 96 {
            metadata.push(0);
        }
        assert_eq!(metadata.len(), 96);

        let data_offset = 48_u64 + metadata.len() as u64;
        let file_size = data_offset + 4;
        let mut bytes = vec![0_u8; 48];
        bytes[8..12].copy_from_slice(&22_u32.to_be_bytes());
        bytes[16..24].copy_from_slice(&(metadata.len() as u64).to_be_bytes());
        bytes[24..32].copy_from_slice(&file_size.to_be_bytes());
        bytes[32..40].copy_from_slice(&data_offset.to_be_bytes());
        bytes[40] = 0;
        bytes.extend_from_slice(&metadata);
        bytes.extend_from_slice(b"DATA");
        bytes
    }

    fn temp_file(bytes: &[u8], label: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("unity-{label}-{nonce}.assets"));
        fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn reads_type_table_and_resolves_object_payload_location() {
        let path = temp_file(&fixture(), "object-table");
        let parsed = read_unity_serialized_objects(&path).unwrap();
        fs::remove_file(path).unwrap();

        assert_eq!(parsed.unity_version, "2022.3.1f1");
        assert_eq!(parsed.target_platform, 13);
        assert!(parsed.enable_type_tree);
        assert_eq!(parsed.types.len(), 1);
        assert_eq!(parsed.types[0].class_id, 1);
        assert_eq!(parsed.objects.len(), 1);
        assert_eq!(parsed.objects[0].path_id, 123);
        assert_eq!(parsed.objects[0].data_offset, 144);
        assert_eq!(parsed.objects[0].size, 4);
        assert_eq!(parsed.objects[0].type_index, 0);
        assert_eq!(parsed.objects[0].class_id, Some(1));
        assert!(parsed.script_types.is_empty());
        assert!(parsed.external_references.is_empty());
        assert!(parsed.reference_types.is_empty());
    }

    #[test]
    fn parses_external_references_and_script_type_links() {
        let mut bytes = fixture();
        let metadata_start = 48;
        // Rebuild metadata by inserting one script reference and one external
        // reference immediately before the SerializeReference count.
        let metadata_size = u64::from_be_bytes(bytes[16..24].try_into().unwrap()) as usize;
        let data_offset = u64::from_be_bytes(bytes[32..40].try_into().unwrap()) as usize;
        let mut metadata = bytes[metadata_start..data_offset].to_vec();
        // Existing tail after object record: script_count=0, external_count=0, ref_count=0.
        let tail = metadata.len() - 12;
        metadata.truncate(tail);
        little_i32(1, &mut metadata); // one MonoScript reference
        little_i32(1, &mut metadata); // fileID points to external ref 1
        while metadata.len() % 4 != 0 { metadata.push(0); }
        metadata.extend_from_slice(&77_i64.to_le_bytes());
        little_i32(1, &mut metadata); // one external reference
        metadata.push(0); // empty temp string
        metadata.extend_from_slice(&[0xAB; 16]);
        little_i32(2, &mut metadata);
        metadata.extend_from_slice(b"sharedassets0.assets\0");
        little_i32(0, &mut metadata); // no SerializeReference types
        while metadata.len() % 4 != 0 { metadata.push(0); }
        let new_data_offset = metadata_start + metadata.len();
        let file_size = new_data_offset + 4;
        bytes.truncate(metadata_start);
        bytes.extend_from_slice(&metadata);
        bytes.extend_from_slice(b"DATA");
        bytes[16..24].copy_from_slice(&(metadata.len() as u64).to_be_bytes());
        bytes[24..32].copy_from_slice(&(file_size as u64).to_be_bytes());
        bytes[32..40].copy_from_slice(&(new_data_offset as u64).to_be_bytes());
        let _ = metadata_size;

        let path = temp_file(&bytes, "externals");
        let parsed = read_unity_serialized_objects(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(parsed.script_types, vec![UnityScriptTypeReference { file_id: 1, path_id: 77 }]);
        assert_eq!(parsed.external_references.len(), 1);
        assert_eq!(parsed.external_references[0].guid, "ab".repeat(16));
        assert_eq!(parsed.external_references[0].reference_type, 2);
        assert_eq!(parsed.external_references[0].path, "sharedassets0.assets");
    }

    #[test]
    fn reads_raw_object_payload_by_path_id() {
        let path = temp_file(&fixture(), "payload");
        let payload = read_unity_serialized_object_payload(&path, 123).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(payload, b"DATA");
    }

    #[test]
    fn rejects_unknown_object_path_id() {
        let path = temp_file(&fixture(), "missing-payload");
        assert!(read_unity_serialized_object_payload(&path, 999).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_object_payloads_outside_the_data_section() {
        let mut bytes = fixture();
        bytes[116..124].copy_from_slice(&u64::MAX.to_le_bytes());
        let path = temp_file(&bytes, "bad-object");
        assert!(matches!(
            read_unity_serialized_objects(&path),
            Err(UnitySerializedFileError::InvalidFile(_))
        ));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn resolves_common_type_tree_strings() {
        let empty = [];
        assert_eq!(local_type_tree_string(&empty, 0x8000_0000).as_deref(), Some("AABB"));
        assert_eq!(local_type_tree_string(&empty, 0x8000_0176).as_deref(), Some("m_GameObject"));
        assert_eq!(local_type_tree_string(&empty, 0x8000_0234).as_deref(), Some("PPtr<GameObject>"));
        assert_eq!(local_type_tree_string(&empty, 0x8000_0489).as_deref(), Some("Hash128"));
        assert_eq!(local_type_tree_string(&empty, 0x8000_0480).as_deref(), Some("FileSize"));
        assert_eq!(local_type_tree_string(&empty, 0x8000_0491).as_deref(), Some("RenderingLayerMask"));
        assert_eq!(local_type_tree_string(&empty, 0x8000_04ca).as_deref(), Some("LoadableSceneId"));
    }

    #[test]
    fn parses_inline_type_tree_nodes() {
        let mut blob = Vec::new();
        little_u32(1, &mut blob);
        little_u32(8, &mut blob);
        blob.extend_from_slice(&1_u16.to_le_bytes());
        blob.push(0);
        blob.push(0);
        little_u32(0, &mut blob);
        little_u32(4, &mut blob);
        little_i32(-1, &mut blob);
        little_i32(0, &mut blob);
        little_i32(0, &mut blob);
        blob.extend_from_slice(&0_u64.to_le_bytes());
        blob.extend_from_slice(b"int\0m_X\0");

        let (version, nodes, strings) =
            parse_type_tree_blob(&blob, MetadataEndianness::Little, false).unwrap();
        assert_eq!(version, None);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].type_name.as_deref(), Some("int"));
        assert_eq!(nodes[0].field_name.as_deref(), Some("m_X"));
        assert_eq!(strings.len(), 8);
    }

    #[test]
    fn parses_versioned_type_tree_blob_prefix() {
        let mut blob = Vec::new();
        little_u32(TYPE_TREE_BLOB_MAGIC, &mut blob);
        little_u32(32, &mut blob);
        little_u32(0, &mut blob);
        little_u32(0, &mut blob);
        let (version, nodes, strings) =
            parse_type_tree_blob(&blob, MetadataEndianness::Little, true).unwrap();
        assert_eq!(version, Some(32));
        assert!(nodes.is_empty());
        assert!(strings.is_empty());
    }

    #[test]
    fn rejects_type_tree_blob_with_invalid_magic() {
        let mut blob = Vec::new();
        little_u32(0, &mut blob);
        little_u32(32, &mut blob);
        little_u32(0, &mut blob);
        little_u32(0, &mut blob);
        assert!(parse_type_tree_blob(&blob, MetadataEndianness::Little, true).is_err());
    }
    #[test]
    fn parses_unity_6_7_reference_types_and_shared_subtrees() {
        let mut metadata = b"6000.7.0f1\0".to_vec();
        little_i32(13, &mut metadata);
        metadata.push(1);
        little_i32(1, &mut metadata); // regular type count

        little_i32(1, &mut metadata); // class ID
        metadata.push(0);
        metadata.extend_from_slice(&(-1_i16).to_le_bytes());
        metadata.extend_from_slice(&[0x11; 16]); // old type hash
        metadata.extend_from_slice(&[0x22; 16]); // TypeTree content hash
        little_u32(16, &mut metadata);
        little_u32(TYPE_TREE_BLOB_MAGIC, &mut metadata);
        little_u32(32, &mut metadata); // independent TypeTree format version
        little_u32(0, &mut metadata);
        little_u32(0, &mut metadata);
        little_i32(0, &mut metadata); // no dependencies

        little_i32(0, &mut metadata); // object count
        little_i32(0, &mut metadata); // script type count
        little_i32(0, &mut metadata); // external reference count
        little_i32(1, &mut metadata); // SerializeReference type count

        little_i32(-1, &mut metadata);
        metadata.push(0);
        metadata.extend_from_slice(&(-1_i16).to_le_bytes());
        metadata.extend_from_slice(&[0x33; 16]); // script ID
        metadata.extend_from_slice(&[0x44; 16]); // old type hash
        metadata.extend_from_slice(&[0x55; 16]); // TypeTree content hash
        little_u32(16, &mut metadata);
        little_u32(TYPE_TREE_BLOB_MAGIC, &mut metadata);
        little_u32(32, &mut metadata);
        little_u32(0, &mut metadata);
        little_u32(0, &mut metadata);
        metadata.extend_from_slice(b"MyClass\0Example\0GameAssembly\0");

        little_i32(1, &mut metadata); // shared subtree count
        metadata.extend_from_slice(&[0x66; 16]);
        little_u32(0, &mut metadata); // external TypeTree store

        let data_offset = 48_u64 + metadata.len() as u64;
        let mut bytes = vec![0_u8; 48];
        bytes[8..12].copy_from_slice(&26_u32.to_be_bytes());
        bytes[16..24].copy_from_slice(&(metadata.len() as u64).to_be_bytes());
        bytes[24..32].copy_from_slice(&data_offset.to_be_bytes());
        bytes[32..40].copy_from_slice(&data_offset.to_be_bytes());
        bytes[40] = 0;
        bytes.extend_from_slice(&metadata);

        let path = temp_file(&bytes, "unity-6-7");
        let parsed = read_unity_serialized_objects(&path).unwrap();
        fs::remove_file(path).unwrap();

        assert_eq!(parsed.types.len(), 1);
        assert_eq!(parsed.types[0].type_tree_format_version, Some(32));
        assert!(parsed.types[0].inline_type_tree);
        assert_eq!(parsed.reference_types.len(), 1);
        assert_eq!(parsed.reference_types[0].class_id, -1);
        assert_eq!(parsed.reference_types[0].class_name.as_deref(), Some("MyClass"));
        assert_eq!(parsed.reference_types[0].namespace.as_deref(), Some("Example"));
        assert_eq!(parsed.reference_types[0].assembly_name.as_deref(), Some("GameAssembly"));
        assert_eq!(parsed.shared_type_trees.len(), 1);
        assert!(!parsed.shared_type_trees[0].inline);
        assert_eq!(parsed.shared_type_trees[0].content_hash, "66".repeat(16));
        assert!(parsed.shared_type_trees[0].data.is_empty());
    }

    #[test]
    fn parses_big_endian_type_tree_headers() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&1_u32.to_be_bytes());
        blob.extend_from_slice(&8_u32.to_be_bytes());
        blob.extend_from_slice(&1_u16.to_be_bytes());
        blob.push(0);
        blob.push(0);
        blob.extend_from_slice(&0_u32.to_be_bytes());
        blob.extend_from_slice(&4_u32.to_be_bytes());
        blob.extend_from_slice(&(-1_i32).to_be_bytes());
        blob.extend_from_slice(&0_i32.to_be_bytes());
        blob.extend_from_slice(&0_i32.to_be_bytes());
        blob.extend_from_slice(&0_u64.to_be_bytes());
        blob.extend_from_slice(b"int\0m_X\0");

        let (_, nodes, _) =
            parse_type_tree_blob(&blob, MetadataEndianness::Big, false).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].type_name.as_deref(), Some("int"));
        assert_eq!(nodes[0].field_name.as_deref(), Some("m_X"));
    }
}