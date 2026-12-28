//! Bounded, read-only inspectors for game container headers.
//! This crate never executes game data or attempts to defeat encryption/DRM.

mod gltf;
mod rockstar_archive;
pub use rockstar_archive::{extract_gta4_img, inspect_rockstar_archive, RockstarArchiveEntry, RockstarArchiveError, RockstarArchiveKind, RockstarArchiveReport, RockstarImgExtractionReport};
pub use gltf::{inspect_gltf_external_references, GltfDependencyKind, GltfExternalReference, GltfInspectionError};

mod godot_text;
pub use godot_text::{inspect_godot_text_resource_references, GodotTextDependency, GodotTextInspectionError};

mod container_header;
pub use container_header::{inspect_unreal_iostore_container_header, IoStoreContainerHeaderReport, IoStoreLocalizedPackage, IoStorePackageRedirect, IoStorePackageStoreEntry};

mod script_objects;
pub use script_objects::{inspect_unreal_script_objects, ZenScriptObject, ZenScriptObjectsReport};

mod zen;
pub use zen::{read_unreal_zen_export_payload, read_unreal_zen_cell_export_payload, inspect_unreal_zen_package_summary, ZenCustomVersion, ZenDependencyBundleHeader, ZenDependencyEdge, ZenExportBundleEntry, ZenPackageExport, ZenPackageSummaryReport, ZenPackageVersioningInfo, ZenCellExport};

mod iostore;
pub use iostore::{extract_unreal_iostore_chunk, extract_unreal_iostore_chunk_from_report, extract_unreal_iostore_file, IoStoreChunkExtractionReport, IoStoreFileExtractionReport, inspect_unreal_iostore_toc, IoStoreChunkId, IoStoreChunkLocation, IoStoreCompressionBlock, IoStoreDirectoryEntry, IoStoreDirectoryIndex, IoStoreFileEntry, IoStoreIndexedFile, IoStorePartition, IoStoreTocReport};

mod unity_serialized;
pub use unity_serialized::{inspect_unity_serialized_file, read_unity_serialized_objects, read_unity_serialized_object_payload, MetadataEndianness, UnityExternalReference, UnityScriptTypeReference, UnitySerializedFileError, UnitySerializedFileHeader, UnitySerializedFileObjects, UnitySerializedObject, UnitySerializedType, UnitySharedTypeTree, UnityTypeTreeNode};

mod unity_meta;
pub use unity_meta::{parse_unity_meta_guid, UnityMetaError, UnityMetaGuid};

mod unity_payload;
pub use unity_payload::{read_unity_object_decoded_data, scan_unity_object_references, UnityObjectBinaryProperty, UnityObjectDecodedData, UnityObjectProperty, UnityObjectReference, UnityObjectReferenceScan, UnityPayloadError, UnityReferenceScan, UnityScalarValue};

mod usmap;
pub use usmap::{inspect_unreal_usmap, UnrealUsmapEnum, UnrealUsmapProperty, UnrealUsmapPropertyType, UnrealUsmapReport, UnrealUsmapSchema};

mod jmap;
pub use jmap::{inspect_unreal_jmap, inspect_unreal_jmap_object, UnrealJmapEnum, UnrealJmapProperty, UnrealJmapPropertyType, UnrealJmapReport, UnrealJmapSchema};

mod unreal_schema;
pub use unreal_schema::{reconcile_unreal_schemas, UnrealNormalizedProperty, UnrealNormalizedPropertyType, UnrealReconciledProperty, UnrealSchemaConflict, UnrealSchemaReconciliation, UnrealUnifiedSchema};

mod unity_texture;
pub use unity_texture::{decode_unity_texture_rgba8, UnityTextureError};

mod unity_mesh;
pub use unity_mesh::{decode_unity_mesh, decode_unity_mesh_serialized_object, decode_unity_mesh_serialized_object_with_vertex_data, encode_unity_mesh_gltf, encode_unity_mesh_gltf_with_skin, UnityDecodedMesh, UnityGltfAsset, UnityGltfNodeTransform, UnityGltfJoint, UnityGltfSkin, UnityMeshDecodeInput, UnityMeshError, UnityMeshPrimitive, UnityMeshSubMesh, UnityMeshVertexChannel, UnityVertexFormat, UnityMeshVertexStream};


use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use thiserror::Error;

const MAX_STRING_BYTES: usize = 4096;
const MAX_HEADER_BYTES: u64 = 1024 * 1024;
const MAX_PCK_ENTRIES: u32 = 250_000;
const MAX_PCK_PATH_BYTES: u32 = 16 * 1024;
const MAX_PCK_DIRECTORY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_UNREAL_PAK_FOOTER_SCAN_BYTES: u64 = 1024 * 1024;
const MAX_UNREAL_PAK_INDEX_BYTES: u64 = 256 * 1024 * 1024;
const MAX_UNREAL_PAK_ENTRIES: i32 = 250_000;
const MAX_UNREAL_PAK_BLOCKS_PER_ENTRY: i32 = 65_536;
const MAX_UNREAL_PAK_PATH_BYTES: usize = 16 * 1024;
const UNREAL_PAK_MAGIC: u32 = 0x5A6F12E1;
const UNREAL_PAK_COMMON_FOOTER_BYTES: usize = 44;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum FormatInspection {
    UnityFs(UnityFsHeader),
    GodotPck(GodotPckHeader),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnityFsHeader {
    pub format_version: u32,
    pub player_version: String,
    pub engine_version: String,
    pub declared_size: u64,
    pub actual_size: u64,
    pub compressed_blocks_info_size: u32,
    pub uncompressed_blocks_info_size: u32,
    pub flags: u32,
    pub block_info_offset: u64,
    pub aligned_header_end: u64,
    pub block_info_at_end: bool,
    pub data_hash: Option<String>,
    pub blocks: Vec<UnityFsBlock>,
    pub nodes: Vec<UnityFsNode>,
    pub metadata_decoded: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnityFsBlock {
    pub uncompressed_size: u32,
    pub compressed_size: u32,
    pub flags: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnityFsNode {
    pub offset: u64,
    pub size: u64,
    pub flags: u32,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GodotPckHeader {
    pub pack_format_version: u32,
    pub engine_version: String,
    pub flags: Option<u32>,
    pub file_base: Option<u64>,
    pub directory_offset: Option<u64>,
    pub directory_encrypted: bool,
    pub entries: Vec<GodotPckEntry>,
    pub actual_size: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GodotPckEntry {
    pub path: String,
    pub relative_offset: u64,
    pub absolute_offset: Option<u64>,
    pub size: u64,
    pub md5: String,
    pub flags: u32,
    pub encrypted: bool,
    pub removal: bool,
}

/// One serialized compressed block in a classic Unreal PAK entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealPakCompressionBlock {
    /// Serialized start offset. Relative to the entry offset from PAK version 5 onward.
    pub start: u64,
    /// Serialized end offset. Relative to the entry offset from PAK version 5 onward.
    pub end: u64,
    /// Absolute start after applying the version-specific offset convention.
    pub absolute_start: u64,
    /// Absolute end after applying the version-specific offset convention.
    pub absolute_end: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealPakEntry {
    pub path: String,
    /// Offset to the per-file FPakEntry header, not directly to the payload.
    pub offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub compression_method_index: u32,
    /// Resolved codec name; None for uncompressed or an unknown legacy method.
    pub compression_method: Option<String>,
    /// Serialized width of the compression slot index (1 byte for v8A, otherwise 4).
    pub compression_index_width: u8,
    pub timestamp: Option<i64>,
    pub sha1: String,
    pub compression_blocks: Vec<UnrealPakCompressionBlock>,
    pub encrypted: bool,
    pub deleted: bool,
    pub compression_block_size: Option<u32>,
    /// Absolute start of the payload after the duplicated per-file header.
    pub payload_offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealPakIndex {
    pub version: u32,
    pub mount_point: String,
    pub entry_count: u32,
    pub entries: Vec<UnrealPakEntry>,
    pub encrypted_entry_count: u32,
    pub deleted_entry_count: u32,
    pub total_uncompressed_size: u64,
    pub index_sha1: String,
    pub index_sha1_verified: bool,
    pub trailing_bytes: u64,
    pub warnings: Vec<String>,
}

/// Validated common fields of an Unreal Engine PAK footer.
/// Version-specific fields not yet interpreted by the selected parser remain opaque.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealPakFooter {
    pub version: u32,
    /// Start of the complete serialized footer, including fields preceding the magic.
    pub footer_offset: u64,
    /// Number of version-specific bytes serialized before the common magic/header.
    pub version_prefix_size: u32,
    pub index_offset: u64,
    pub index_size: u64,
    pub index_sha1: String,
    pub common_prefix_size: u32,
    pub bytes_after_common_prefix: u64,
    pub index_range_valid: bool,
    /// None for versions predating the index-encryption flag.
    pub index_encrypted: Option<bool>,
    /// Serialized Unreal GUID bytes in on-disk order, hex encoded.
    pub encryption_key_guid: Option<String>,
    /// Fixed-width compression method names from v8+ footers (empty slots retained).
    pub compression_methods: Vec<String>,
    /// Present only in the v9 footer.
    pub frozen_index: Option<bool>,
    /// v8A uses a one-byte method index; v8B and v9 use four bytes.
    pub compression_index_width: Option<u8>,
}

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("cannot read {path}: {source}")]
    Io { path: PathBuf, #[source] source: io::Error },
    #[error("unsupported or unrecognized container signature")]
    UnknownFormat,
    #[error("unsupported {format} version {version}")]
    UnsupportedVersion { format: &'static str, version: u32 },
    #[error("invalid {format} header: {reason}")]
    InvalidHeader { format: &'static str, reason: String },
}

fn io_error(path: &Path, source: io::Error) -> FormatError {
    FormatError::Io { path: path.to_path_buf(), source }
}

fn read_u32_be(file: &mut File, path: &Path) -> Result<u32, FormatError> {
    let mut bytes = [0; 4];
    file.read_exact(&mut bytes).map_err(|e| io_error(path, e))?;
    Ok(u32::from_be_bytes(bytes))
}

fn read_u64_be(file: &mut File, path: &Path) -> Result<u64, FormatError> {
    let mut bytes = [0; 8];
    file.read_exact(&mut bytes).map_err(|e| io_error(path, e))?;
    Ok(u64::from_be_bytes(bytes))
}

fn read_u32_le(file: &mut File, path: &Path) -> Result<u32, FormatError> {
    let mut bytes = [0; 4];
    file.read_exact(&mut bytes).map_err(|e| io_error(path, e))?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(file: &mut File, path: &Path) -> Result<u64, FormatError> {
    let mut bytes = [0; 8];
    file.read_exact(&mut bytes).map_err(|e| io_error(path, e))?;
    Ok(u64::from_le_bytes(bytes))
}

fn read_cstring(file: &mut File, path: &Path, format: &'static str) -> Result<String, FormatError> {
    let mut bytes = Vec::new();
    for _ in 0..MAX_STRING_BYTES {
        let mut byte = [0];
        file.read_exact(&mut byte).map_err(|e| io_error(path, e))?;
        if byte[0] == 0 {
            return String::from_utf8(bytes).map_err(|_| FormatError::InvalidHeader {
                format,
                reason: "header string is not valid UTF-8".into(),
            });
        }
        bytes.push(byte[0]);
    }
    Err(FormatError::InvalidHeader {
        format,
        reason: format!("NUL-terminated string exceeds {MAX_STRING_BYTES} bytes"),
    })
}

struct TableReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> TableReader<'a> {
    fn new(bytes: &'a [u8]) -> Self { Self { bytes, position: 0 } }

    fn take(&mut self, length: usize) -> Result<&'a [u8], FormatError> {
        let end = self.position.checked_add(length).ok_or_else(|| FormatError::InvalidHeader {
            format: "UnityFS", reason: "metadata cursor overflow".into(),
        })?;
        let slice = self.bytes.get(self.position..end).ok_or_else(|| FormatError::InvalidHeader {
            format: "UnityFS", reason: "truncated block metadata".into(),
        })?;
        self.position = end;
        Ok(slice)
    }

    fn u16_be(&mut self) -> Result<u16, FormatError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("fixed slice length")))
    }

    fn u32_be(&mut self) -> Result<u32, FormatError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("fixed slice length")))
    }

    fn u64_be(&mut self) -> Result<u64, FormatError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("fixed slice length")))
    }

    fn cstring(&mut self, max_length: usize) -> Result<String, FormatError> {
        let remaining = &self.bytes[self.position..];
        let length = remaining.iter().take(max_length + 1).position(|byte| *byte == 0)
            .ok_or_else(|| FormatError::InvalidHeader {
                format: "UnityFS", reason: "unterminated or oversized node path".into(),
            })?;
        if length == 0 || length > max_length {
            return Err(FormatError::InvalidHeader {
                format: "UnityFS", reason: "empty or oversized node path".into(),
            });
        }
        let bytes = self.take(length)?;
        self.take(1)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| FormatError::InvalidHeader {
            format: "UnityFS", reason: "node path is not valid UTF-8".into(),
        })
    }
}

fn parse_unityfs_block_info(bytes: &[u8]) -> Result<(String, Vec<UnityFsBlock>, Vec<UnityFsNode>), FormatError> {
    const MAX_BLOCKS: u32 = 1_000_000;
    const MAX_NODES: u32 = 1_000_000;
    const MAX_NODE_PATH_BYTES: usize = 16 * 1024;

    let mut reader = TableReader::new(bytes);
    let mut hash = String::with_capacity(32);
    for byte in reader.take(16)? {
        use std::fmt::Write as _;
        let _ = write!(hash, "{byte:02x}");
    }

    let block_count = reader.u32_be()?;
    if block_count > MAX_BLOCKS {
        return Err(FormatError::InvalidHeader {
            format: "UnityFS", reason: format!("block count {block_count} exceeds safety limit {MAX_BLOCKS}"),
        });
    }
    let mut blocks = Vec::new();
    blocks.try_reserve(block_count as usize).map_err(|_| FormatError::InvalidHeader {
        format: "UnityFS", reason: "unable to reserve block table storage".into(),
    })?;
    let mut total_uncompressed_size = 0_u64;
    for _ in 0..block_count {
        let uncompressed_size = reader.u32_be()?;
        let compressed_size = reader.u32_be()?;
        let flags = reader.u16_be()?;
        total_uncompressed_size = total_uncompressed_size.checked_add(u64::from(uncompressed_size))
            .ok_or_else(|| FormatError::InvalidHeader {
                format: "UnityFS", reason: "total uncompressed block size overflow".into(),
            })?;
        blocks.push(UnityFsBlock { uncompressed_size, compressed_size, flags });
    }

    let node_count = reader.u32_be()?;
    if node_count > MAX_NODES {
        return Err(FormatError::InvalidHeader {
            format: "UnityFS", reason: format!("node count {node_count} exceeds safety limit {MAX_NODES}"),
        });
    }
    let mut nodes = Vec::new();
    nodes.try_reserve(node_count as usize).map_err(|_| FormatError::InvalidHeader {
        format: "UnityFS", reason: "unable to reserve node table storage".into(),
    })?;
    for _ in 0..node_count {
        let offset = reader.u64_be()?;
        let size = reader.u64_be()?;
        let flags = reader.u32_be()?;
        let path = reader.cstring(MAX_NODE_PATH_BYTES)?;
        let end = offset.checked_add(size).ok_or_else(|| FormatError::InvalidHeader {
            format: "UnityFS", reason: "node offset/size overflow".into(),
        })?;
        if end > total_uncompressed_size {
            return Err(FormatError::InvalidHeader {
                format: "UnityFS", reason: format!("node {path:?} extends beyond uncompressed block data"),
            });
        }
        nodes.push(UnityFsNode { offset, size, flags, path });
    }

    Ok((hash, blocks, nodes))
}

fn unity_version_component(value: &str) -> Option<u32> {
    let digits = value.chars().take_while(|character| character.is_ascii_digit()).collect::<String>();
    if digits.is_empty() { None } else { digits.parse().ok() }
}

fn unity_engine_version_requires_alignment(version: &str) -> bool {
    let mut components = version.split('.');
    let Some(major) = components.next().and_then(unity_version_component) else { return false };
    let Some(minor) = components.next().and_then(unity_version_component) else { return false };
    let Some(patch) = components.next().and_then(unity_version_component) else { return false };
    (major, minor, patch) >= (2019, 4, 15)
}

fn unity_engine_uses_0x200_padding(version: &str) -> Option<bool> {
    let mut components = version.split('.');
    let major = components.next().and_then(unity_version_component)?;
    let minor = components.next().and_then(unity_version_component)?;
    let patch = components.next().and_then(unity_version_component)?;
    Some(match major {
        0..=2019 => true,
        2020 => minor < 3 || (minor == 3 && patch < 34),
        2021 => minor < 3 || (minor == 3 && patch < 2),
        2022 => minor < 1 || (minor == 1 && patch < 1),
        _ => false,
    })
}

fn inspect_unity_fs(path: &Path, mut file: File, actual_size: u64) -> Result<FormatInspection, FormatError> {
    let signature = read_cstring(&mut file, path, "UnityFS")?;
    if signature != "UnityFS" {
        return Err(FormatError::UnknownFormat);
    }

    let format_version = read_u32_be(&mut file, path)?;
    if !(6..=8).contains(&format_version) {
        return Err(FormatError::UnsupportedVersion { format: "UnityFS", version: format_version });
    }

    let player_version = read_cstring(&mut file, path, "UnityFS")?;
    let engine_version = read_cstring(&mut file, path, "UnityFS")?;
    let declared_size = read_u64_be(&mut file, path)?;
    let compressed_blocks_info_size = read_u32_be(&mut file, path)?;
    let uncompressed_blocks_info_size = read_u32_be(&mut file, path)?;
    let flags = read_u32_be(&mut file, path)?;

    let raw_header_end = file.stream_position().map_err(|e| io_error(path, e))?;
    let aligned_header_end = if format_version >= 7 || unity_engine_version_requires_alignment(&engine_version) {
        raw_header_end.checked_add(15).ok_or_else(|| FormatError::InvalidHeader {
            format: "UnityFS", reason: "header alignment overflow".into(),
        })? & !15
    } else {
        raw_header_end
    };
    if aligned_header_end > actual_size || aligned_header_end > MAX_HEADER_BYTES {
        return Err(FormatError::InvalidHeader {
            format: "UnityFS",
            reason: "aligned header extends beyond the file or safety bound".into(),
        });
    }

    let block_info_at_end = flags & 0x80 != 0;
    let compressed_len = u64::from(compressed_blocks_info_size);
    let block_info_offset = if block_info_at_end {
        actual_size.checked_sub(compressed_len).ok_or_else(|| FormatError::InvalidHeader {
            format: "UnityFS", reason: "end-positioned block table exceeds file size".into(),
        })?
    } else {
        aligned_header_end
    };
    let block_info_end = block_info_offset.checked_add(compressed_len).ok_or_else(|| {
        FormatError::InvalidHeader { format: "UnityFS", reason: "block table offset overflow".into() }
    })?;
    if block_info_offset < aligned_header_end || block_info_end > actual_size {
        return Err(FormatError::InvalidHeader {
            format: "UnityFS", reason: "block table overlaps the header or extends beyond end of file".into(),
        });
    }

    const MAX_UNITYFS_INFO_BYTES: u32 = 64 * 1024 * 1024;
    if compressed_blocks_info_size > MAX_UNITYFS_INFO_BYTES
        || uncompressed_blocks_info_size > MAX_UNITYFS_INFO_BYTES {
        return Err(FormatError::InvalidHeader {
            format: "UnityFS", reason: "block metadata exceeds the 64 MiB inspection limit".into(),
        });
    }

    let mut warnings = Vec::new();
    if declared_size != actual_size {
        warnings.push(format!("declared bundle size ({declared_size}) differs from actual size ({actual_size})"));
    }
    let compression = flags & 0x3f;
    if compression > 4 {
        warnings.push(format!("unknown block-table compression mode {compression}"));
    }
    let legacy_padding_flag = flags & 0x200 != 0 && unity_engine_uses_0x200_padding(&engine_version) == Some(true);
    let ambiguous_or_encrypted = (flags & 0x200 != 0 && !legacy_padding_flag) || flags & 0x400 != 0 || flags & 0x1000 != 0;
    if ambiguous_or_encrypted {
        warnings.push("header advertises encryption or ambiguous padding flags; block metadata was not decoded".into());
    }

    let mut data_hash = None;
    let mut blocks = Vec::new();
    let mut nodes = Vec::new();
    let mut metadata_decoded = false;

    if !ambiguous_or_encrypted && matches!(compression, 0 | 2 | 3) {
        let mut compressed_info = vec![0_u8; compressed_blocks_info_size as usize];
        file.seek(SeekFrom::Start(block_info_offset)).map_err(|e| io_error(path, e))?;
        file.read_exact(&mut compressed_info).map_err(|e| io_error(path, e))?;

        let decoded_info = match compression {
            0 => {
                if compressed_blocks_info_size != uncompressed_blocks_info_size {
                    return Err(FormatError::InvalidHeader {
                        format: "UnityFS",
                        reason: "uncompressed block metadata has inconsistent compressed/uncompressed sizes".into(),
                    });
                }
                compressed_info
            }
            2 | 3 => {
                let mut output = vec![0_u8; uncompressed_blocks_info_size as usize];
                let written = lz4_flex::block::decompress_into(&compressed_info, &mut output)
                    .map_err(|error| FormatError::InvalidHeader {
                        format: "UnityFS", reason: format!("invalid LZ4 block metadata: {error}"),
                    })?;
                if written != output.len() {
                    return Err(FormatError::InvalidHeader {
                        format: "UnityFS", reason: "LZ4 metadata output size does not match header".into(),
                    });
                }
                output
            }
            _ => unreachable!("compression mode filtered above"),
        };
        let (hash, parsed_blocks, parsed_nodes) = parse_unityfs_block_info(&decoded_info)?;
        data_hash = Some(hash);
        blocks = parsed_blocks;
        nodes = parsed_nodes;
        metadata_decoded = true;
    } else if !ambiguous_or_encrypted && compression == 1 {
        warnings.push("LZMA-compressed UnityFS block metadata is recognized but not decoded yet".into());
    } else if !ambiguous_or_encrypted && compression == 4 {
        warnings.push("LZHAM-compressed UnityFS block metadata is recognized but not decoded yet".into());
    }

    Ok(FormatInspection::UnityFs(UnityFsHeader {
        format_version,
        player_version,
        engine_version,
        declared_size,
        actual_size,
        compressed_blocks_info_size,
        uncompressed_blocks_info_size,
        flags,
        block_info_offset,
        aligned_header_end,
        block_info_at_end,
        data_hash,
        blocks,
        nodes,
        metadata_decoded,
        warnings,
    }))
}

fn inspect_godot_pck(path: &Path, mut file: File, actual_size: u64) -> Result<FormatInspection, FormatError> {
    let mut magic = [0; 4];
    file.read_exact(&mut magic).map_err(|e| io_error(path, e))?;
    if &magic != b"GDPC" {
        return Err(FormatError::UnknownFormat);
    }

    let pack_format_version = read_u32_le(&mut file, path)?;
    if pack_format_version > 4 {
        return Err(FormatError::UnsupportedVersion { format: "Godot PCK", version: pack_format_version });
    }
    let major = read_u32_le(&mut file, path)?;
    let minor = read_u32_le(&mut file, path)?;
    let patch = read_u32_le(&mut file, path)?;

    let (flags, file_base, directory_offset) = if pack_format_version >= 2 {
        let flags = read_u32_le(&mut file, path)?;
        let file_base = read_u64_le(&mut file, path)?;
        let directory_offset = if pack_format_version >= 3 {
            Some(read_u64_le(&mut file, path)?)
        } else {
            None
        };
        (Some(flags), Some(file_base), directory_offset)
    } else {
        (None, None, None)
    };

    let directory_encrypted = flags.is_some_and(|value| value & 1 != 0);
    let sparse_bundle = flags.is_some_and(|value| value & 4 != 0);
    let mut warnings = Vec::new();
    let mut entries = Vec::new();

    let directory_position = if let Some(offset) = directory_offset {
        let minimum_directory_offset = file.stream_position().map_err(|e| io_error(path, e))?
            .checked_add(64).ok_or_else(|| FormatError::InvalidHeader {
                format: "Godot PCK", reason: "minimum directory offset overflow".into(),
            })?;
        if offset < minimum_directory_offset || offset >= actual_size {
            return Err(FormatError::InvalidHeader {
                format: "Godot PCK",
                reason: "directory offset overlaps the header or points beyond the file".into(),
            });
        }
        offset
    } else if pack_format_version == 2 {
        file.stream_position().map_err(|e| io_error(path, e))?
            .checked_add(64).ok_or_else(|| FormatError::InvalidHeader {
                format: "Godot PCK", reason: "directory position overflow".into(),
            })?
    } else {
        0
    };

    if directory_encrypted {
        warnings.push("PCK directory is marked encrypted; inspection does not attempt decryption".into());
    } else if pack_format_version >= 2 {
        if directory_position >= actual_size {
            return Err(FormatError::InvalidHeader {
                format: "Godot PCK",
                reason: "directory begins beyond the end of the file".into(),
            });
        }
        file.seek(SeekFrom::Start(directory_position)).map_err(|e| io_error(path, e))?;
        let file_count = read_u32_le(&mut file, path)?;
        if file_count > MAX_PCK_ENTRIES {
            return Err(FormatError::InvalidHeader {
                format: "Godot PCK",
                reason: format!("directory entry count {file_count} exceeds safety limit {MAX_PCK_ENTRIES}"),
            });
        }
        entries.try_reserve(file_count as usize).map_err(|_| FormatError::InvalidHeader {
            format: "Godot PCK", reason: "unable to reserve bounded directory storage".into(),
        })?;
        let mut directory_bytes = 4_u64;
        let payload_limit = if pack_format_version >= 3 { directory_position } else { actual_size };

        for index in 0..file_count {
            let path_len = read_u32_le(&mut file, path)?;
            if path_len == 0 || path_len > MAX_PCK_PATH_BYTES {
                return Err(FormatError::InvalidHeader {
                    format: "Godot PCK",
                    reason: format!("entry {index} has invalid path length {path_len}"),
                });
            }
            directory_bytes = directory_bytes.saturating_add(u64::from(path_len) + 40);
            if directory_bytes > MAX_PCK_DIRECTORY_BYTES {
                return Err(FormatError::InvalidHeader {
                    format: "Godot PCK",
                    reason: "directory exceeds the 64 MiB inspection budget".into(),
                });
            }
            let remaining = actual_size.saturating_sub(file.stream_position().map_err(|e| io_error(path, e))?);
            if u64::from(path_len).saturating_add(36) > remaining {
                return Err(FormatError::InvalidHeader {
                    format: "Godot PCK",
                    reason: format!("entry {index} extends beyond the directory bounds"),
                });
            }
            let mut path_bytes = vec![0; path_len as usize];
            file.read_exact(&mut path_bytes).map_err(|e| io_error(path, e))?;
            while path_bytes.last() == Some(&0) { path_bytes.pop(); }
            let entry_path = String::from_utf8(path_bytes).map_err(|_| FormatError::InvalidHeader {
                format: "Godot PCK",
                reason: format!("entry {index} path is not valid UTF-8"),
            })?;
            if entry_path.is_empty() {
                return Err(FormatError::InvalidHeader {
                    format: "Godot PCK", reason: format!("entry {index} has an empty path"),
                });
            }

            let relative_offset = read_u64_le(&mut file, path)?;
            let size = read_u64_le(&mut file, path)?;
            let mut md5_bytes = [0; 16];
            file.read_exact(&mut md5_bytes).map_err(|e| io_error(path, e))?;
            let entry_flags = read_u32_le(&mut file, path)?;
            let encrypted = entry_flags & 1 != 0;
            let removal = entry_flags & 2 != 0;
            let absolute_offset = file_base.and_then(|base| base.checked_add(relative_offset));

            if !removal && !sparse_bundle {
                let Some(start) = absolute_offset else {
                    return Err(FormatError::InvalidHeader {
                        format: "Godot PCK",
                        reason: format!("entry {index} file offset overflow"),
                    });
                };
                let end = start.checked_add(size).ok_or_else(|| FormatError::InvalidHeader {
                    format: "Godot PCK",
                    reason: format!("entry {index} file range overflow"),
                })?;
                if end > payload_limit {
                    return Err(FormatError::InvalidHeader {
                        format: "Godot PCK",
                        reason: format!("entry {index} file range extends beyond the pack"),
                    });
                }
            }

            if entry_path.starts_with('/') || entry_path.starts_with('\\')
                || entry_path.contains(":/") || entry_path.contains(":\\")
                || entry_path.split(|character| character == '/' || character == '\\').any(|part| part == "..") {
                warnings.push(format!("entry {index} contains a path that requires traversal checks before extraction"));
            }
            if encrypted {
                warnings.push(format!("entry {index} is individually encrypted; no decryption is attempted"));
            }
            let mut md5 = String::with_capacity(32);
            for byte in md5_bytes {
                use std::fmt::Write as _;
                let _ = write!(md5, "{byte:02x}");
            }
            entries.push(GodotPckEntry {
                path: entry_path,
                relative_offset,
                absolute_offset,
                size,
                md5,
                flags: entry_flags,
                encrypted,
                removal,
            });
        }
    }

    if directory_encrypted && pack_format_version == 4 && sparse_bundle {
        warnings.push("PCK v4 sparse encrypted packs may include a directory salt; no decryption is attempted".into());
    }
    if pack_format_version < 2 {
        warnings.push("legacy PCK header recognized; directory parsing is not implemented for versions 0 and 1".into());
    }
    if sparse_bundle {
        warnings.push("sparse bundle entries may refer to external files and are not range-checked against this pack".into());
    }

    Ok(FormatInspection::GodotPck(GodotPckHeader {
        pack_format_version,
        engine_version: format!("{major}.{minor}.{patch}"),
        flags,
        file_base,
        directory_offset,
        directory_encrypted,
        entries,
        actual_size,
        warnings,
    }))
}


#[derive(Debug, Clone, Copy)]
pub struct ExtractionOptions {
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
}

impl Default for ExtractionOptions {
    fn default() -> Self {
        Self { max_files: 250_000, max_file_bytes: 2 * 1024 * 1024 * 1024, max_total_bytes: 8 * 1024 * 1024 * 1024 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtractionReport {
    pub files_extracted: usize,
    pub bytes_extracted: u64,
    pub output_directory: PathBuf,
}

fn safe_godot_relative_path(raw: &str) -> Result<PathBuf, FormatError> {
    let relative = raw.strip_prefix("res://").unwrap_or(raw);
    if relative.is_empty() || relative.starts_with('/') || relative.contains('\\')
        || relative.contains(':') || relative.contains('\0') {
        return Err(FormatError::InvalidHeader { format: "Godot PCK", reason: format!("unsafe extraction path {raw:?}") });
    }
    let mut output = PathBuf::new();
    for component in relative.split('/') {
        if component.is_empty() || component == "." || component == ".."
            || component.ends_with('.') || component.ends_with(' ') {
            return Err(FormatError::InvalidHeader { format: "Godot PCK", reason: format!("unsafe extraction path {raw:?}") });
        }
        let stem = component.split('.').next().unwrap_or("").to_ascii_uppercase();
        if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9" | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9") {
            return Err(FormatError::InvalidHeader { format: "Godot PCK", reason: format!("Windows-reserved extraction path {raw:?}") });
        }
        output.push(component);
    }
    Ok(output)
}

/// Extract a non-encrypted, non-sparse Godot PCK into a new staging directory.
/// The destination must not exist. Files are streamed, size-limited and MD5-verified.
pub fn extract_godot_pck(
    pack_path: impl AsRef<Path>,
    output_directory: impl AsRef<Path>,
    options: &ExtractionOptions,
) -> Result<ExtractionReport, FormatError> {
    use md5::{Digest, Md5};
    use std::{collections::HashSet, fs::{self, OpenOptions}, io::Write};

    let pack_path = pack_path.as_ref();
    let output_directory = output_directory.as_ref();
    let inspection = inspect_container(pack_path)?;
    let FormatInspection::GodotPck(header) = inspection else { return Err(FormatError::UnknownFormat) };
    if header.pack_format_version < 2 {
        return Err(FormatError::UnsupportedVersion { format: "Godot PCK extraction", version: header.pack_format_version });
    }
    if header.directory_encrypted {
        return Err(FormatError::InvalidHeader { format: "Godot PCK", reason: "encrypted directories cannot be extracted".into() });
    }
    if header.flags.is_some_and(|flags| flags & 4 != 0) {
        return Err(FormatError::InvalidHeader { format: "Godot PCK", reason: "sparse bundles require external data and are not supported by this extractor".into() });
    }
    if header.entries.len() > options.max_files {
        return Err(FormatError::InvalidHeader { format: "Godot PCK", reason: "entry count exceeds extraction limit".into() });
    }

    let mut seen = HashSet::with_capacity(header.entries.len());
    let mut planned = Vec::with_capacity(header.entries.len());
    let mut total = 0_u64;
    for entry in &header.entries {
        if entry.encrypted || entry.removal {
            return Err(FormatError::InvalidHeader { format: "Godot PCK", reason: format!("entry {:?} is encrypted or a removal marker", entry.path) });
        }
        if entry.size > options.max_file_bytes {
            return Err(FormatError::InvalidHeader { format: "Godot PCK", reason: format!("entry {:?} exceeds the per-file extraction limit", entry.path) });
        }
        total = total.checked_add(entry.size).ok_or_else(|| FormatError::InvalidHeader { format: "Godot PCK", reason: "total extraction size overflow".into() })?;
        if total > options.max_total_bytes {
            return Err(FormatError::InvalidHeader { format: "Godot PCK", reason: "total extraction size exceeds configured limit".into() });
        }
        let relative = safe_godot_relative_path(&entry.path)?;
        let collision_key = relative.to_string_lossy().to_lowercase();
        if !seen.insert(collision_key) {
            return Err(FormatError::InvalidHeader { format: "Godot PCK", reason: format!("duplicate or case-colliding path {:?}", entry.path) });
        }
        let offset = entry.absolute_offset.ok_or_else(|| FormatError::InvalidHeader { format: "Godot PCK", reason: format!("entry {:?} has no valid data offset", entry.path) })?;
        let end = offset.checked_add(entry.size).ok_or_else(|| FormatError::InvalidHeader { format: "Godot PCK", reason: "entry range overflow".into() })?;
        if end > header.actual_size {
            return Err(FormatError::InvalidHeader { format: "Godot PCK", reason: format!("entry {:?} exceeds pack bounds", entry.path) });
        }
        planned.push((relative, offset, entry.size, entry.md5.clone(), entry.path.clone()));
    }

    fs::create_dir(output_directory).map_err(|error| io_error(output_directory, error))?;
    let result = (|| {
        let mut source = File::open(pack_path).map_err(|error| io_error(pack_path, error))?;
        let mut bytes_extracted = 0_u64;
        for (relative, offset, size, expected_md5, original_path) in &planned {
            let destination = output_directory.join(relative);
            let parent = destination.parent().ok_or_else(|| FormatError::InvalidHeader { format: "Godot PCK", reason: "invalid output parent".into() })?;
            fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
            let mut output = OpenOptions::new().write(true).create_new(true).open(&destination)
                .map_err(|error| io_error(&destination, error))?;
            source.seek(SeekFrom::Start(*offset)).map_err(|error| io_error(pack_path, error))?;
            let mut remaining = *size;
            let mut hasher = Md5::new();
            let mut buffer = [0_u8; 64 * 1024];
            while remaining > 0 {
                let wanted = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
                source.read_exact(&mut buffer[..wanted]).map_err(|error| io_error(pack_path, error))?;
                output.write_all(&buffer[..wanted]).map_err(|error| io_error(&destination, error))?;
                hasher.update(&buffer[..wanted]);
                remaining -= wanted as u64;
            }
            output.flush().map_err(|error| io_error(&destination, error))?;
            let actual_md5 = hasher.finalize().iter().map(|byte| format!("{byte:02x}")).collect::<String>();
            if !expected_md5.eq_ignore_ascii_case(&actual_md5) {
                return Err(FormatError::InvalidHeader { format: "Godot PCK", reason: format!("MD5 mismatch for entry {original_path:?}") });
            }
            bytes_extracted = bytes_extracted.checked_add(*size).ok_or_else(|| FormatError::InvalidHeader { format: "Godot PCK", reason: "extracted byte count overflow".into() })?;
        }
        Ok(ExtractionReport { files_extracted: planned.len(), bytes_extracted, output_directory: output_directory.to_path_buf() })
    })();

    if result.is_err() {
        let _ = fs::remove_dir_all(output_directory);
    }
    result
}




fn decode_unityfs_lzma_block(compressed: &[u8], uncompressed_size: usize) -> Result<Vec<u8>, FormatError> {
    use lzma_rust2::LzmaReader;
    use std::io::Cursor;

    const MAX_LZMA_DICTIONARY_BYTES: u32 = 128 * 1024 * 1024;
    if compressed.len() < 5 {
        return Err(FormatError::InvalidHeader { format: "UnityFS", reason: "LZMA block is shorter than its five-byte properties header".into() });
    }
    let properties = compressed[0];
    if properties >= 225 {
        return Err(FormatError::InvalidHeader { format: "UnityFS", reason: "LZMA properties byte is outside the valid range".into() });
    }
    let dictionary_size = u32::from_le_bytes(compressed[1..5].try_into().expect("fixed LZMA header length")).max(4096);
    if dictionary_size > MAX_LZMA_DICTIONARY_BYTES {
        return Err(FormatError::InvalidHeader { format: "UnityFS", reason: "LZMA dictionary exceeds the 128 MiB safety limit".into() });
    }
    let mut reader = LzmaReader::new_with_props(
        Cursor::new(&compressed[5..]),
        uncompressed_size as u64,
        properties,
        dictionary_size,
        None,
    ).map_err(|error| FormatError::InvalidHeader {
        format: "UnityFS", reason: format!("invalid LZMA block properties: {error}"),
    })?;
    reader.set_relaxed_end_condition(false);
    let mut output = Vec::new();
    output.try_reserve_exact(uncompressed_size).map_err(|_| FormatError::InvalidHeader {
        format: "UnityFS", reason: "unable to reserve LZMA output buffer".into(),
    })?;
    reader.read_to_end(&mut output).map_err(|error| FormatError::InvalidHeader {
        format: "UnityFS", reason: format!("invalid LZMA block stream: {error}"),
    })?;
    if output.len() != uncompressed_size {
        return Err(FormatError::InvalidHeader {
            format: "UnityFS", reason: format!("LZMA block produced {} bytes, expected {uncompressed_size}", output.len()),
        });
    }
    let (source, buffered) = reader.into_parts();
    if !buffered.is_empty() || source.position() as usize != compressed[5..].len() {
        return Err(FormatError::InvalidHeader {
            format: "UnityFS", reason: "LZMA block contains trailing bytes after the compressed stream".into(),
        });
    }
    Ok(output)
}

fn safe_unityfs_relative_path(raw: &str) -> Result<PathBuf, FormatError> {
    if raw.is_empty() || raw.starts_with('/') || raw.starts_with('\\')
        || raw.contains('\\') || raw.contains(':') || raw.contains('\0') {
        return Err(FormatError::InvalidHeader { format: "UnityFS", reason: format!("unsafe extraction path {raw:?}") });
    }
    let mut output = PathBuf::new();
    for component in raw.split('/') {
        if component.is_empty() || component == "." || component == ".."
            || component.ends_with('.') || component.ends_with(' ') {
            return Err(FormatError::InvalidHeader { format: "UnityFS", reason: format!("unsafe extraction path {raw:?}") });
        }
        let stem = component.split('.').next().unwrap_or("").to_ascii_uppercase();
        if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9" | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9") {
            return Err(FormatError::InvalidHeader { format: "UnityFS", reason: format!("Windows-reserved extraction path {raw:?}") });
        }
        output.push(component);
    }
    if output.components().next().is_some_and(|component| component.as_os_str() == ".reconstruction-blocks") {
        return Err(FormatError::InvalidHeader { format: "UnityFS", reason: "node path collides with internal staging directory".into() });
    }
    Ok(output)
}

/// Extracts UnityFS nodes from raw, LZMA, LZ4 and LZ4HC blocks into a new staging directory.
/// LZHAM, encrypted bundles and unknown block compression modes are rejected.
pub fn extract_unityfs(
    bundle_path: impl AsRef<Path>,
    output_directory: impl AsRef<Path>,
    options: &ExtractionOptions,
) -> Result<ExtractionReport, FormatError> {
    use std::{collections::HashSet, fs::{self, OpenOptions}, io::Write};

    const MAX_BLOCK_BYTES: u64 = 256 * 1024 * 1024;
    let bundle_path = bundle_path.as_ref();
    let output_directory = output_directory.as_ref();
    let inspection = inspect_container(bundle_path)?;
    let FormatInspection::UnityFs(header) = inspection else { return Err(FormatError::UnknownFormat) };
    if !header.metadata_decoded {
        return Err(FormatError::InvalidHeader { format: "UnityFS", reason: "block metadata is unavailable or protected".into() });
    }
    if (header.flags & 0x200 != 0 && unity_engine_uses_0x200_padding(&header.engine_version) != Some(true)) || header.flags & 0x400 != 0 || header.flags & 0x1000 != 0 {
        return Err(FormatError::InvalidHeader { format: "UnityFS", reason: "padding/encryption-related flags prevent safe extraction".into() });
    }
    if header.nodes.len() > options.max_files {
        return Err(FormatError::InvalidHeader { format: "UnityFS", reason: "node count exceeds extraction limit".into() });
    }

    let mut planned_nodes = Vec::with_capacity(header.nodes.len());
    let mut seen = HashSet::with_capacity(header.nodes.len());
    let mut total_node_bytes = 0_u64;
    for node in &header.nodes {
        let relative = safe_unityfs_relative_path(&node.path)?;
        let key = relative.to_string_lossy().to_lowercase();
        if !seen.insert(key) {
            return Err(FormatError::InvalidHeader { format: "UnityFS", reason: format!("duplicate or case-colliding node path {:?}", node.path) });
        }
        if node.size > options.max_file_bytes {
            return Err(FormatError::InvalidHeader { format: "UnityFS", reason: format!("node {:?} exceeds the per-file extraction limit", node.path) });
        }
        total_node_bytes = total_node_bytes.checked_add(node.size).ok_or_else(|| FormatError::InvalidHeader {
            format: "UnityFS", reason: "total node size overflow".into(),
        })?;
        if total_node_bytes > options.max_total_bytes {
            return Err(FormatError::InvalidHeader { format: "UnityFS", reason: "total extracted size exceeds configured limit".into() });
        }
        planned_nodes.push((relative, node.offset, node.size, node.path.clone()));
    }

    let mut block_uncompressed_starts = Vec::with_capacity(header.blocks.len());
    let mut total_uncompressed = 0_u64;
    let mut total_compressed = 0_u64;
    for block in &header.blocks {
        if u64::from(block.uncompressed_size) > MAX_BLOCK_BYTES || u64::from(block.compressed_size) > MAX_BLOCK_BYTES {
            return Err(FormatError::InvalidHeader { format: "UnityFS", reason: "block exceeds the 256 MiB per-block safety limit".into() });
        }
        let mode = block.flags & 0x3f;
        if !matches!(mode, 0 | 1 | 2 | 3) {
            let name = match mode { 4 => "LZHAM", _ => "unknown" };
            return Err(FormatError::InvalidHeader { format: "UnityFS", reason: format!("{name} block compression is not supported by this extractor") });
        }
        if mode == 0 && block.compressed_size != block.uncompressed_size {
            return Err(FormatError::InvalidHeader { format: "UnityFS", reason: "raw block has inconsistent compressed and uncompressed sizes".into() });
        }
        block_uncompressed_starts.push(total_uncompressed);
        total_uncompressed = total_uncompressed.checked_add(u64::from(block.uncompressed_size)).ok_or_else(|| FormatError::InvalidHeader {
            format: "UnityFS", reason: "total uncompressed block size overflow".into(),
        })?;
        total_compressed = total_compressed.checked_add(u64::from(block.compressed_size)).ok_or_else(|| FormatError::InvalidHeader {
            format: "UnityFS", reason: "total compressed block size overflow".into(),
        })?;
    }
    if total_uncompressed > options.max_total_bytes {
        return Err(FormatError::InvalidHeader { format: "UnityFS", reason: "uncompressed bundle exceeds configured extraction limit".into() });
    }
    if planned_nodes.iter().any(|(_, offset, size, _)| offset.checked_add(*size).is_none_or(|end| end > total_uncompressed)) {
        return Err(FormatError::InvalidHeader { format: "UnityFS", reason: "node range exceeds uncompressed block data".into() });
    }

    let data_start = if header.block_info_at_end {
        header.aligned_header_end
    } else {
        let metadata_end = header.block_info_offset.checked_add(u64::from(header.compressed_blocks_info_size)).ok_or_else(|| FormatError::InvalidHeader {
            format: "UnityFS", reason: "data start offset overflow".into(),
        })?;
        if header.flags & 0x200 != 0 {
            metadata_end.checked_add(15).ok_or_else(|| FormatError::InvalidHeader {
                format: "UnityFS", reason: "block data alignment overflow".into(),
            })? & !15
        } else {
            metadata_end
        }
    };
    let data_end = data_start.checked_add(total_compressed).ok_or_else(|| FormatError::InvalidHeader {
        format: "UnityFS", reason: "compressed data range overflow".into(),
    })?;
    let data_limit = if header.block_info_at_end { header.block_info_offset } else { header.actual_size };
    if data_end > data_limit {
        return Err(FormatError::InvalidHeader { format: "UnityFS", reason: "compressed block data overlaps metadata or exceeds bundle bounds".into() });
    }

    fs::create_dir(output_directory).map_err(|error| io_error(output_directory, error))?;
    let result = (|| {
        let block_directory = output_directory.join(".reconstruction-blocks");
        fs::create_dir(&block_directory).map_err(|error| io_error(&block_directory, error))?;
        let mut source = File::open(bundle_path).map_err(|error| io_error(bundle_path, error))?;
        let mut compressed_offset = data_start;
        for (index, block) in header.blocks.iter().enumerate() {
            let compressed_len = block.compressed_size as usize;
            let uncompressed_len = block.uncompressed_size as usize;
            let mut compressed = vec![0_u8; compressed_len];
            source.seek(SeekFrom::Start(compressed_offset)).map_err(|error| io_error(bundle_path, error))?;
            source.read_exact(&mut compressed).map_err(|error| io_error(bundle_path, error))?;
            let mode = block.flags & 0x3f;
            let decoded = match mode {
                0 => compressed,
                1 => decode_unityfs_lzma_block(&compressed, uncompressed_len)?,
                2 | 3 => {
                    let mut output = vec![0_u8; uncompressed_len];
                    let written = lz4_flex::block::decompress_into(&compressed, &mut output)
                        .map_err(|error| FormatError::InvalidHeader { format: "UnityFS", reason: format!("invalid LZ4 block {index}: {error}") })?;
                    if written != output.len() {
                        return Err(FormatError::InvalidHeader { format: "UnityFS", reason: format!("LZ4 block {index} output size mismatch") });
                    }
                    output
                }
                _ => unreachable!("compression mode validated above"),
            };
            if decoded.len() != uncompressed_len {
                return Err(FormatError::InvalidHeader { format: "UnityFS", reason: format!("block {index} decoded to an unexpected size") });
            }
            let block_path = block_directory.join(format!("{index:08}.bin"));
            let mut block_file = OpenOptions::new().write(true).create_new(true).open(&block_path)
                .map_err(|error| io_error(&block_path, error))?;
            block_file.write_all(&decoded).map_err(|error| io_error(&block_path, error))?;
            compressed_offset = compressed_offset.checked_add(u64::from(block.compressed_size)).ok_or_else(|| FormatError::InvalidHeader {
                format: "UnityFS", reason: "compressed block cursor overflow".into(),
            })?;
        }

        let mut bytes_extracted = 0_u64;
        for (relative, node_offset, node_size, original_path) in &planned_nodes {
            let destination = output_directory.join(relative);
            let parent = destination.parent().ok_or_else(|| FormatError::InvalidHeader { format: "UnityFS", reason: "invalid output parent".into() })?;
            fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
            let mut output = OpenOptions::new().write(true).create_new(true).open(&destination)
                .map_err(|error| io_error(&destination, error))?;
            let node_end = node_offset.checked_add(*node_size).ok_or_else(|| FormatError::InvalidHeader {
                format: "UnityFS", reason: "node range overflow".into(),
            })?;
            let mut cursor = *node_offset;
            for (index, block) in header.blocks.iter().enumerate() {
                let block_start = block_uncompressed_starts[index];
                let block_end = block_start + u64::from(block.uncompressed_size);
                let copy_start = cursor.max(block_start);
                let copy_end = node_end.min(block_end);
                if copy_start >= copy_end { continue; }
                let block_path = block_directory.join(format!("{index:08}.bin"));
                let mut block_file = File::open(&block_path).map_err(|error| io_error(&block_path, error))?;
                block_file.seek(SeekFrom::Start(copy_start - block_start)).map_err(|error| io_error(&block_path, error))?;
                let mut remaining = copy_end - copy_start;
                let mut buffer = [0_u8; 64 * 1024];
                while remaining > 0 {
                    let wanted = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
                    block_file.read_exact(&mut buffer[..wanted]).map_err(|error| io_error(&block_path, error))?;
                    output.write_all(&buffer[..wanted]).map_err(|error| io_error(&destination, error))?;
                    remaining -= wanted as u64;
                }
                cursor = copy_end;
                if cursor == node_end { break; }
            }
            if cursor != node_end {
                return Err(FormatError::InvalidHeader { format: "UnityFS", reason: format!("could not reconstruct complete node {original_path:?}") });
            }
            output.flush().map_err(|error| io_error(&destination, error))?;
            bytes_extracted = bytes_extracted.checked_add(*node_size).ok_or_else(|| FormatError::InvalidHeader {
                format: "UnityFS", reason: "extracted byte count overflow".into(),
            })?;
        }
        fs::remove_dir_all(&block_directory).map_err(|error| io_error(&block_directory, error))?;
        Ok(ExtractionReport { files_extracted: planned_nodes.len(), bytes_extracted, output_directory: output_directory.to_path_buf() })
    })();

    if result.is_err() {
        let _ = fs::remove_dir_all(output_directory);
    }
    result
}

/// Read and validate the common PAK footer fields while accounting for the
/// version-dependent fields serialized before the magic. The index itself is
/// deliberately not decoded here.
fn pak_parse_compression_methods(bytes: &[u8], count: usize) -> Option<Vec<String>> {
    if bytes.len() != count.checked_mul(32)? {
        return None;
    }
    let mut methods = Vec::with_capacity(count);
    for slot in bytes.chunks_exact(32) {
        let name_end = slot.iter().position(|byte| *byte == 0).unwrap_or(slot.len());
        if slot[name_end..].iter().any(|byte| *byte != 0)
            || slot[..name_end].iter().any(|byte| !(0x20..=0x7e).contains(byte)) {
            return None;
        }
        methods.push(std::str::from_utf8(&slot[..name_end]).ok()?.to_owned());
    }
    Some(methods)
}

pub fn inspect_unreal_pak_footer(path: impl AsRef<Path>) -> Result<UnrealPakFooter, FormatError> {
    let path = path.as_ref();
    let mut file = File::open(path).map_err(|error| io_error(path, error))?;
    let actual_size = file.metadata().map_err(|error| io_error(path, error))?.len();
    if actual_size < UNREAL_PAK_COMMON_FOOTER_BYTES as u64 {
        return Err(FormatError::UnknownFormat);
    }

    let scan_size = actual_size.min(MAX_UNREAL_PAK_FOOTER_SCAN_BYTES);
    let scan_start = actual_size - scan_size;
    let scan_len = usize::try_from(scan_size).map_err(|_| FormatError::InvalidHeader {
        format: "Unreal PAK", reason: "footer scan size cannot fit in memory".into(),
    })?;
    let mut tail = vec![0_u8; scan_len];
    file.seek(SeekFrom::Start(scan_start)).map_err(|error| io_error(path, error))?;
    file.read_exact(&mut tail).map_err(|error| io_error(path, error))?;

    let mut valid = Vec::new();
    if tail.len() >= UNREAL_PAK_COMMON_FOOTER_BYTES {
        for magic_position in (0..=tail.len() - UNREAL_PAK_COMMON_FOOTER_BYTES).rev() {
            let magic = u32::from_le_bytes(tail[magic_position..magic_position + 4].try_into().expect("fixed slice"));
            if magic != UNREAL_PAK_MAGIC {
                continue;
            }
            let version = u32::from_le_bytes(tail[magic_position + 4..magic_position + 8].try_into().expect("fixed slice"));
            if !(1..=11).contains(&version) {
                continue;
            }

            // Unreal serializes newly added FPakInfo fields before Magic to
            // preserve the offsets of the original fields in older versions.
            let version_prefix_size = if version >= 7 { 17_usize } else if version >= 4 { 1 } else { 0 };
            let Some(footer_start_in_tail) = magic_position.checked_sub(version_prefix_size) else {
                continue;
            };
            let footer_offset = scan_start + footer_start_in_tail as u64;
            let index_offset = u64::from_le_bytes(tail[magic_position + 8..magic_position + 16].try_into().expect("fixed slice"));
            let index_size = u64::from_le_bytes(tail[magic_position + 16..magic_position + 24].try_into().expect("fixed slice"));
            let index_end = match index_offset.checked_add(index_size) {
                Some(end) => end,
                None => continue,
            };
            if index_offset == 0 || index_size == 0 || index_end > footer_offset {
                continue;
            }

            let index_encrypted = if version >= 4 {
                Some(tail[magic_position - 1] != 0)
            } else {
                None
            };
            let encryption_key_guid = if version >= 7 {
                let guid = &tail[magic_position - 17..magic_position - 1];
                let mut encoded = String::with_capacity(32);
                for byte in guid {
                    use std::fmt::Write as _;
                    let _ = write!(encoded, "{byte:02x}");
                }
                Some(encoded)
            } else {
                None
            };

            let hash_bytes = &tail[magic_position + 24..magic_position + 44];
            let mut index_sha1 = String::with_capacity(40);
            for byte in hash_bytes {
                use std::fmt::Write as _;
                let _ = write!(index_sha1, "{byte:02x}");
            }
            let trailer_start = magic_position + UNREAL_PAK_COMMON_FOOTER_BYTES;
            let trailer = &tail[trailer_start..];
            let (frozen_index, compression_methods, compression_index_width) = match version {
                1..=7 if trailer.is_empty() => (None, Vec::new(), None),
                8 if trailer.len() == 128 => {
                    let Some(methods) = pak_parse_compression_methods(trailer, 4) else { continue };
                    (None, methods, Some(1))
                }
                8 if trailer.len() == 160 => {
                    let Some(methods) = pak_parse_compression_methods(trailer, 5) else { continue };
                    (None, methods, Some(4))
                }
                9 if trailer.len() == 161 => {
                    let Some(methods) = pak_parse_compression_methods(&trailer[1..], 5) else { continue };
                    (Some(trailer[0] != 0), methods, Some(4))
                }
                10..=11 if trailer.len() == 160 => {
                    let Some(methods) = pak_parse_compression_methods(trailer, 5) else { continue };
                    (None, methods, None)
                }
                _ => continue,
            };
            valid.push(UnrealPakFooter {
                version,
                footer_offset,
                version_prefix_size: version_prefix_size as u32,
                index_offset,
                index_size,
                index_sha1,
                common_prefix_size: UNREAL_PAK_COMMON_FOOTER_BYTES as u32,
                bytes_after_common_prefix: trailer.len() as u64,
                index_range_valid: true,
                index_encrypted,
                encryption_key_guid,
                compression_methods,
                frozen_index,
                compression_index_width,
            });
        }
    }

    match valid.len() {
        1 => Ok(valid.remove(0)),
        0 => Err(FormatError::InvalidHeader {
            format: "Unreal PAK",
            reason: format!("no valid PAK footer found in the last {scan_size} bytes (or index range is invalid)"),
        }),
        _ => Err(FormatError::InvalidHeader {
            format: "Unreal PAK",
            reason: "multiple plausible PAK footers were found; refusing an ambiguous interpretation".into(),
        }),
    }
}

fn pak_index_error(reason: impl Into<String>) -> FormatError {
    FormatError::InvalidHeader { format: "Unreal PAK index", reason: reason.into() }
}

fn pak_read_u8(cursor: &mut std::io::Cursor<&[u8]>) -> Result<u8, FormatError> {
    let mut byte = [0_u8; 1];
    cursor.read_exact(&mut byte).map_err(|error| pak_index_error(format!("truncated index while reading u8: {error}")))?;
    Ok(byte[0])
}

fn pak_read_i32(cursor: &mut std::io::Cursor<&[u8]>) -> Result<i32, FormatError> {
    let mut bytes = [0_u8; 4];
    cursor.read_exact(&mut bytes).map_err(|error| pak_index_error(format!("truncated index while reading i32: {error}")))?;
    Ok(i32::from_le_bytes(bytes))
}

fn pak_read_i64(cursor: &mut std::io::Cursor<&[u8]>) -> Result<i64, FormatError> {
    let mut bytes = [0_u8; 8];
    cursor.read_exact(&mut bytes).map_err(|error| pak_index_error(format!("truncated index while reading i64: {error}")))?;
    Ok(i64::from_le_bytes(bytes))
}

fn pak_read_u32(cursor: &mut std::io::Cursor<&[u8]>) -> Result<u32, FormatError> {
    let mut bytes = [0_u8; 4];
    cursor.read_exact(&mut bytes).map_err(|error| pak_index_error(format!("truncated index while reading u32: {error}")))?;
    Ok(u32::from_le_bytes(bytes))
}

fn pak_read_fstring(cursor: &mut std::io::Cursor<&[u8]>) -> Result<String, FormatError> {
    let length = pak_read_i32(cursor)?;
    if length == 0 {
        return Ok(String::new());
    }
    if length == i32::MIN {
        return Err(pak_index_error("FString length is i32::MIN"));
    }
    if length > 0 {
        let byte_count = length as usize;
        if byte_count > MAX_UNREAL_PAK_PATH_BYTES || byte_count < 1 {
            return Err(pak_index_error(format!("ANSI FString length {byte_count} exceeds the limit")));
        }
        let mut bytes = vec![0_u8; byte_count];
        cursor.read_exact(&mut bytes).map_err(|error| pak_index_error(format!("truncated ANSI FString: {error}")))?;
        if bytes.last() != Some(&0) || bytes[..bytes.len() - 1].contains(&0) {
            return Err(pak_index_error("ANSI FString is not correctly NUL-terminated"));
        }
        String::from_utf8(bytes[..bytes.len() - 1].to_vec())
            .map_err(|_| pak_index_error("ANSI FString is not valid UTF-8"))
    } else {
        let units = length.unsigned_abs() as usize;
        let byte_count = units.checked_mul(2).ok_or_else(|| pak_index_error("UTF-16 FString length overflow"))?;
        if byte_count > MAX_UNREAL_PAK_PATH_BYTES || units < 1 {
            return Err(pak_index_error(format!("UTF-16 FString length {byte_count} exceeds the limit")));
        }
        let mut bytes = vec![0_u8; byte_count];
        cursor.read_exact(&mut bytes).map_err(|error| pak_index_error(format!("truncated UTF-16 FString: {error}")))?;
        let last = bytes.len() - 2;
        if bytes[last..] != [0, 0] {
            return Err(pak_index_error("UTF-16 FString is not NUL-terminated"));
        }
        let words = bytes[..last].chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        String::from_utf16(&words.collect::<Vec<_>>())
            .map_err(|_| pak_index_error("UTF-16 FString contains invalid surrogate data"))
    }
}


fn pak_read_u64(cursor: &mut std::io::Cursor<&[u8]>) -> Result<u64, FormatError> {
    let mut bytes = [0_u8; 8];
    cursor.read_exact(&mut bytes).map_err(|error| pak_index_error(format!("truncated index while reading u64: {error}")))?;
    Ok(u64::from_le_bytes(bytes))
}

fn pak_read_region(
    file: &mut File,
    path: &Path,
    offset: u64,
    size: u64,
    footer_offset: u64,
    label: &str,
) -> Result<Vec<u8>, FormatError> {
    let end = offset.checked_add(size).ok_or_else(|| pak_index_error(format!("{label} range overflows")))?;
    if size == 0 || end > footer_offset || size > MAX_UNREAL_PAK_INDEX_BYTES {
        return Err(pak_index_error(format!("{label} range is empty, oversized, or overlaps the footer")));
    }
    let len = usize::try_from(size).map_err(|_| pak_index_error(format!("{label} cannot fit in memory")))?;
    let mut bytes = vec![0; len];
    file.seek(SeekFrom::Start(offset)).map_err(|error| io_error(path, error))?;
    file.read_exact(&mut bytes).map_err(|error| io_error(path, error))?;
    Ok(bytes)
}

fn pak_parse_directory_index(
    cursor: &mut std::io::Cursor<&[u8]>,
    max_entries: usize,
) -> Result<Vec<(String, i32)>, FormatError> {
    let directory_count = pak_read_i32(cursor)?;
    if !(0..=MAX_UNREAL_PAK_ENTRIES).contains(&directory_count) {
        return Err(pak_index_error(format!("directory count {directory_count} is invalid")));
    }
    let mut files = Vec::new();
    let mut seen_paths = std::collections::HashSet::new();
    for directory_index in 0..directory_count {
        let directory = pak_read_fstring(cursor)?;
        if directory.is_empty() || (!directory.ends_with('/') && directory != "/") {
            return Err(pak_index_error(format!("directory {directory_index} has an invalid name")));
        }
        let file_count = pak_read_i32(cursor)?;
        if file_count < 0 || file_count as usize > max_entries.saturating_sub(files.len()) {
            return Err(pak_index_error(format!("directory {directory_index} file count is invalid")));
        }
        for file_index in 0..file_count {
            let name = pak_read_fstring(cursor)?;
            if name.is_empty() || name.contains('/') || name.contains('\\') {
                return Err(pak_index_error(format!("directory {directory_index} file {file_index} is not a leaf name")));
            }
            let location = pak_read_i32(cursor)?;
            let mut full = format!("{directory}{name}");
            if let Some(stripped) = full.strip_prefix('/') { full = stripped.to_owned(); }
            if full.is_empty() {
                return Err(pak_index_error("full directory index contains an empty path"));
            }
            if !seen_paths.insert(full.to_ascii_lowercase()) {
                return Err(pak_index_error(format!("directory index contains duplicate or case-colliding path {full:?}")));
            }
            files.push((full, location));
        }
    }
    if files.len() > max_entries {
        return Err(pak_index_error("directory index exceeds the declared entry count"));
    }
    Ok(files)
}

#[derive(Debug)]
struct UnrealPakEncodedEntry {
    offset: u64,
    compressed_size: u64,
    uncompressed_size: u64,
    compression_method_index: u32,
    encrypted: bool,
    block_count: usize,
    block_size: u32,
    block_sizes: Vec<u32>,
    blob_offset: u32,
}

fn pak_decode_encoded_entries(
    bytes: &[u8],
    expected_count: usize,
    footer: &UnrealPakFooter,
) -> Result<Vec<UnrealPakEncodedEntry>, FormatError> {
    let mut cursor = std::io::Cursor::new(bytes);
    let mut entries = Vec::with_capacity(expected_count);
    for index in 0..expected_count {
        let blob_offset = u32::try_from(cursor.position()).map_err(|_| pak_index_error("encoded entry offset exceeds u32"))?;
        let flags = pak_read_u32(&mut cursor)?;
        let offset_32 = flags & (1 << 31) != 0;
        let uncompressed_32 = flags & (1 << 30) != 0;
        let size_32 = flags & (1 << 29) != 0;
        let method = (flags >> 23) & 0x3f;
        let encrypted = flags & (1 << 22) != 0;
        let block_count = ((flags >> 6) & 0xffff) as usize;
        let block_size_code = flags & 0x3f;
        let block_size = if block_size_code == 0x3f {
            pak_read_u32(&mut cursor)?
        } else {
            block_size_code << 11
        };
        let offset = if offset_32 { u64::from(pak_read_u32(&mut cursor)?) } else { pak_read_u64(&mut cursor)? };
        let uncompressed_size = if uncompressed_32 { u64::from(pak_read_u32(&mut cursor)?) } else { pak_read_u64(&mut cursor)? };
        let compressed_size = if method == 0 {
            uncompressed_size
        } else if size_32 {
            u64::from(pak_read_u32(&mut cursor)?)
        } else {
            pak_read_u64(&mut cursor)?
        };
        let mut block_sizes = Vec::new();
        if block_count > 0 && (block_count > 1 || encrypted) {
            if block_count > MAX_UNREAL_PAK_BLOCKS_PER_ENTRY as usize {
                return Err(pak_index_error(format!("encoded entry {index} block count exceeds the limit")));
            }
            block_sizes.reserve(block_count);
            let mut sum = 0_u64;
            for _ in 0..block_count {
                let size = pak_read_u32(&mut cursor)?;
                if size == 0 {
                    return Err(pak_index_error(format!("encoded entry {index} contains an empty compressed block")));
                }
                sum = sum.checked_add(u64::from(size)).ok_or_else(|| pak_index_error("compressed block sizes overflow"))?;
                block_sizes.push(size);
            }
            if sum > compressed_size {
                return Err(pak_index_error(format!("encoded entry {index} block sizes exceed compressed size")));
            }
        }
        if method as usize > footer.compression_methods.len() {
            return Err(pak_index_error(format!("encoded entry {index} references missing compression slot {method}")));
        }
        if method != 0 && block_count == 0 {
            return Err(pak_index_error(format!("encoded entry {index} is compressed but has no blocks")));
        }
        if method == 0 && (block_count != 0 || compressed_size != uncompressed_size) {
            return Err(pak_index_error(format!("encoded stored entry {index} has inconsistent sizes or blocks")));
        }
        if block_count > 0 && block_size == 0 {
            return Err(pak_index_error(format!("encoded entry {index} has a zero compression block size")));
        }
        entries.push(UnrealPakEncodedEntry {
            offset, compressed_size, uncompressed_size, compression_method_index: method,
            encrypted, block_count, block_size, block_sizes, blob_offset,
        });
    }
    if cursor.position() != bytes.len() as u64 {
        return Err(pak_index_error(format!("{} trailing bytes remain in encoded entry blob", bytes.len() as u64 - cursor.position())));
    }
    Ok(entries)
}

fn inspect_unreal_pak_modern_index(
    path: &Path,
    footer: &UnrealPakFooter,
) -> Result<UnrealPakIndex, FormatError> {
    use sha1::{Digest, Sha1};
    let mut file = File::open(path).map_err(|error| io_error(path, error))?;
    let primary = pak_read_region(&mut file, path, footer.index_offset, footer.index_size, footer.footer_offset, "primary index")?;
    let primary_hash = Sha1::digest(&primary);
    let actual_sha1 = primary_hash.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    if !actual_sha1.eq_ignore_ascii_case(&footer.index_sha1) {
        return Err(pak_index_error(format!("primary index SHA-1 mismatch: footer {}, calculated {}", footer.index_sha1, actual_sha1)));
    }
    let mut cursor = std::io::Cursor::new(primary.as_slice());
    let mount_point = pak_read_fstring(&mut cursor)?;
    let entry_count = pak_read_i32(&mut cursor)?;
    if !(0..=MAX_UNREAL_PAK_ENTRIES).contains(&entry_count) {
        return Err(pak_index_error(format!("modern index entry count {entry_count} is invalid")));
    }
    let entry_count = entry_count as usize;
    let path_hash_seed = pak_read_u64(&mut cursor)?;
    let has_path_hash = pak_read_i32(&mut cursor)?;
    if !matches!(has_path_hash, 0 | 1) {
        return Err(pak_index_error("bHasPathHashIndex is not a boolean"));
    }
    let path_hash_region = if has_path_hash == 1 {
        let offset = pak_read_i64(&mut cursor)?;
        let size = pak_read_i64(&mut cursor)?;
        let mut hash = [0_u8; 20];
        cursor.read_exact(&mut hash).map_err(|error| pak_index_error(format!("path hash SHA-1 is truncated: {error}")))?;
        if offset < 0 || size <= 0 { return Err(pak_index_error("path hash index has an invalid range")); }
        Some((offset as u64, size as u64, hash))
    } else { None };
    let has_full_directory = pak_read_i32(&mut cursor)?;
    if has_full_directory != 1 {
        return Err(pak_index_error("a full directory index is required to resolve encoded entries"));
    }
    let full_offset = pak_read_i64(&mut cursor)?;
    let full_size = pak_read_i64(&mut cursor)?;
    let mut full_hash = [0_u8; 20];
    cursor.read_exact(&mut full_hash).map_err(|error| pak_index_error(format!("full directory SHA-1 is truncated: {error}")))?;
    if full_offset < 0 || full_size <= 0 {
        return Err(pak_index_error("full directory index has an invalid range"));
    }
    let encoded_size = pak_read_i32(&mut cursor)?;
    if encoded_size <= 0 || encoded_size as u64 > MAX_UNREAL_PAK_INDEX_BYTES {
        return Err(pak_index_error("encoded entry blob size is invalid or exceeds the inspection budget"));
    }
    let mut encoded_bytes = vec![0; encoded_size as usize];
    cursor.read_exact(&mut encoded_bytes).map_err(|error| pak_index_error(format!("encoded entry blob is truncated: {error}")))?;
    let non_encoded_count = pak_read_i32(&mut cursor)?;
    if non_encoded_count != 0 {
        return Err(pak_index_error(format!("NumNonEncodedFiles={non_encoded_count} is not supported; refusing to omit entries")));
    }
    if cursor.position() != primary.len() as u64 {
        return Err(pak_index_error("unexpected trailing bytes remain in the modern primary index"));
    }

    let full_offset = full_offset as u64;
    let full_size = full_size as u64;
    let full_end = full_offset.checked_add(full_size).ok_or_else(|| pak_index_error("full directory range overflows"))?;
    if full_offset < footer.index_offset + footer.index_size || full_end > footer.footer_offset {
        return Err(pak_index_error("full directory index overlaps the primary index or footer"));
    }
    let full_bytes = pak_read_region(&mut file, path, full_offset, full_size, footer.footer_offset, "full directory index")?;
    if Sha1::digest(&full_bytes).as_slice() != full_hash.as_slice() {
        return Err(pak_index_error("full directory index SHA-1 mismatch"));
    }
    let mut full_cursor = std::io::Cursor::new(full_bytes.as_slice());
    let paths = pak_parse_directory_index(&mut full_cursor, entry_count)?;
    if full_cursor.position() != full_bytes.len() as u64 || paths.len() != entry_count {
        return Err(pak_index_error("full directory index did not consume its region or does not match NumEntries"));
    }

    if let Some((offset, size, expected_hash)) = path_hash_region {
        let end = offset.checked_add(size).ok_or_else(|| pak_index_error("path hash range overflows"))?;
        let primary_end = footer.index_offset.checked_add(footer.index_size)
            .ok_or_else(|| pak_index_error("primary index range overflows"))?;
        if offset < primary_end || end > full_offset {
            return Err(pak_index_error("path hash index overlaps the primary index or full directory index"));
        }
        let bytes = pak_read_region(&mut file, path, offset, size, footer.footer_offset, "path hash index")?;
        if Sha1::digest(&bytes).as_slice() != expected_hash.as_slice() {
            return Err(pak_index_error("path hash index SHA-1 mismatch"));
        }
        let mut hash_cursor = std::io::Cursor::new(bytes.as_slice());
        let hash_count = pak_read_i32(&mut hash_cursor)?;
        if hash_count < 0 || hash_count as usize != entry_count {
            return Err(pak_index_error("path hash index count does not match NumEntries"));
        }
        let expected_locations = paths.iter().map(|(_, location)| *location).collect::<std::collections::HashSet<_>>();
        let mut path_hash_locations = std::collections::HashSet::with_capacity(entry_count);
        let mut path_hash_map = std::collections::HashMap::with_capacity(entry_count);
        for _ in 0..hash_count {
            let path_hash = pak_read_u64(&mut hash_cursor)?;
            let location = pak_read_i32(&mut hash_cursor)?;
            if location < 0 || !expected_locations.contains(&location) || !path_hash_locations.insert(location) {
                return Err(pak_index_error("path hash index contains an invalid, duplicate, or unreferenced entry location"));
            }
            if path_hash_map.insert(path_hash, location).is_some() {
                return Err(pak_index_error("path hash index contains a duplicate hash"));
            }
        }
        if path_hash_locations.len() != expected_locations.len() {
            return Err(pak_index_error("path hash index does not cover every full-directory entry"));
        }
        if footer.version >= 11 {
            for (name, location) in &paths {
                if name.is_ascii() && path_hash_map.get(&pak_fnv64_path(name, path_hash_seed)) != Some(location) {
                    return Err(pak_index_error(format!("path hash does not match directory path {name:?}")));
                }
            }
        }
        let pruned = pak_parse_directory_index(&mut hash_cursor, entry_count)?;
        if hash_cursor.position() != bytes.len() as u64 || pruned.len() > entry_count {
            return Err(pak_index_error("pruned directory index is malformed or has trailing bytes"));
        }
    }

    let decoded = pak_decode_encoded_entries(&encoded_bytes, entry_count, footer)?;
    let mut by_location = std::collections::HashMap::with_capacity(decoded.len());
    for entry in decoded {
        if by_location.insert(entry.blob_offset, entry).is_some() {
            return Err(pak_index_error("duplicate encoded entry offset"));
        }
    }
    let mut entries = Vec::with_capacity(entry_count);
    let mut encrypted_count = 0_u32;
    let mut total_uncompressed_size = 0_u64;
    for (name, location) in paths {
        if location < 0 {
            return Err(pak_index_error(format!("directory entry {name:?} refers to non-encoded/deleted location {location}; this variant is not supported")));
        }
        let encoded = by_location.remove(&(location as u32))
            .ok_or_else(|| pak_index_error(format!("directory entry {name:?} points to a non-record offset {location}")))?;
        let method_name = if encoded.compression_method_index == 0 { None } else {
            Some(footer.compression_methods[encoded.compression_method_index as usize - 1].clone())
        };
        let block_count = encoded.block_count;
        let mut local_header_size = 8_u64 * 3 + 4 + 20 + 5;
        if block_count > 0 {
            local_header_size = local_header_size.checked_add(4 + (block_count as u64) * 16)
                .ok_or_else(|| pak_index_error("modern local header size overflows"))?;
        }
        let payload_offset = encoded.offset.checked_add(local_header_size)
            .ok_or_else(|| pak_index_error("modern payload offset overflows"))?;
        let payload_end = payload_offset.checked_add(encoded.compressed_size)
            .ok_or_else(|| pak_index_error("modern payload range overflows"))?;
        if encoded.offset >= footer.index_offset || payload_end > footer.index_offset {
            return Err(pak_index_error(format!("modern entry {name:?} overlaps the primary index or exceeds the data region")));
        }
        let mut source = File::open(path).map_err(|error| io_error(path, error))?;
        source.seek(SeekFrom::Start(encoded.offset)).map_err(|error| io_error(path, error))?;
        let mut local = vec![0_u8; local_header_size as usize];
        source.read_exact(&mut local).map_err(|error| io_error(path, error))?;
        let mut local_cursor = std::io::Cursor::new(local.as_slice());
        let local_offset = pak_read_i64(&mut local_cursor)?;
        let local_compressed = pak_read_i64(&mut local_cursor)?;
        let local_uncompressed = pak_read_i64(&mut local_cursor)?;
        let local_method = pak_read_i32(&mut local_cursor)?;
        let mut hash = [0_u8; 20];
        local_cursor.read_exact(&mut hash).map_err(|_| pak_index_error("modern local SHA-1 is truncated"))?;
        if local_offset != 0 || local_compressed < 0 || local_compressed as u64 != encoded.compressed_size
            || local_uncompressed < 0 || local_uncompressed as u64 != encoded.uncompressed_size
            || local_method < 0 || local_method as u32 != encoded.compression_method_index {
            return Err(pak_index_error(format!("local FPakEntry header disagrees with encoded index for {name:?}")));
        }
        let mut blocks = Vec::with_capacity(block_count);
        if block_count > 0 {
            let local_count = pak_read_i32(&mut local_cursor)?;
            if local_count < 0 || local_count as usize != block_count {
                return Err(pak_index_error(format!("local compression block count disagrees for {name:?}")));
            }
            let mut previous_end = 0_u64;
            for block_index in 0..block_count {
                let start = pak_read_i64(&mut local_cursor)?;
                let end = pak_read_i64(&mut local_cursor)?;
                if start < 0 || end <= start {
                    return Err(pak_index_error(format!("local block {block_index} has an invalid range for {name:?}")));
                }
                let absolute_start = encoded.offset.checked_add(start as u64).ok_or_else(|| pak_index_error("local block start overflows"))?;
                let absolute_end = encoded.offset.checked_add(end as u64).ok_or_else(|| pak_index_error("local block end overflows"))?;
                if absolute_start < payload_offset || absolute_end > payload_offset + encoded.compressed_size || (block_index > 0 && absolute_start < previous_end) {
                    return Err(pak_index_error(format!("local block {block_index} lies outside the payload for {name:?}")));
                }
                if !encoded.block_sizes.is_empty() && (end - start) as u64 != u64::from(encoded.block_sizes[block_index]) {
                    return Err(pak_index_error(format!("local block size disagrees with encoded index for {name:?}")));
                }
                previous_end = absolute_end;
                blocks.push(UnrealPakCompressionBlock { start: start as u64, end: end as u64, absolute_start, absolute_end });
            }
        }
        let flags = pak_read_u8(&mut local_cursor)?;
        let local_block_size = pak_read_u32(&mut local_cursor)?;
        if (flags & 1 != 0) != encoded.encrypted || local_block_size != encoded.block_size {
            return Err(pak_index_error(format!("local flags/block size disagree with encoded index for {name:?}")));
        }
        let sha1 = hash.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        if encoded.encrypted { encrypted_count += 1; }
        total_uncompressed_size = total_uncompressed_size.checked_add(encoded.uncompressed_size)
            .ok_or_else(|| pak_index_error("modern total uncompressed size overflows"))?;
        entries.push(UnrealPakEntry {
            path: name, offset: encoded.offset, compressed_size: encoded.compressed_size,
            uncompressed_size: encoded.uncompressed_size,
            compression_method_index: encoded.compression_method_index, compression_method: method_name,
            compression_index_width: 4, timestamp: None, sha1, compression_blocks: blocks,
            encrypted: encoded.encrypted, deleted: false, compression_block_size: Some(encoded.block_size),
            payload_offset,
        });
    }
    if !by_location.is_empty() {
        return Err(pak_index_error("encoded entry blob contains records not referenced by the full directory index"));
    }
    entries.sort_by(|a,b| a.path.cmp(&b.path));
    let mut warnings = vec!["Modern v10/v11 encoded index decoded; non-encoded and deleted entry locations are not supported.".to_owned()];
    if encrypted_count > 0 { warnings.push(format!("{encrypted_count} entry payloads are encrypted; no decryption is attempted")); }
    Ok(UnrealPakIndex {
        version: footer.version, mount_point, entry_count: entries.len() as u32, entries,
        encrypted_entry_count: encrypted_count, deleted_entry_count: 0, total_uncompressed_size,
        index_sha1: actual_sha1, index_sha1_verified: true, trailing_bytes: 0, warnings,
    })
}

/// Decode the classic flat Unreal PAK index used by versions 1–7.
/// Encrypted indexes and newer FName/bit-packed index layouts are rejected.
pub fn inspect_unreal_pak_index(path: impl AsRef<Path>) -> Result<UnrealPakIndex, FormatError> {
    use sha1::{Digest, Sha1};

    let path = path.as_ref();
    let footer = inspect_unreal_pak_footer(path)?;
    if (10..=11).contains(&footer.version) {
        if footer.index_encrypted == Some(true) {
            return Err(pak_index_error("index is encrypted; no decryption is attempted"));
        }
        return inspect_unreal_pak_modern_index(path, &footer);
    }
    if !(1..=9).contains(&footer.version) {
        return Err(FormatError::UnsupportedVersion { format: "Unreal PAK index", version: footer.version });
    }
    if footer.frozen_index == Some(true) {
        return Err(pak_index_error("v9 index is marked frozen; this layout is not supported"));
    }
    if footer.index_encrypted == Some(true) {
        return Err(pak_index_error("index is encrypted; no decryption is attempted"));
    }
    if footer.index_size > MAX_UNREAL_PAK_INDEX_BYTES {
        return Err(pak_index_error(format!("index size {} exceeds the {} byte limit", footer.index_size, MAX_UNREAL_PAK_INDEX_BYTES)));
    }
    let index_end = footer.index_offset.checked_add(footer.index_size)
        .ok_or_else(|| pak_index_error("index offset + size overflows"))?;
    if footer.index_size == 0 || index_end > footer.footer_offset {
        return Err(pak_index_error("index range is empty or overlaps the footer"));
    }

    let index_len = usize::try_from(footer.index_size).map_err(|_| pak_index_error("index cannot fit in memory"))?;
    let mut index_bytes = vec![0_u8; index_len];
    let mut file = File::open(path).map_err(|error| io_error(path, error))?;
    file.seek(SeekFrom::Start(footer.index_offset)).map_err(|error| io_error(path, error))?;
    file.read_exact(&mut index_bytes).map_err(|error| io_error(path, error))?;

    let digest = Sha1::digest(&index_bytes);
    let actual_sha1 = digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    if !actual_sha1.eq_ignore_ascii_case(&footer.index_sha1) {
        return Err(pak_index_error(format!("index SHA-1 mismatch: footer {}, calculated {}", footer.index_sha1, actual_sha1)));
    }

    let mut cursor = std::io::Cursor::new(index_bytes.as_slice());
    let mount_point = pak_read_fstring(&mut cursor)?;
    let entry_count = pak_read_i32(&mut cursor)?;
    if !(0..=MAX_UNREAL_PAK_ENTRIES).contains(&entry_count) {
        return Err(pak_index_error(format!("entry count {entry_count} is outside 0..={MAX_UNREAL_PAK_ENTRIES}")));
    }

    let mut entries = Vec::with_capacity(entry_count as usize);
    let mut encrypted_entry_count = 0_u32;
    let mut deleted_entry_count = 0_u32;
    let mut total_uncompressed_size = 0_u64;

    for entry_index in 0..entry_count {
        let relative_path = pak_read_fstring(&mut cursor)?;
        if relative_path.is_empty() {
            return Err(pak_index_error(format!("entry {entry_index} has an empty path")));
        }

        let raw_offset = pak_read_i64(&mut cursor)?;
        let raw_compressed_size = pak_read_i64(&mut cursor)?;
        let raw_uncompressed_size = pak_read_i64(&mut cursor)?;
        let compression_method_index = if footer.compression_index_width == Some(1) {
            u32::from(pak_read_u8(&mut cursor)?)
        } else {
            let raw = pak_read_i32(&mut cursor)?;
            if raw < 0 {
                return Err(pak_index_error(format!("entry {entry_index} contains a negative compression method")));
            }
            raw as u32
        };
        if raw_offset < 0 || raw_compressed_size < 0 || raw_uncompressed_size < 0 {
            return Err(pak_index_error(format!("entry {entry_index} contains a negative offset or size")));
        }
        let offset = raw_offset as u64;
        let compressed_size = raw_compressed_size as u64;
        let uncompressed_size = raw_uncompressed_size as u64;
        let compression_method = if compression_method_index == 0 {
            None
        } else if footer.version >= 8 {
            let name = footer.compression_methods.get(compression_method_index as usize - 1)
                .filter(|name| !name.is_empty())
                .ok_or_else(|| pak_index_error(format!("entry {entry_index} references missing compression slot {compression_method_index}")))?;
            Some(name.clone())
        } else {
            Some(match compression_method_index {
                1 => "Zlib",
                2 => "Gzip",
                3 => "Oodle",
                other => return Err(pak_index_error(format!("entry {entry_index} references unknown legacy compression method {other}"))),
            }.to_owned())
        };
        if offset > footer.index_offset {
            return Err(pak_index_error(format!("entry {entry_index} header offset exceeds the data region")));
        }

        let timestamp = if footer.version == 1 { Some(pak_read_i64(&mut cursor)?) } else { None };
        let mut hash = [0_u8; 20];
        cursor.read_exact(&mut hash).map_err(|error| pak_index_error(format!("entry {entry_index} SHA-1 is truncated: {error}")))?;
        let sha1 = hash.iter().map(|byte| format!("{byte:02x}")).collect::<String>();

        let mut compression_blocks = Vec::new();
        let mut encrypted = false;
        let mut deleted = false;
        let mut compression_block_size = None;
        if footer.version >= 3 {
            if compression_method_index != 0 {
                let block_count = pak_read_i32(&mut cursor)?;
                if !(0..=MAX_UNREAL_PAK_BLOCKS_PER_ENTRY).contains(&block_count) {
                    return Err(pak_index_error(format!("entry {entry_index} block count {block_count} is invalid")));
                }
                compression_blocks.reserve(block_count as usize);
                let mut previous_end = 0_u64;
                for block_index in 0..block_count {
                    let raw_start = pak_read_i64(&mut cursor)?;
                    let raw_end = pak_read_i64(&mut cursor)?;
                    if raw_start < 0 || raw_end <= raw_start {
                        return Err(pak_index_error(format!("entry {entry_index} block {block_index} has an invalid range")));
                    }
                    let start = raw_start as u64;
                    let end = raw_end as u64;
                    let (absolute_start, absolute_end) = if footer.version >= 5 {
                        (offset.checked_add(start), offset.checked_add(end))
                    } else {
                        (Some(start), Some(end))
                    };
                    let absolute_start = absolute_start.ok_or_else(|| pak_index_error(format!("entry {entry_index} block start overflows")))?;
                    let absolute_end = absolute_end.ok_or_else(|| pak_index_error(format!("entry {entry_index} block end overflows")))?;
                    if absolute_end > footer.index_offset || (block_index > 0 && absolute_start < previous_end) {
                        return Err(pak_index_error(format!("entry {entry_index} block {block_index} overlaps or exceeds the data region")));
                    }
                    previous_end = absolute_end;
                    compression_blocks.push(UnrealPakCompressionBlock { start, end, absolute_start, absolute_end });
                }
            }
            let flags = {
                let mut byte = [0_u8; 1];
                cursor.read_exact(&mut byte).map_err(|error| pak_index_error(format!("entry {entry_index} flags are truncated: {error}")))?;
                byte[0]
            };
            encrypted = flags & 0x01 != 0;
            deleted = footer.version >= 6 && flags & 0x02 != 0;
            let block_size = pak_read_u32(&mut cursor)?;
            compression_block_size = Some(block_size);
            if !compression_blocks.is_empty() && block_size == 0 {
                return Err(pak_index_error(format!("entry {entry_index} has compressed blocks but a zero block size")));
            }
        }

        // Offset points to the duplicated FPakEntry header immediately before
        // the payload. Validate the complete local header + payload range.
        let compression_index_bytes = u64::from(footer.compression_index_width.unwrap_or(4));
        let local_header_size = 24_u64 + compression_index_bytes + 20
            + if timestamp.is_some() { 8 } else { 0 }
            + if footer.version >= 3 {
                5 + if compression_method_index != 0 { 4 + compression_blocks.len() as u64 * 16 } else { 0 }
            } else {
                0
            };
        let payload_start = offset.checked_add(local_header_size)
            .ok_or_else(|| pak_index_error(format!("entry {entry_index} local header range overflows")))?;
        let payload_end = payload_start.checked_add(compressed_size)
            .ok_or_else(|| pak_index_error(format!("entry {entry_index} payload range overflows")))?;
        if !deleted && payload_end > footer.index_offset {
            return Err(pak_index_error(format!("entry {entry_index} local header/payload overlaps the index")));
        }
        for (block_index, block) in compression_blocks.iter().enumerate() {
            if block.absolute_start < payload_start || block.absolute_end > payload_end {
                return Err(pak_index_error(format!("entry {entry_index} block {block_index} lies outside its compressed payload")));
            }
        }

        if encrypted { encrypted_entry_count += 1; }
        if deleted { deleted_entry_count += 1; }
        if !deleted {
            total_uncompressed_size = total_uncompressed_size.checked_add(uncompressed_size)
                .ok_or_else(|| pak_index_error("total uncompressed size overflows"))?;
        }
        entries.push(UnrealPakEntry {
            path: relative_path,
            offset,
            compressed_size,
            uncompressed_size,
            compression_method_index,
            compression_method,
            compression_index_width: footer.compression_index_width.unwrap_or(4),
            timestamp,
            sha1,
            compression_blocks,
            encrypted,
            deleted,
            compression_block_size,
            payload_offset: payload_start,
        });
    }

    let trailing_bytes = index_bytes.len() as u64 - cursor.position();
    if trailing_bytes != 0 {
        return Err(pak_index_error(format!("{trailing_bytes} unexpected trailing bytes remain after the classic index")));
    }

    let mut warnings = Vec::new();
    if encrypted_entry_count > 0 {
        warnings.push(format!("{encrypted_entry_count} entries are encrypted; their payloads will not be decrypted"));
    }
    if deleted_entry_count > 0 {
        warnings.push(format!("{deleted_entry_count} entries are deletion records and do not contain extractable payloads"));
    }
    if footer.version >= 5 {
        warnings.push("compression block offsets are relative to each entry offset".into());
    }
    Ok(UnrealPakIndex {
        version: footer.version,
        mount_point,
        entry_count: entries.len() as u32,
        entries,
        encrypted_entry_count,
        deleted_entry_count,
        total_uncompressed_size,
        index_sha1: actual_sha1,
        index_sha1_verified: true,
        trailing_bytes,
        warnings,
    })
}

fn safe_unreal_pak_relative_path(raw: &str) -> Result<PathBuf, FormatError> {
    if raw.is_empty() || raw.starts_with('/') || raw.starts_with('\\')
        || raw.contains('\\') || raw.contains(':') || raw.contains('\0') {
        return Err(pak_index_error(format!("unsafe extraction path {raw:?}")));
    }
    let mut output = PathBuf::new();
    for component in raw.split('/') {
        if component.is_empty() || component == "." || component == ".."
            || component.ends_with('.') || component.ends_with(' ') {
            return Err(pak_index_error(format!("unsafe extraction path {raw:?}")));
        }
        let stem = component.split('.').next().unwrap_or("").to_ascii_uppercase();
        if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9" | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9") {
            return Err(pak_index_error(format!("Windows-reserved extraction path {raw:?}")));
        }
        output.push(component);
    }
    Ok(output)
}

fn verify_unreal_pak_local_header(
    file: &mut File,
    pak_path: &Path,
    version: u32,
    entry: &UnrealPakEntry,
) -> Result<(), FormatError> {
    let block_bytes = if entry.compression_method_index == 0 { 0_u64 } else {
        4 + entry.compression_blocks.len() as u64 * 16
    };
    let compression_index_bytes = u64::from(entry.compression_index_width);
    let expected_size = 24_u64 + compression_index_bytes + 20
        + if entry.timestamp.is_some() { 8 } else { 0 }
        + if version >= 3 { 5 + block_bytes } else { 0 };
    let size = usize::try_from(expected_size).map_err(|_| pak_index_error("local entry header size cannot fit in memory"))?;
    let mut bytes = vec![0_u8; size];
    file.seek(SeekFrom::Start(entry.offset)).map_err(|error| io_error(pak_path, error))?;
    file.read_exact(&mut bytes).map_err(|error| io_error(pak_path, error))?;
    let mut cursor = std::io::Cursor::new(bytes.as_slice());

    let local_offset = pak_read_i64(&mut cursor)?;
    let local_compressed_size = pak_read_i64(&mut cursor)?;
    let local_uncompressed_size = pak_read_i64(&mut cursor)?;
    let local_compression_method = if entry.compression_index_width == 1 {
        u32::from(pak_read_u8(&mut cursor)?)
    } else {
        let value = pak_read_i32(&mut cursor)?;
        if value < 0 {
            return Err(pak_index_error(format!("local compression method is negative for {:?}", entry.path)));
        }
        value as u32
    };
    if local_offset != 0
        || local_compressed_size < 0 || local_compressed_size as u64 != entry.compressed_size
        || local_uncompressed_size < 0 || local_uncompressed_size as u64 != entry.uncompressed_size
        || local_compression_method != entry.compression_method_index {
        return Err(pak_index_error(format!("local FPakEntry header disagrees with index for {:?}", entry.path)));
    }
    if version == 1 {
        let timestamp = pak_read_i64(&mut cursor)?;
        if Some(timestamp) != entry.timestamp {
            return Err(pak_index_error(format!("local timestamp disagrees with index for {:?}", entry.path)));
        }
    }
    let mut local_hash = [0_u8; 20];
    cursor.read_exact(&mut local_hash).map_err(|error| pak_index_error(format!("local SHA-1 is truncated for {:?}: {error}", entry.path)))?;
    let local_hash = local_hash.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    if !local_hash.eq_ignore_ascii_case(&entry.sha1) {
        return Err(pak_index_error(format!("local SHA-1 disagrees with index for {:?}", entry.path)));
    }

    if version >= 3 {
        if entry.compression_method_index != 0 {
            let block_count = pak_read_i32(&mut cursor)?;
            if block_count < 0 || block_count as usize != entry.compression_blocks.len() {
                return Err(pak_index_error(format!("local compression block count disagrees with index for {:?}", entry.path)));
            }
            for (index, expected) in entry.compression_blocks.iter().enumerate() {
                let start = pak_read_i64(&mut cursor)?;
                let end = pak_read_i64(&mut cursor)?;
                if start < 0 || end < 0 || start as u64 != expected.start || end as u64 != expected.end {
                    return Err(pak_index_error(format!("local compression block {index} disagrees with index for {:?}", entry.path)));
                }
            }
        }
        let mut flags = [0_u8; 1];
        cursor.read_exact(&mut flags).map_err(|error| pak_index_error(format!("local flags are truncated for {:?}: {error}", entry.path)))?;
        let block_size = pak_read_u32(&mut cursor)?;
        if (flags[0] & 0x01 != 0) != entry.encrypted
            || (flags[0] & 0x02 != 0) != entry.deleted
            || Some(block_size) != entry.compression_block_size {
            return Err(pak_index_error(format!("local flags/block size disagree with index for {:?}", entry.path)));
        }
    }
    if cursor.position() != expected_size {
        return Err(pak_index_error("internal local FPakEntry size calculation mismatch"));
    }
    Ok(())
}

fn pak_fnv64_path(path: &str, seed: u64) -> u64 {
    let mut hash = 0xcbf29ce484222325_u64.wrapping_add(seed);
    for unit in path.to_lowercase().encode_utf16() {
        for byte in unit.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x00000100000001b3);
        }
    }
    hash
}

fn decode_unreal_pak_block(method: &str, compressed: &[u8], expected_size: u64) -> Result<Vec<u8>, FormatError> {
    use std::io::Read;
    const MAX_BLOCK_BYTES: u64 = 64 * 1024 * 1024;
    if expected_size == 0 || expected_size > MAX_BLOCK_BYTES || compressed.len() as u64 > MAX_BLOCK_BYTES {
        return Err(pak_index_error("compressed block exceeds the 64 MiB per-block safety limit"));
    }
    let expected = usize::try_from(expected_size).map_err(|_| pak_index_error("decompressed block size cannot fit in memory"))?;
    let read_bounded = |reader: &mut dyn Read| -> Result<Vec<u8>, FormatError> {
        let mut output = Vec::with_capacity(expected);
        reader.take(expected_size + 1).read_to_end(&mut output)
            .map_err(|error| pak_index_error(format!("decompression failed: {error}")))?;
        if output.len() != expected {
            return Err(pak_index_error(format!("decompressed block has {} bytes, expected {expected}", output.len())));
        }
        Ok(output)
    };
    if method.eq_ignore_ascii_case("zlib") {
        let mut decoder = flate2::read::ZlibDecoder::new(compressed);
        read_bounded(&mut decoder)
    } else if method.eq_ignore_ascii_case("gzip") {
        let mut decoder = flate2::read::GzDecoder::new(compressed);
        read_bounded(&mut decoder)
    } else if method.eq_ignore_ascii_case("lz4") || method.eq_ignore_ascii_case("lz4hc") {
        let output = lz4_flex::block::decompress(compressed, expected)
            .map_err(|error| pak_index_error(format!("LZ4 decompression failed: {error}")))?;
        if output.len() != expected {
            return Err(pak_index_error(format!("LZ4 block has {} bytes, expected {expected}", output.len())));
        }
        Ok(output)
    } else if method.eq_ignore_ascii_case("zstd") || method.eq_ignore_ascii_case("zstandard") {
        let mut decoder = zstd::stream::read::Decoder::new(compressed)
            .map_err(|error| pak_index_error(format!("Zstandard decoder initialization failed: {error}")))?;
        read_bounded(&mut decoder)
    } else {
        Err(pak_index_error(format!("unsupported Unreal PAK compression method {method:?}; Oodle and unknown codecs are not available")))
    }
}

/// Extract stored or supported compressed, non-encrypted entries from Unreal PAK
/// v1–v11. Oodle, encrypted entries and unsupported index records are rejected.
pub fn extract_unreal_pak(
    pak_path: impl AsRef<Path>,
    output_directory: impl AsRef<Path>,
    options: &ExtractionOptions,
) -> Result<ExtractionReport, FormatError> {
    use sha1::{Digest, Sha1};
    use std::{collections::HashSet, fs::{self, OpenOptions}, io::Write};

    let pak_path = pak_path.as_ref();
    let output_directory = output_directory.as_ref();
    let footer = inspect_unreal_pak_footer(pak_path)?;
    let index = inspect_unreal_pak_index(pak_path)?;
    if !(1..=11).contains(&index.version) {
        return Err(pak_index_error("extraction supports validated Unreal PAK versions 1–11 only"));
    }
    if index.entries.len() > options.max_files {
        return Err(pak_index_error("entry count exceeds extraction limit"));
    }

    let mut seen = HashSet::with_capacity(index.entries.len());
    let mut planned = Vec::with_capacity(index.entries.len());
    let mut total_size = 0_u64;
    let mut source = File::open(pak_path).map_err(|error| io_error(pak_path, error))?;
    let actual_size = source.metadata().map_err(|error| io_error(pak_path, error))?.len();

    for entry in &index.entries {
        if entry.deleted || entry.encrypted {
            return Err(pak_index_error(format!("entry {:?} is deleted or encrypted; extraction refuses partial output", entry.path)));
        }
        if entry.uncompressed_size > options.max_file_bytes {
            return Err(pak_index_error(format!("entry {:?} exceeds the per-file extraction limit", entry.path)));
        }
        total_size = total_size.checked_add(entry.uncompressed_size)
            .ok_or_else(|| pak_index_error("total extraction size overflows"))?;
        if total_size > options.max_total_bytes {
            return Err(pak_index_error("total extraction size exceeds configured limit"));
        }
        let relative = safe_unreal_pak_relative_path(&entry.path)?;
        let collision_key = relative.to_string_lossy().to_lowercase();
        if !seen.insert(collision_key) {
            return Err(pak_index_error(format!("duplicate or case-colliding output path {:?}", entry.path)));
        }
        let payload_end = entry.payload_offset.checked_add(entry.compressed_size)
            .ok_or_else(|| pak_index_error("payload range overflows"))?;
        if payload_end > footer.index_offset || payload_end > actual_size {
            return Err(pak_index_error(format!("payload range for {:?} overlaps the index or exceeds archive bounds", entry.path)));
        }
        verify_unreal_pak_local_header(&mut source, pak_path, index.version, entry)?;

        if entry.compression_method_index == 0 {
            if entry.compressed_size != entry.uncompressed_size || !entry.compression_blocks.is_empty() {
                return Err(pak_index_error(format!("stored entry {:?} has inconsistent sizes or compression blocks", entry.path)));
            }
        } else {
            let method = entry.compression_method.as_deref()
                .ok_or_else(|| pak_index_error(format!("entry {:?} has an unresolved compression method", entry.path)))?;
            if entry.compression_blocks.is_empty() {
                return Err(pak_index_error(format!("compressed entry {:?} has no compression blocks", entry.path)));
            }
            let block_size = u64::from(entry.compression_block_size.unwrap_or(0));
            if block_size == 0 || block_size > 64 * 1024 * 1024 {
                return Err(pak_index_error(format!("compressed entry {:?} has an invalid or oversized block size", entry.path)));
            }
            let expected_blocks = entry.uncompressed_size.div_ceil(block_size);
            if expected_blocks != entry.compression_blocks.len() as u64 {
                return Err(pak_index_error(format!("compressed entry {:?} has an inconsistent block count", entry.path)));
            }
            let mut compressed_total = 0_u64;
            for (block_index, block) in entry.compression_blocks.iter().enumerate() {
                if block.absolute_end <= block.absolute_start {
                    return Err(pak_index_error(format!("compressed entry {:?} block {block_index} has an empty range", entry.path)));
                }
                let length = block.absolute_end - block.absolute_start;
                if length > 64 * 1024 * 1024 || block.absolute_start < entry.payload_offset || block.absolute_end > payload_end {
                    return Err(pak_index_error(format!("compressed entry {:?} block {block_index} exceeds its bounded payload range", entry.path)));
                }
                compressed_total = compressed_total.checked_add(length)
                    .ok_or_else(|| pak_index_error("compressed block total overflows"))?;
            }
            if compressed_total != entry.compressed_size {
                return Err(pak_index_error(format!("compressed block ranges for {:?} do not sum to the indexed compressed size", entry.path)));
            }
            if !(method.eq_ignore_ascii_case("zlib") || method.eq_ignore_ascii_case("gzip")
                || method.eq_ignore_ascii_case("lz4") || method.eq_ignore_ascii_case("lz4hc")
                || method.eq_ignore_ascii_case("zstd") || method.eq_ignore_ascii_case("zstandard")) {
                return Err(pak_index_error(format!("unsupported Unreal PAK compression method {method:?} for {:?}", entry.path)));
            }
        }
        planned.push((relative, entry.clone()));
    }

    fs::create_dir(output_directory).map_err(|error| io_error(output_directory, error))?;
    let result = (|| {
        let mut bytes_extracted = 0_u64;
        for (relative, entry) in &planned {
            let destination = output_directory.join(relative);
            let parent = destination.parent().ok_or_else(|| pak_index_error("invalid output parent"))?;
            fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
            let mut output = OpenOptions::new().write(true).create_new(true).open(&destination)
                .map_err(|error| io_error(&destination, error))?;
            let mut hasher = Sha1::new();

            if entry.compression_method_index == 0 {
                source.seek(SeekFrom::Start(entry.payload_offset)).map_err(|error| io_error(pak_path, error))?;
                let mut remaining = entry.uncompressed_size;
                let mut buffer = [0_u8; 64 * 1024];
                while remaining > 0 {
                    let wanted = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
                    source.read_exact(&mut buffer[..wanted]).map_err(|error| io_error(pak_path, error))?;
                    output.write_all(&buffer[..wanted]).map_err(|error| io_error(&destination, error))?;
                    hasher.update(&buffer[..wanted]);
                    remaining -= wanted as u64;
                }
            } else {
                let method = entry.compression_method.as_deref().expect("codec checked during planning");
                let block_size = u64::from(entry.compression_block_size.expect("block size checked during planning"));
                let mut remaining_output = entry.uncompressed_size;
                for (block_index, block) in entry.compression_blocks.iter().enumerate() {
                    let compressed_len = usize::try_from(block.absolute_end - block.absolute_start)
                        .map_err(|_| pak_index_error("compressed block cannot fit in memory"))?;
                    let mut compressed = vec![0_u8; compressed_len];
                    source.seek(SeekFrom::Start(block.absolute_start)).map_err(|error| io_error(pak_path, error))?;
                    source.read_exact(&mut compressed).map_err(|error| io_error(pak_path, error))?;
                    hasher.update(&compressed);
                    let expected = remaining_output.min(block_size);
                    let decoded = decode_unreal_pak_block(method, &compressed, expected)
                        .map_err(|error| pak_index_error(format!("entry {:?} block {block_index}: {error}", entry.path)))?;
                    output.write_all(&decoded).map_err(|error| io_error(&destination, error))?;
                    remaining_output -= expected;
                }
                if remaining_output != 0 {
                    return Err(pak_index_error(format!("decompressed entry {:?} is shorter than its declared size", entry.path)));
                }
            }
            output.flush().map_err(|error| io_error(&destination, error))?;
            let actual_sha1 = hasher.finalize().iter().map(|byte| format!("{byte:02x}")).collect::<String>();
            if !entry.sha1.eq_ignore_ascii_case(&actual_sha1) {
                return Err(pak_index_error(format!("payload SHA-1 mismatch for {:?}", entry.path)));
            }
            bytes_extracted = bytes_extracted.checked_add(entry.uncompressed_size)
                .ok_or_else(|| pak_index_error("extracted byte count overflows"))?;
        }
        Ok(ExtractionReport { files_extracted: planned.len(), bytes_extracted, output_directory: output_directory.to_path_buf() })
    })();

    if result.is_err() {
        let _ = fs::remove_dir_all(output_directory);
    }
    result
}

/// Inspect only validated container metadata. No file contents are extracted.
pub fn inspect_container(path: impl AsRef<Path>) -> Result<FormatInspection, FormatError> {
    let path = path.as_ref();
    let mut file = File::open(path).map_err(|e| io_error(path, e))?;
    let actual_size = file.metadata().map_err(|e| io_error(path, e))?.len();
    if actual_size < 4 {
        return Err(FormatError::UnknownFormat);
    }
    let mut signature = [0; 8];
    let read = file.read(&mut signature).map_err(|e| io_error(path, e))?;
    file.seek(SeekFrom::Start(0)).map_err(|e| io_error(path, e))?;

    if read >= 7 && &signature[..7] == b"UnityFS" {
        inspect_unity_fs(path, file, actual_size)
    } else if read >= 4 && &signature[..4] == b"GDPC" {
        inspect_godot_pck(path, file, actual_size)
    } else {
        Err(FormatError::UnknownFormat)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, time::{SystemTime, UNIX_EPOCH}};

    fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("reconstruction-formats-{name}-{nonce}"));
        fs::write(&path, bytes).unwrap();
        path
    }

    fn unityfs_fixture(version: u32, flags: u32, compressed_size: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"UnityFS\0");
        bytes.extend_from_slice(&version.to_be_bytes());
        bytes.extend_from_slice(b"2022.3\0");
        bytes.extend_from_slice(b"2022.3.1f1\0");
        bytes.extend_from_slice(&0_u64.to_be_bytes());
        bytes.extend_from_slice(&compressed_size.to_be_bytes());
        bytes.extend_from_slice(&32_u32.to_be_bytes());
        bytes.extend_from_slice(&flags.to_be_bytes());
        while bytes.len() % 16 != 0 { bytes.push(0); }
        bytes.resize(bytes.len() + compressed_size as usize, 0);
        let len = bytes.len() as u64;
        let size_offset = 8 + 4 + 7 + 11;
        bytes[size_offset..size_offset + 8].copy_from_slice(&len.to_be_bytes());
        bytes
    }

    fn unreal_pak_footer_fixture(version: u32, index_offset: u64, index_size: u64, trailer: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0x41; 128];
        if version >= 7 {
            bytes.extend_from_slice(&[0x11; 16]);
            bytes.push(1);
        } else if version >= 4 {
            bytes.push(1);
        }
        bytes.extend_from_slice(&UNREAL_PAK_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&version.to_le_bytes());
        bytes.extend_from_slice(&index_offset.to_le_bytes());
        bytes.extend_from_slice(&index_size.to_le_bytes());
        bytes.extend_from_slice(&[0xAB; 20]);
        bytes.extend_from_slice(trailer);
        bytes
    }

    #[test]
    fn inspects_unreal_pak_common_footer_and_preserves_opaque_trailer() {
        let mut trailer = Vec::new();
        for method in ["Zlib", "Gzip", "Oodle", "LZ4", "Zstd"] {
            let mut slot = [0_u8; 32];
            slot[..method.len()].copy_from_slice(method.as_bytes());
            trailer.extend_from_slice(&slot);
        }
        let bytes = unreal_pak_footer_fixture(11, 64, 32, &trailer);
        let path = temp_file("unreal-pak-footer", &bytes);
        let footer = inspect_unreal_pak_footer(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(footer.version, 11);
        assert_eq!(footer.version_prefix_size, 17);
        assert_eq!(footer.encryption_key_guid.as_deref(), Some("11".repeat(16).as_str()));
        assert_eq!(footer.footer_offset, 128);
        assert_eq!(footer.index_offset, 64);
        assert_eq!(footer.index_size, 32);
        assert_eq!(footer.index_sha1, "ab".repeat(20));
        assert_eq!(footer.bytes_after_common_prefix, 160);
        assert_eq!(footer.index_encrypted, Some(true));
        assert_eq!(footer.compression_methods, vec!["Zlib".to_owned(), "Gzip".to_owned(), "Oodle".to_owned(), "LZ4".to_owned(), "Zstd".to_owned()]);
        assert_eq!(footer.compression_index_width, None);
        assert!(footer.index_range_valid);
    }

    #[test]
    fn parses_legacy_unreal_pak_footer_without_version_prefix() {
        let bytes = unreal_pak_footer_fixture(3, 64, 32, b"");
        let path = temp_file("unreal-pak-v3", &bytes);
        let footer = inspect_unreal_pak_footer(&path).unwrap();
        assert_eq!(footer.version_prefix_size, 0);
        assert_eq!(footer.index_encrypted, None);
        assert_eq!(footer.encryption_key_guid, None);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn parses_unreal_pak_index_encryption_flag_before_magic() {
        let bytes = unreal_pak_footer_fixture(5, 64, 32, b"");
        let path = temp_file("unreal-pak-v5", &bytes);
        let footer = inspect_unreal_pak_footer(&path).unwrap();
        assert_eq!(footer.version_prefix_size, 1);
        assert_eq!(footer.index_encrypted, Some(true));
        assert_eq!(footer.encryption_key_guid, None);
        let _ = fs::remove_file(path);
    }

    fn pak_write_fstring(value: &str, output: &mut Vec<u8>) {
        output.extend_from_slice(&((value.len() + 1) as i32).to_le_bytes());
        output.extend_from_slice(value.as_bytes());
        output.push(0);
    }

    fn unreal_pak_raw_fixture(version: u32, entry_path: &str, payload: &[u8]) -> Vec<u8> {
        use sha1::{Digest, Sha1};
        let entry_offset = 64_u64;
        let index_offset = 256_u64;
        let digest = Sha1::digest(payload);
        let mut entry_hash = [0_u8; 20];
        entry_hash.copy_from_slice(&digest);

        let mut local_header = Vec::new();
        local_header.extend_from_slice(&0_i64.to_le_bytes());
        local_header.extend_from_slice(&(payload.len() as i64).to_le_bytes());
        local_header.extend_from_slice(&(payload.len() as i64).to_le_bytes());
        if version == 8 {
            local_header.push(0);
        } else {
            local_header.extend_from_slice(&0_i32.to_le_bytes());
        }
        if version == 1 { local_header.extend_from_slice(&123_i64.to_le_bytes()); }
        local_header.extend_from_slice(&entry_hash);
        if version >= 3 {
            local_header.push(0);
            local_header.extend_from_slice(&65536_u32.to_le_bytes());
        }

        let mut index = Vec::new();
        pak_write_fstring("../../../Test/", &mut index);
        index.extend_from_slice(&1_i32.to_le_bytes());
        pak_write_fstring(entry_path, &mut index);
        index.extend_from_slice(&(entry_offset as i64).to_le_bytes());
        index.extend_from_slice(&(payload.len() as i64).to_le_bytes());
        index.extend_from_slice(&(payload.len() as i64).to_le_bytes());
        if version == 8 {
            index.push(0);
        } else {
            index.extend_from_slice(&0_i32.to_le_bytes());
        }
        if version == 1 { index.extend_from_slice(&123_i64.to_le_bytes()); }
        index.extend_from_slice(&entry_hash);
        if version >= 3 {
            index.push(0);
            index.extend_from_slice(&65536_u32.to_le_bytes());
        }

        let index_hash = Sha1::digest(&index);
        let mut bytes = vec![0_u8; index_offset as usize];
        let header_start = entry_offset as usize;
        bytes[header_start..header_start + local_header.len()].copy_from_slice(&local_header);
        let payload_start = header_start + local_header.len();
        bytes[payload_start..payload_start + payload.len()].copy_from_slice(payload);
        bytes.extend_from_slice(&index);
        if version >= 7 {
            bytes.extend_from_slice(&[0_u8; 16]);
            bytes.push(0);
        } else if version >= 4 {
            bytes.push(0);
        }
        bytes.extend_from_slice(&UNREAL_PAK_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&version.to_le_bytes());
        bytes.extend_from_slice(&index_offset.to_le_bytes());
        bytes.extend_from_slice(&(index.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&index_hash);
        if version == 8 {
            for method in ["Zlib", "Gzip", "Oodle", "LZ4"] {
                let mut slot = [0_u8; 32];
                slot[..method.len()].copy_from_slice(method.as_bytes());
                bytes.extend_from_slice(&slot);
            }
        } else if version == 9 {
            bytes.push(0); // bIndexIsFrozen
            for method in ["Zlib", "Gzip", "Oodle", "LZ4", "Zstd"] {
                let mut slot = [0_u8; 32];
                slot[..method.len()].copy_from_slice(method.as_bytes());
                bytes.extend_from_slice(&slot);
            }
        }
        bytes
    }


    fn unreal_pak_compressed_v9_fixture(payload: &[u8], corrupt_hash: bool) -> Vec<u8> {
        use sha1::{Digest, Sha1};
        use std::io::Write as _;

        let mut encoder = flate2::write::ZlibEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        );
        encoder.write_all(payload).unwrap();
        let compressed = encoder.finish().unwrap();

        let entry_offset = 64_u64;
        let local_header_size = 73_u64;
        let payload_offset = entry_offset + local_header_size;
        let block_start = local_header_size;
        let block_end = block_start + compressed.len() as u64;
        let index_offset = payload_offset + compressed.len() as u64;
        let digest = if corrupt_hash {
            [0xA5; 20]
        } else {
            let digest = Sha1::digest(&compressed);
            let mut value = [0_u8; 20];
            value.copy_from_slice(&digest);
            value
        };

        let mut local_header = Vec::new();
        local_header.extend_from_slice(&0_i64.to_le_bytes());
        local_header.extend_from_slice(&(compressed.len() as i64).to_le_bytes());
        local_header.extend_from_slice(&(payload.len() as i64).to_le_bytes());
        local_header.extend_from_slice(&1_i32.to_le_bytes());
        local_header.extend_from_slice(&digest);
        local_header.extend_from_slice(&1_i32.to_le_bytes());
        local_header.extend_from_slice(&(block_start as i64).to_le_bytes());
        local_header.extend_from_slice(&(block_end as i64).to_le_bytes());
        local_header.push(0);
        local_header.extend_from_slice(&65536_u32.to_le_bytes());
        assert_eq!(local_header.len() as u64, local_header_size);

        let mut index = Vec::new();
        pak_write_fstring("../../../Test/", &mut index);
        index.extend_from_slice(&1_i32.to_le_bytes());
        pak_write_fstring("Content/Compressed.uasset", &mut index);
        index.extend_from_slice(&(entry_offset as i64).to_le_bytes());
        index.extend_from_slice(&(compressed.len() as i64).to_le_bytes());
        index.extend_from_slice(&(payload.len() as i64).to_le_bytes());
        index.extend_from_slice(&1_i32.to_le_bytes());
        index.extend_from_slice(&digest);
        index.extend_from_slice(&1_i32.to_le_bytes());
        index.extend_from_slice(&(block_start as i64).to_le_bytes());
        index.extend_from_slice(&(block_end as i64).to_le_bytes());
        index.push(0);
        index.extend_from_slice(&65536_u32.to_le_bytes());
        let index_hash = Sha1::digest(&index);

        let mut bytes = vec![0_u8; entry_offset as usize];
        bytes.extend_from_slice(&local_header);
        bytes.extend_from_slice(&compressed);
        bytes.extend_from_slice(&index);
        bytes.extend_from_slice(&[0_u8; 16]);
        bytes.push(0);
        bytes.extend_from_slice(&UNREAL_PAK_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&9_u32.to_le_bytes());
        bytes.extend_from_slice(&index_offset.to_le_bytes());
        bytes.extend_from_slice(&(index.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&index_hash);
        bytes.push(0); // bIndexIsFrozen
        for method in ["Zlib", "Gzip", "Oodle", "LZ4", "Zstd"] {
            let mut slot = [0_u8; 32];
            slot[..method.len()].copy_from_slice(method.as_bytes());
            bytes.extend_from_slice(&slot);
        }
        bytes
    }

    fn unreal_pak_modern_fixture(version: u32) -> Vec<u8> {
        use sha1::{Digest, Sha1};
        let payload = b"modern pak fixture";
        let entry_offset = 64_u64;
        let mut local = Vec::new();
        local.extend_from_slice(&0_i64.to_le_bytes());
        local.extend_from_slice(&(payload.len() as i64).to_le_bytes());
        local.extend_from_slice(&(payload.len() as i64).to_le_bytes());
        local.extend_from_slice(&0_i32.to_le_bytes());
        local.extend_from_slice(&Sha1::digest(payload));
        local.push(0);
        local.extend_from_slice(&0_u32.to_le_bytes());

        let mut encoded = Vec::new();
        encoded.extend_from_slice(&0xE000_0000_u32.to_le_bytes());
        encoded.extend_from_slice(&(entry_offset as u32).to_le_bytes());
        encoded.extend_from_slice(&(payload.len() as u32).to_le_bytes());

        let mut path_hash = Vec::new();
        path_hash.extend_from_slice(&1_i32.to_le_bytes());
        path_hash.extend_from_slice(&pak_fnv64_path("Content/Test.uasset", 0x1234).to_le_bytes());
        path_hash.extend_from_slice(&0_i32.to_le_bytes());
        path_hash.extend_from_slice(&0_i32.to_le_bytes());

        let mut full_directory = Vec::new();
        full_directory.extend_from_slice(&1_i32.to_le_bytes());
        pak_write_fstring("Content/", &mut full_directory);
        full_directory.extend_from_slice(&1_i32.to_le_bytes());
        pak_write_fstring("Test.uasset", &mut full_directory);
        full_directory.extend_from_slice(&0_i32.to_le_bytes());

        let primary_offset = entry_offset + local.len() as u64 + payload.len() as u64;
        let build_primary = |path_hash_offset: u64, full_offset: u64| {
            let mut primary = Vec::new();
            pak_write_fstring("../../../", &mut primary);
            primary.extend_from_slice(&1_i32.to_le_bytes());
            primary.extend_from_slice(&0x1234_u64.to_le_bytes());
            primary.extend_from_slice(&1_i32.to_le_bytes());
            primary.extend_from_slice(&(path_hash_offset as i64).to_le_bytes());
            primary.extend_from_slice(&(path_hash.len() as i64).to_le_bytes());
            primary.extend_from_slice(&Sha1::digest(&path_hash));
            primary.extend_from_slice(&1_i32.to_le_bytes());
            primary.extend_from_slice(&(full_offset as i64).to_le_bytes());
            primary.extend_from_slice(&(full_directory.len() as i64).to_le_bytes());
            primary.extend_from_slice(&Sha1::digest(&full_directory));
            primary.extend_from_slice(&(encoded.len() as i32).to_le_bytes());
            primary.extend_from_slice(&encoded);
            primary.extend_from_slice(&0_i32.to_le_bytes());
            primary
        };
        let provisional = build_primary(0, 0);
        let path_hash_offset = primary_offset + provisional.len() as u64;
        let full_offset = path_hash_offset + path_hash.len() as u64;
        let primary = build_primary(path_hash_offset, full_offset);
        assert_eq!(primary.len(), provisional.len());

        let mut bytes = vec![0_u8; entry_offset as usize];
        bytes.extend_from_slice(&local);
        bytes.extend_from_slice(payload);
        bytes.extend_from_slice(&primary);
        bytes.extend_from_slice(&path_hash);
        bytes.extend_from_slice(&full_directory);
        let index_hash = Sha1::digest(&primary);
        bytes.extend_from_slice(&[0_u8; 16]);
        bytes.push(0);
        bytes.extend_from_slice(&UNREAL_PAK_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&version.to_le_bytes());
        bytes.extend_from_slice(&primary_offset.to_le_bytes());
        bytes.extend_from_slice(&(primary.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&index_hash);
        for method in ["Zlib", "Gzip", "Oodle", "LZ4", "Zstd"] {
            let mut slot = [0_u8; 32];
            slot[..method.len()].copy_from_slice(method.as_bytes());
            bytes.extend_from_slice(&slot);
        }
        bytes
    }

    #[test]
    fn decodes_unreal_pak_v10_v11_encoded_stored_indexes() {
        for version in [10, 11] {
            let pack = temp_file("unreal-pak-modern-index", &unreal_pak_modern_fixture(version));
            let index = inspect_unreal_pak_index(&pack).unwrap();
            assert_eq!(index.version, version);
            assert_eq!(index.entry_count, 1);
            assert_eq!(index.entries[0].path, "Content/Test.uasset");
            assert_eq!(index.entries[0].compression_method_index, 0);
            assert_eq!(index.entries[0].uncompressed_size, b"modern pak fixture".len() as u64);
            assert!(index.index_sha1_verified);
            fs::remove_file(pack).unwrap();
        }
    }

    #[test]
    fn decodes_supported_unreal_pak_compression_blocks() {
        use std::io::Write as _;
        let payload = b"Reconstruction Platform block codec regression test";
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zlib.write_all(payload).unwrap();
        let zlib = zlib.finish().unwrap();
        assert_eq!(decode_unreal_pak_block("Zlib", &zlib, payload.len() as u64).unwrap(), payload);
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(payload).unwrap();
        let gzip = gzip.finish().unwrap();
        assert_eq!(decode_unreal_pak_block("Gzip", &gzip, payload.len() as u64).unwrap(), payload);
        let lz4 = lz4_flex::block::compress(payload);
        assert_eq!(decode_unreal_pak_block("LZ4", &lz4, payload.len() as u64).unwrap(), payload);
        let zstd = zstd::stream::encode_all(payload.as_slice(), 1).unwrap();
        assert_eq!(decode_unreal_pak_block("Zstd", &zstd, payload.len() as u64).unwrap(), payload);
    }

    #[test]
    fn rejects_unsupported_oodle_and_oversized_unreal_pak_blocks() {
        assert!(decode_unreal_pak_block("Oodle", b"data", 4).is_err());
        assert!(decode_unreal_pak_block("Zlib", b"data", 64 * 1024 * 1024 + 1).is_err());
    }


    #[test]
    fn extracts_compressed_unreal_pak_v9_zlib_entries_and_rolls_back_hash_failures() {
        let payload = b"end-to-end compressed Unreal PAK extraction fixture";
        let pack = temp_file("unreal-pak-zlib-extract", &unreal_pak_compressed_v9_fixture(payload, false));
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let output = std::env::temp_dir().join(format!("reconstruction-pak-zlib-output-{nonce}"));
        let report = extract_unreal_pak(&pack, &output, &ExtractionOptions::default()).unwrap();
        assert_eq!(report.files_extracted, 1);
        assert_eq!(report.bytes_extracted, payload.len() as u64);
        assert_eq!(fs::read(output.join("Content/Compressed.uasset")).unwrap(), payload);
        fs::remove_dir_all(&output).unwrap();
        fs::remove_file(&pack).unwrap();

        let bad_pack = temp_file(
            "unreal-pak-zlib-bad-hash",
            &unreal_pak_compressed_v9_fixture(payload, true),
        );
        let bad_output = std::env::temp_dir().join(format!("reconstruction-pak-zlib-bad-{nonce}"));
        assert!(extract_unreal_pak(&bad_pack, &bad_output, &ExtractionOptions::default()).is_err());
        assert!(!bad_output.exists());
        fs::remove_file(bad_pack).unwrap();
    }

    #[test]
    fn extracts_unreal_pak_stored_entries_and_verifies_payload_sha1() {
        for version in [1, 2, 3, 8, 9] {
            let payload = b"unreal pak stored payload";
            let pack = temp_file("unreal-pak-extract", &unreal_pak_raw_fixture(version, "Content/Test.uasset", payload));
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let output = std::env::temp_dir().join(format!("reconstruction-pak-output-{version}-{nonce}"));
            let report = extract_unreal_pak(&pack, &output, &ExtractionOptions::default()).unwrap();
            assert_eq!(report.files_extracted, 1);
            assert_eq!(report.bytes_extracted, payload.len() as u64);
            assert_eq!(fs::read(output.join("Content/Test.uasset")).unwrap(), payload);
            fs::remove_dir_all(output).unwrap();
            fs::remove_file(pack).unwrap();
        }
    }

    #[test]
    fn extracts_unreal_pak_v8a_and_v9_stored_entries() {
        for version in [8, 9] {
            let payload = b"modern classic pak stored payload";
            let pack = temp_file("unreal-pak-modern-extract", &unreal_pak_raw_fixture(version, "Content/Modern.uasset", payload));
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let output = std::env::temp_dir().join(format!("reconstruction-pak-modern-output-{version}-{nonce}"));
            let report = extract_unreal_pak(&pack, &output, &ExtractionOptions::default()).unwrap();
            assert_eq!(report.files_extracted, 1);
            assert_eq!(fs::read(output.join("Content/Modern.uasset")).unwrap(), payload);
            fs::remove_dir_all(output).unwrap();
            fs::remove_file(pack).unwrap();
        }
    }

    #[test]
    fn extracts_unreal_pak_v10_v11_encoded_stored_entries() {
        for version in [10, 11] {
            let payload = b"modern pak fixture";
            let pack = temp_file("unreal-pak-modern-extract", &unreal_pak_modern_fixture(version));
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let output = std::env::temp_dir().join(format!("reconstruction-pak-modern-output-{version}-{nonce}"));
            let report = extract_unreal_pak(&pack, &output, &ExtractionOptions::default()).unwrap();
            assert_eq!(report.files_extracted, 1);
            assert_eq!(report.bytes_extracted, payload.len() as u64);
            assert_eq!(fs::read(output.join("Content/Test.uasset")).unwrap(), payload);
            fs::remove_dir_all(output).unwrap();
            fs::remove_file(pack).unwrap();
        }
    }

    #[test]
    fn rejects_unreal_pak_path_traversal_and_removes_partial_output_on_hash_failure() {
        let traversal = temp_file("unreal-pak-traversal", &unreal_pak_raw_fixture(3, "../outside.bin", b"DATA"));
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let traversal_output = std::env::temp_dir().join(format!("reconstruction-pak-rejected-{nonce}"));
        assert!(extract_unreal_pak(&traversal, &traversal_output, &ExtractionOptions::default()).is_err());
        assert!(!traversal_output.exists());
        fs::remove_file(traversal).unwrap();

        let mut bytes = unreal_pak_raw_fixture(3, "Content/Test.bin", b"DATA");
        bytes[64 + 53] ^= 0x01;
        let corrupted = temp_file("unreal-pak-corrupt-payload", &bytes);
        let corrupt_output = std::env::temp_dir().join(format!("reconstruction-pak-corrupt-{nonce}"));
        assert!(extract_unreal_pak(&corrupted, &corrupt_output, &ExtractionOptions::default()).is_err());
        assert!(!corrupt_output.exists());
        fs::remove_file(corrupted).unwrap();
    }

    #[test]
    fn rejects_unreal_pak_local_header_mismatch_before_creating_output() {
        let mut bytes = unreal_pak_raw_fixture(3, "Content/Test.bin", b"DATA");
        bytes[64 + 8] ^= 0x01;
        let pack = temp_file("unreal-pak-local-header-mismatch", &bytes);
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let output = std::env::temp_dir().join(format!("reconstruction-pak-header-rejected-{nonce}"));
        assert!(extract_unreal_pak(&pack, &output, &ExtractionOptions::default()).is_err());
        assert!(!output.exists());
        fs::remove_file(pack).unwrap();
    }

    #[test]
    fn refuses_compressed_unreal_pak_entries_without_creating_output() {
        let pack = temp_file("unreal-pak-compressed", &unreal_pak_index_fixture(3, true));
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let output = std::env::temp_dir().join(format!("reconstruction-pak-compressed-{nonce}"));
        assert!(extract_unreal_pak(&pack, &output, &ExtractionOptions::default()).is_err());
        assert!(!output.exists());
        fs::remove_file(pack).unwrap();
    }



    fn unreal_pak_index_fixture(version: u32, compressed: bool) -> Vec<u8> {
        unreal_pak_index_fixture_variant(version, compressed, false)
    }

    fn unreal_pak_index_fixture_variant(version: u32, compressed: bool, v8b: bool) -> Vec<u8> {
        use sha1::{Digest, Sha1};
        let mut index = Vec::new();
        pak_write_fstring("../../../Test/", &mut index);
        index.extend_from_slice(&1_i32.to_le_bytes());
        pak_write_fstring("Content/Test.uasset", &mut index);
        index.extend_from_slice(&16_i64.to_le_bytes());
        index.extend_from_slice(&(if compressed { 16_i64 } else { 32_i64 }).to_le_bytes());
        index.extend_from_slice(&32_i64.to_le_bytes());
        if version == 8 && !v8b {
            index.push(if compressed { 1 } else { 0 });
        } else {
            index.extend_from_slice(&(if compressed { 1_i32 } else { 0_i32 }).to_le_bytes());
        }
        if version == 1 {
            index.extend_from_slice(&123_i64.to_le_bytes());
        }
        index.extend_from_slice(&[0x55; 20]);
        if version >= 3 {
            if compressed {
                index.extend_from_slice(&1_i32.to_le_bytes());
                let block_start = if version == 8 && !v8b { 70_i64 } else { 73_i64 };
                index.extend_from_slice(&block_start.to_le_bytes());
                index.extend_from_slice(&(block_start + 16).to_le_bytes());
            }
            index.push(0);
            index.extend_from_slice(&65536_u32.to_le_bytes());
        }

        let index_offset = 128_u64;
        let footer_offset = index_offset + index.len() as u64;
        let hash = Sha1::digest(&index);
        let mut bytes = vec![0x41; index_offset as usize];
        bytes.extend_from_slice(&index);
        if version >= 7 {
            bytes.extend_from_slice(&[0x11; 16]);
            bytes.push(0);
        } else if version >= 4 {
            bytes.push(0);
        }
        bytes.extend_from_slice(&UNREAL_PAK_MAGIC.to_le_bytes());
        bytes.extend_from_slice(&version.to_le_bytes());
        bytes.extend_from_slice(&index_offset.to_le_bytes());
        bytes.extend_from_slice(&(index.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&hash);
        if version == 8 {
            let methods: &[&str] = if v8b {
                &["Zlib", "Gzip", "Oodle", "LZ4", "Zstd"]
            } else {
                &["Zlib", "Gzip", "Oodle", "LZ4"]
            };
            for method in methods {
                let mut slot = [0_u8; 32];
                slot[..method.len()].copy_from_slice(method.as_bytes());
                bytes.extend_from_slice(&slot);
            }
        } else if version == 9 {
            bytes.push(0); // bIndexIsFrozen
            for method in ["Zlib", "Gzip", "Oodle", "LZ4", "Zstd"] {
                let mut slot = [0_u8; 32];
                slot[..method.len()].copy_from_slice(method.as_bytes());
                bytes.extend_from_slice(&slot);
            }
        }
        assert!(bytes.len() as u64 >= footer_offset);
        bytes
    }

    #[test]
    fn reads_utf16_unreal_pak_fstrings() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(-2_i32).to_le_bytes());
        bytes.extend_from_slice(&[0xE9, 0x00, 0x00, 0x00]);
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        assert_eq!(pak_read_fstring(&mut cursor).unwrap(), "é");
        assert_eq!(cursor.position(), bytes.len() as u64);
    }

    #[test]
    fn decodes_classic_unreal_pak_index_and_verifies_sha1() {
        for version in [2, 7] {
            let bytes = unreal_pak_index_fixture(version, false);
            let path = temp_file("unreal-pak-index", &bytes);
            let index = inspect_unreal_pak_index(&path).unwrap();
            fs::remove_file(path).unwrap();
            assert_eq!(index.version, version);
            assert_eq!(index.mount_point, "../../../Test/");
            assert_eq!(index.entry_count, 1);
            assert_eq!(index.entries[0].path, "Content/Test.uasset");
            assert_eq!(index.entries[0].offset, 16);
            assert_eq!(index.entries[0].payload_offset, if version == 1 { 72 } else if version == 2 { 64 } else { 69 });
            assert_eq!(index.entries[0].uncompressed_size, 32);
            assert_eq!(index.entries[0].sha1, "55".repeat(20));
            assert!(index.index_sha1_verified);
            assert_eq!(index.trailing_bytes, 0);
        }
    }

    #[test]
    fn decodes_unreal_pak_v8a_and_v9_classic_indexes() {
        for version in [8, 9] {
            let bytes = unreal_pak_index_fixture(version, false);
            let path = temp_file("unreal-pak-modern-classic-index", &bytes);
            let index = inspect_unreal_pak_index(&path).unwrap();
            fs::remove_file(path).unwrap();
            assert_eq!(index.version, version);
            assert_eq!(index.entries[0].compression_index_width, if version == 8 { 1 } else { 4 });
            assert_eq!(index.entries[0].compression_method_index, 0);
            assert_eq!(index.entries[0].compression_method, None);
            assert!(index.index_sha1_verified);
        }
    }

    #[test]
    fn decodes_unreal_pak_v8b_five_method_footer_and_u32_slots() {
        let bytes = unreal_pak_index_fixture_variant(8, true, true);
        let path = temp_file("unreal-pak-v8b", &bytes);
        let footer = inspect_unreal_pak_footer(&path).unwrap();
        let index = inspect_unreal_pak_index(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(footer.compression_methods.len(), 5);
        assert_eq!(footer.compression_index_width, Some(4));
        assert_eq!(index.entries[0].compression_index_width, 4);
        assert_eq!(index.entries[0].compression_method.as_deref(), Some("Zlib"));
    }

    #[test]
    fn resolves_unreal_pak_v8_compression_method_names_and_rejects_bad_slots() {
        use sha1::Digest as _;
        let mut bytes = unreal_pak_index_fixture(8, true);
        let path = temp_file("unreal-pak-v8-method", &bytes);
        let index = inspect_unreal_pak_index(&path).unwrap();
        assert_eq!(index.entries[0].compression_method.as_deref(), Some("Zlib"));
        assert_eq!(index.entries[0].compression_method_index, 1);
        fs::remove_file(path).unwrap();

        let index_offset = 128_usize;
        let mount_len = 4 + "../../../Test/".len() + 1;
        let path_len = 4 + "Content/Test.uasset".len() + 1;
        let method_index_offset = index_offset + mount_len + 4 + path_len + 24;
        bytes[method_index_offset] = 5;
        let footer_magic = bytes.len() - 189;
        let digest = sha1::Sha1::digest(&bytes[index_offset..footer_magic]);
        bytes[footer_magic + 17 + 24..footer_magic + 17 + 44].copy_from_slice(&digest);
        let path = temp_file("unreal-pak-v8-bad-slot", &bytes);
        assert!(inspect_unreal_pak_index(&path).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_frozen_unreal_pak_v9_index() {
        let mut bytes = unreal_pak_index_fixture(9, false);
        let footer_magic = bytes.len() - 222;
        bytes[footer_magic + 17 + 44] = 1;
        let path = temp_file("unreal-pak-v9-frozen", &bytes);
        assert_eq!(inspect_unreal_pak_footer(&path).unwrap().frozen_index, Some(true));
        assert!(inspect_unreal_pak_index(&path).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn decodes_unreal_pak_v1_timestamp_and_v5_relative_compression_blocks() {
        let bytes = unreal_pak_index_fixture(1, false);
        let path = temp_file("unreal-pak-v1-index", &bytes);
        let index = inspect_unreal_pak_index(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(index.entries[0].timestamp, Some(123));
        assert!(index.entries[0].compression_blocks.is_empty());

        let bytes = unreal_pak_index_fixture(5, true);
        let path = temp_file("unreal-pak-v5-index", &bytes);
        let index = inspect_unreal_pak_index(&path).unwrap();
        fs::remove_file(path).unwrap();
        let block = &index.entries[0].compression_blocks[0];
        assert_eq!((block.start, block.end), (73, 89));
        assert_eq!((block.absolute_start, block.absolute_end), (89, 105));
    }

    #[test]
    fn rejects_encrypted_or_hash_mismatched_unreal_pak_indexes() {
        let mut bytes = unreal_pak_index_fixture(4, false);
        let path = temp_file("unreal-pak-index-hash", &bytes);
        bytes[128] ^= 0x20;
        fs::write(&path, &bytes).unwrap();
        assert!(inspect_unreal_pak_index(&path).is_err());
        fs::remove_file(path).unwrap();

        let mut bytes = unreal_pak_index_fixture(4, false);
        let magic_position = bytes.len() - 44;
        bytes[magic_position - 1] = 1;
        let path = temp_file("unreal-pak-index-encrypted", &bytes);
        assert!(inspect_unreal_pak_index(&path).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_unreal_pak_footer_with_index_outside_file() {
        let bytes = unreal_pak_footer_fixture(8, 120, 32, b"");
        let path = temp_file("unreal-pak-invalid-range", &bytes);
        assert!(matches!(
            inspect_unreal_pak_footer(&path),
            Err(FormatError::InvalidHeader { format: "Unreal PAK", .. })
        ));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_unreal_pak_unknown_version_and_short_file() {
        let bytes = unreal_pak_footer_fixture(99, 64, 32, b"");
        let path = temp_file("unreal-pak-version", &bytes);
        assert!(inspect_unreal_pak_footer(&path).is_err());
        fs::remove_file(path).unwrap();

        let path = temp_file("unreal-pak-short", b"PAK");
        assert!(matches!(inspect_unreal_pak_footer(&path), Err(FormatError::UnknownFormat)));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn inspects_unityfs_header_and_alignment() {
        let bytes = unityfs_fixture(7, 1, 12);
        let path = temp_file("unityfs", &bytes);
        let result = inspect_container(&path).unwrap();
        fs::remove_file(path).unwrap();
        let FormatInspection::UnityFs(header) = result else { panic!("expected UnityFS") };
        assert_eq!(header.format_version, 7);
        assert_eq!(header.engine_version, "2022.3.1f1");
        assert_eq!(header.actual_size, header.declared_size);
        assert_eq!(header.block_info_offset % 16, 0);
        assert!(!header.metadata_decoded);
    }

    #[test]
    fn aligns_unityfs_version_six_when_engine_version_requires_it() {
        let bytes = unityfs_fixture(6, 1, 12);
        let path = temp_file("unityfs-v6-alignment", &bytes);
        let result = inspect_container(&path).unwrap();
        fs::remove_file(path).unwrap();
        let FormatInspection::UnityFs(header) = result else { panic!("expected UnityFS") };
        assert_eq!(header.aligned_header_end, 64);
    }

    #[test]
    fn interprets_unityfs_0x200_padding_flag_by_engine_version() {
        assert_eq!(unity_engine_uses_0x200_padding("2019.4.8f1"), Some(true));
        assert_eq!(unity_engine_uses_0x200_padding("2020.3.33f1"), Some(true));
        assert_eq!(unity_engine_uses_0x200_padding("2020.3.34f1"), Some(false));
        assert_eq!(unity_engine_uses_0x200_padding("2021.3.1f1"), Some(true));
        assert_eq!(unity_engine_uses_0x200_padding("2021.3.2f1"), Some(false));
        assert_eq!(unity_engine_uses_0x200_padding("2022.1.0f1"), Some(true));
        assert_eq!(unity_engine_uses_0x200_padding("2022.1.1f1"), Some(false));
        assert_eq!(unity_engine_uses_0x200_padding("unknown"), None);
    }

    #[test]
    fn applies_unityfs_alignment_threshold_to_engine_version() {
        assert!(!unity_engine_version_requires_alignment("2019.4.14f1"));
        assert!(unity_engine_version_requires_alignment("2019.4.15f1"));
        assert!(unity_engine_version_requires_alignment("2020.1.0f1"));
        assert!(!unity_engine_version_requires_alignment("not-a-version"));
    }

    #[test]
    fn decodes_lz4_unityfs_block_table_and_node_index() {
        let mut info = Vec::new();
        info.extend_from_slice(&[0xAA; 16]);
        info.extend_from_slice(&1_u32.to_be_bytes());
        info.extend_from_slice(&4_u32.to_be_bytes());
        info.extend_from_slice(&4_u32.to_be_bytes());
        info.extend_from_slice(&0_u16.to_be_bytes());
        info.extend_from_slice(&1_u32.to_be_bytes());
        info.extend_from_slice(&0_u64.to_be_bytes());
        info.extend_from_slice(&4_u64.to_be_bytes());
        info.extend_from_slice(&0_u32.to_be_bytes());
        info.extend_from_slice(b"CAB-asset\0");

        let compressed = lz4_flex::block::compress(&info);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"UnityFS\0");
        bytes.extend_from_slice(&6_u32.to_be_bytes());
        bytes.extend_from_slice(b"2022.3\0");
        bytes.extend_from_slice(b"2022.3.1f1\0");
        bytes.extend_from_slice(&0_u64.to_be_bytes());
        bytes.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&(info.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&2_u32.to_be_bytes());
        // Unity 2022 aligns the data section to a 16-byte boundary even in format v6.
        let aligned_header_end = (bytes.len() + 15) & !15;
        bytes.resize(aligned_header_end, 0);
        bytes.extend_from_slice(&compressed);
        bytes.extend_from_slice(b"DATA");
        let size = bytes.len() as u64;
        let size_offset = 8 + 4 + 7 + 11;
        bytes[size_offset..size_offset + 8].copy_from_slice(&size.to_be_bytes());

        let path = temp_file("unityfs-lz4", &bytes);
        let result = inspect_container(&path).unwrap();
        fs::remove_file(path).unwrap();
        let FormatInspection::UnityFs(header) = result else { panic!("expected UnityFS") };
        assert!(header.metadata_decoded);
        assert_eq!(header.data_hash, Some("aa".repeat(16)));
        assert_eq!(header.blocks.len(), 1);
        assert_eq!(header.nodes.len(), 1);
        assert_eq!(header.nodes[0].path, "CAB-asset");
        assert_eq!(header.nodes[0].size, 4);
    }

    fn unityfs_extraction_fixture(payload: &[u8], compression_mode: u16, node_path: &str) -> Vec<u8> {
        let compressed = match compression_mode {
            0 => payload.to_vec(),
            1 => {
                use std::io::Write as _;
                let options = lzma_rust2::LzmaOptions::with_preset(2);
                let mut writer = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &options, true).unwrap();
                let properties = writer.props();
                writer.write_all(payload).unwrap();
                let raw = writer.finish().unwrap();
                let mut stream = vec![properties];
                stream.extend_from_slice(&options.dict_size.to_le_bytes());
                stream.extend_from_slice(&raw);
                stream
            }
            2 | 3 => lz4_flex::block::compress(payload),
            _ => panic!("unsupported test compression mode"),
        };
        let mut info = Vec::new();
        info.extend_from_slice(&[0xAA; 16]);
        info.extend_from_slice(&1_u32.to_be_bytes());
        info.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        info.extend_from_slice(&(compressed.len() as u32).to_be_bytes());
        info.extend_from_slice(&compression_mode.to_be_bytes());
        info.extend_from_slice(&1_u32.to_be_bytes());
        info.extend_from_slice(&0_u64.to_be_bytes());
        info.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        info.extend_from_slice(&0_u32.to_be_bytes());
        info.extend_from_slice(node_path.as_bytes());
        info.push(0);

        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"UnityFS\0");
        bytes.extend_from_slice(&6_u32.to_be_bytes());
        bytes.extend_from_slice(b"2022.3\0");
        bytes.extend_from_slice(b"2022.3.1f1\0");
        bytes.extend_from_slice(&0_u64.to_be_bytes());
        bytes.extend_from_slice(&(info.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&(info.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&0_u32.to_be_bytes());
        let aligned_header_end = (bytes.len() + 15) & !15;
        bytes.resize(aligned_header_end, 0);
        bytes.extend_from_slice(&info);
        bytes.extend_from_slice(&compressed);
        let size = bytes.len() as u64;
        let size_offset = 8 + 4 + 7 + 11;
        bytes[size_offset..size_offset + 8].copy_from_slice(&size.to_be_bytes());
        bytes
    }

    #[test]
    fn extracts_raw_lzma_and_lz4_unityfs_nodes() {
        for mode in [0_u16, 1, 2, 3] {
            let bundle = temp_file("unityfs-extract", &unityfs_extraction_fixture(b"DATA", mode, "assets/data.bin"));
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let output = std::env::temp_dir().join(format!("reconstruction-unityfs-output-{mode}-{nonce}"));
            let report = extract_unityfs(&bundle, &output, &ExtractionOptions::default()).unwrap();
            assert_eq!(report.files_extracted, 1);
            assert_eq!(report.bytes_extracted, 4);
            assert_eq!(fs::read(output.join("assets/data.bin")).unwrap(), b"DATA");
            assert!(!output.join(".reconstruction-blocks").exists());
            fs::remove_dir_all(output).unwrap();
            fs::remove_file(bundle).unwrap();
        }
    }

    #[test]
    fn rejects_trailing_bytes_after_unityfs_lzma_stream() {
        use std::io::Write as _;
        let options = lzma_rust2::LzmaOptions::with_preset(2);
        let mut writer = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &options, true).unwrap();
        let properties = writer.props();
        writer.write_all(b"DATA").unwrap();
        let raw = writer.finish().unwrap();
        let mut stream = vec![properties];
        stream.extend_from_slice(&options.dict_size.to_le_bytes());
        stream.extend_from_slice(&raw);
        stream.extend_from_slice(b"TRAILER");

        assert!(matches!(
            decode_unityfs_lzma_block(&stream, 4),
            Err(FormatError::InvalidHeader { .. })
        ));
    }

    #[test]
    fn rejects_unityfs_path_traversal_before_creating_output() {
        let bundle = temp_file("unityfs-traversal", &unityfs_extraction_fixture(b"DATA", 0, "../outside.bin"));
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let output = std::env::temp_dir().join(format!("reconstruction-unityfs-rejected-{nonce}"));
        assert!(extract_unityfs(&bundle, &output, &ExtractionOptions::default()).is_err());
        assert!(!output.exists());
        fs::remove_file(bundle).unwrap();
    }

    #[test]
    fn rejects_unityfs_block_table_outside_file() {
        let bytes = unityfs_fixture(6, 0, 0);
        let mut broken = bytes;
        let compressed_offset = 8 + 4 + 7 + 11 + 8;
        broken[compressed_offset..compressed_offset + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        let path = temp_file("unityfs-bad", &broken);
        assert!(matches!(inspect_container(&path), Err(FormatError::InvalidHeader { .. })));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn inspects_godot_pck_v3_metadata() {
        let mut bytes = b"GDPC".to_vec();
        for value in [3_u32, 4, 3, 1, 0] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.extend_from_slice(&64_u64.to_le_bytes());
        bytes.extend_from_slice(&128_u64.to_le_bytes());
        bytes.resize(256, 0);
        bytes[128..132].copy_from_slice(&0_u32.to_le_bytes());
        let path = temp_file("godot", &bytes);
        let result = inspect_container(&path).unwrap();
        fs::remove_file(path).unwrap();
        let FormatInspection::GodotPck(header) = result else { panic!("expected Godot PCK") };
        assert_eq!(header.pack_format_version, 3);
        assert_eq!(header.engine_version, "4.3.1");
        assert_eq!(header.directory_offset, Some(128));
        assert!(!header.directory_encrypted);
    }

    #[test]
    fn parses_godot_pck_v3_directory_entries_and_offsets() {
        let mut bytes = vec![0_u8; 256];
        bytes[0..4].copy_from_slice(b"GDPC");
        bytes[4..8].copy_from_slice(&3_u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&4_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&3_u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&0_u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&104_u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&128_u64.to_le_bytes());
        bytes[104..108].copy_from_slice(b"DATA");
        bytes[128..132].copy_from_slice(&1_u32.to_le_bytes());
        bytes[132..136].copy_from_slice(&16_u32.to_le_bytes());
        bytes[136..149].copy_from_slice(b"res://main.gd");
        bytes[152..160].copy_from_slice(&0_u64.to_le_bytes());
        bytes[160..168].copy_from_slice(&4_u64.to_le_bytes());
        bytes[168..184].copy_from_slice(&[0xAB; 16]);
        bytes[184..188].copy_from_slice(&0_u32.to_le_bytes());

        let path = temp_file("godot-entry", &bytes);
        let result = inspect_container(&path).unwrap();
        fs::remove_file(path).unwrap();
        let FormatInspection::GodotPck(header) = result else { panic!("expected Godot PCK") };
        assert_eq!(header.entries.len(), 1);
        assert_eq!(header.entries[0].path, "res://main.gd");
        assert_eq!(header.entries[0].absolute_offset, Some(104));
        assert_eq!(header.entries[0].size, 4);
        assert_eq!(header.entries[0].md5, "ab".repeat(16));
    }

    #[test]
    fn rejects_godot_entry_ranges_that_overlap_directory() {
        let mut bytes = vec![0_u8; 256];
        bytes[0..4].copy_from_slice(b"GDPC");
        bytes[4..8].copy_from_slice(&3_u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&4_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&3_u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&0_u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&104_u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&128_u64.to_le_bytes());
        bytes[128..132].copy_from_slice(&1_u32.to_le_bytes());
        bytes[132..136].copy_from_slice(&16_u32.to_le_bytes());
        bytes[136..149].copy_from_slice(b"res://main.gd");
        bytes[152..160].copy_from_slice(&24_u64.to_le_bytes());
        bytes[160..168].copy_from_slice(&8_u64.to_le_bytes());
        bytes[168..184].copy_from_slice(&[0; 16]);
        bytes[184..188].copy_from_slice(&0_u32.to_le_bytes());

        let path = temp_file("godot-overlap", &bytes);
        assert!(matches!(inspect_container(&path), Err(FormatError::InvalidHeader { .. })));
        fs::remove_file(path).unwrap();
    }

    fn godot_extract_fixture(entry_path: &str, payload: &[u8]) -> Vec<u8> {
        use md5::{Digest, Md5};
        let mut bytes = vec![0_u8; 256];
        bytes[0..4].copy_from_slice(b"GDPC");
        bytes[4..8].copy_from_slice(&3_u32.to_le_bytes());
        bytes[8..12].copy_from_slice(&4_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&3_u32.to_le_bytes());
        bytes[16..20].copy_from_slice(&1_u32.to_le_bytes());
        bytes[20..24].copy_from_slice(&0_u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&104_u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&128_u64.to_le_bytes());
        bytes[104..104 + payload.len()].copy_from_slice(payload);
        bytes[128..132].copy_from_slice(&1_u32.to_le_bytes());
        let path_bytes = entry_path.as_bytes();
        let padded_path_len = (path_bytes.len() + 3) & !3;
        bytes[132..136].copy_from_slice(&(padded_path_len as u32).to_le_bytes());
        bytes[136..136 + path_bytes.len()].copy_from_slice(path_bytes);
        bytes[152..160].copy_from_slice(&0_u64.to_le_bytes());
        bytes[160..168].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        let digest = Md5::digest(payload);
        bytes[168..184].copy_from_slice(&digest);
        bytes[184..188].copy_from_slice(&0_u32.to_le_bytes());
        bytes
    }

    #[test]
    fn extracts_godot_pck_and_verifies_md5() {
        let pack = temp_file("godot-extract", &godot_extract_fixture("res://main.gd", b"DATA"));
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let output = std::env::temp_dir().join(format!("reconstruction-pck-output-{nonce}"));
        let report = extract_godot_pck(&pack, &output, &ExtractionOptions::default()).unwrap();
        assert_eq!(report.files_extracted, 1);
        assert_eq!(report.bytes_extracted, 4);
        assert_eq!(fs::read(output.join("main.gd")).unwrap(), b"DATA");
        fs::remove_dir_all(output).unwrap();
        fs::remove_file(pack).unwrap();
    }

    #[test]
    fn rejects_godot_pck_path_traversal_before_creating_output() {
        let pack = temp_file("godot-traversal", &godot_extract_fixture("res://../outside.txt", b"DATA"));
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let output = std::env::temp_dir().join(format!("reconstruction-pck-rejected-{nonce}"));
        assert!(extract_godot_pck(&pack, &output, &ExtractionOptions::default()).is_err());
        assert!(!output.exists());
        fs::remove_file(pack).unwrap();
    }

    #[test]
    fn reports_encrypted_godot_directory_without_decrypting() {
        let mut bytes = b"GDPC".to_vec();
        for value in [2_u32, 4, 2, 0, 1] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.extend_from_slice(&16_u64.to_le_bytes());
        let path = temp_file("godot-encrypted", &bytes);
        let result = inspect_container(&path).unwrap();
        fs::remove_file(path).unwrap();
        let FormatInspection::GodotPck(header) = result else { panic!("expected Godot PCK") };
        assert!(header.directory_encrypted);
        assert!(!header.warnings.is_empty());
    }
}
