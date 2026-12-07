//! Bounded, read-only inspectors for game container headers.
//! This crate never executes game data or attempts to defeat encryption/DRM.

mod unity_serialized;
pub use unity_serialized::{inspect_unity_serialized_file, read_unity_serialized_objects, read_unity_serialized_object_payload, MetadataEndianness, UnityExternalReference, UnityScriptTypeReference, UnitySerializedFileError, UnitySerializedFileHeader, UnitySerializedFileObjects, UnitySerializedObject, UnitySerializedType, UnitySharedTypeTree, UnityTypeTreeNode};

mod unity_payload;
pub use unity_payload::{read_unity_object_decoded_data, scan_unity_object_references, UnityObjectBinaryProperty, UnityObjectDecodedData, UnityObjectProperty, UnityObjectReference, UnityObjectReferenceScan, UnityPayloadError, UnityReferenceScan, UnityScalarValue};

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

/// Validated common prefix of an Unreal Engine PAK footer.
/// Version-specific fields after the common 44-byte prefix are deliberately
/// left opaque until their exact layout is selected by the format version.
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
            valid.push(UnrealPakFooter {
                version,
                footer_offset,
                version_prefix_size: version_prefix_size as u32,
                index_offset,
                index_size,
                index_sha1,
                common_prefix_size: UNREAL_PAK_COMMON_FOOTER_BYTES as u32,
                bytes_after_common_prefix: actual_size - (scan_start + magic_position as u64 + UNREAL_PAK_COMMON_FOOTER_BYTES as u64),
                index_range_valid: true,
                index_encrypted,
                encryption_key_guid,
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
        let bytes = unreal_pak_footer_fixture(11, 64, 32, b"SIGNATURE");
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
        assert_eq!(footer.bytes_after_common_prefix, 9);
        assert_eq!(footer.index_encrypted, Some(true));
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
