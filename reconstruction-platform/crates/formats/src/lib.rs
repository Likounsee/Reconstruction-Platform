//! Bounded, read-only inspectors for game container headers.
//! This crate never executes game data or attempts to defeat encryption/DRM.

use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use thiserror::Error;

const MAX_STRING_BYTES: usize = 4096;
const MAX_HEADER_BYTES: u64 = 1024 * 1024;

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
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GodotPckHeader {
    pub pack_format_version: u32,
    pub engine_version: String,
    pub flags: Option<u32>,
    pub file_base: Option<u64>,
    pub directory_offset: Option<u64>,
    pub directory_encrypted: bool,
    pub actual_size: u64,
    pub warnings: Vec<String>,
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

fn read_u32_be(file: &mut File, path: &Path, format: &'static str) -> Result<u32, FormatError> {
    let mut bytes = [0; 4];
    file.read_exact(&mut bytes).map_err(|e| io_error(path, e))?;
    Ok(u32::from_be_bytes(bytes))
}

fn read_u64_be(file: &mut File, path: &Path, format: &'static str) -> Result<u64, FormatError> {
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

fn inspect_unity_fs(path: &Path, mut file: File, actual_size: u64) -> Result<FormatInspection, FormatError> {
    let signature = read_cstring(&mut file, path, "UnityFS")?;
    if signature != "UnityFS" {
        return Err(FormatError::UnknownFormat);
    }

    let format_version = read_u32_be(&mut file, path, "UnityFS")?;
    if !(6..=8).contains(&format_version) {
        return Err(FormatError::UnsupportedVersion { format: "UnityFS", version: format_version });
    }

    let player_version = read_cstring(&mut file, path, "UnityFS")?;
    let engine_version = read_cstring(&mut file, path, "UnityFS")?;
    let declared_size = read_u64_be(&mut file, path, "UnityFS")?;
    let compressed_blocks_info_size = read_u32_be(&mut file, path, "UnityFS")?;
    let uncompressed_blocks_info_size = read_u32_be(&mut file, path, "UnityFS")?;
    let flags = read_u32_be(&mut file, path, "UnityFS")?;

    let raw_header_end = file.stream_position().map_err(|e| io_error(path, e))?;
    let aligned_header_end = if format_version >= 7 {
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
    if block_info_end > actual_size {
        return Err(FormatError::InvalidHeader {
            format: "UnityFS", reason: "block table range extends beyond end of file".into(),
        });
    }

    let mut warnings = Vec::new();
    if declared_size != actual_size {
        warnings.push(format!("declared bundle size ({declared_size}) differs from actual size ({actual_size})"));
    }
    if flags & 0x3f > 4 {
        warnings.push(format!("unknown block-table compression mode {}", flags & 0x3f));
    }
    if flags & 0x200 != 0 || flags & 0x400 != 0 || flags & 0x1000 != 0 {
        warnings.push("header advertises a flag associated with padding or encryption; no decryption is attempted".into());
    }
    if uncompressed_blocks_info_size > 64 * 1024 * 1024 {
        warnings.push("declared uncompressed block-table size exceeds the 64 MiB inspection limit".into());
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
    let mut warnings = Vec::new();
    if let Some(offset) = directory_offset {
        if offset >= actual_size {
            return Err(FormatError::InvalidHeader {
                format: "Godot PCK",
                reason: "directory offset points beyond the file".into(),
            });
        }
    }
    if directory_encrypted {
        warnings.push("PCK directory is marked encrypted; inspection does not attempt decryption".into());
    }
    if pack_format_version == 4 && directory_encrypted {
        warnings.push("PCK v4 may include an encryption salt; the directory layout is not parsed".into());
    }

    Ok(FormatInspection::GodotPck(GodotPckHeader {
        pack_format_version,
        engine_version: format!("{major}.{minor}.{patch}"),
        flags,
        file_base,
        directory_offset,
        directory_encrypted,
        actual_size,
        warnings,
    }))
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
        if version >= 7 {
            while bytes.len() % 16 != 0 { bytes.push(0); }
        }
        bytes.resize(bytes.len() + compressed_size as usize, 0);
        let len = bytes.len() as u64;
        let size_offset = 8 + 4 + 7 + 11;
        bytes[size_offset..size_offset + 8].copy_from_slice(&len.to_be_bytes());
        bytes
    }

    #[test]
    fn inspects_unityfs_header_and_alignment() {
        let bytes = unityfs_fixture(7, 0, 12);
        let path = temp_file("unityfs", &bytes);
        let result = inspect_container(&path).unwrap();
        fs::remove_file(path).unwrap();
        let FormatInspection::UnityFs(header) = result else { panic!("expected UnityFS") };
        assert_eq!(header.format_version, 7);
        assert_eq!(header.engine_version, "2022.3.1f1");
        assert_eq!(header.actual_size, header.declared_size);
        assert_eq!(header.block_info_offset % 16, 0);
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
        for value in [3_u32, 4, 3, 1, 0, 64, 128] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.resize(256, 0);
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
