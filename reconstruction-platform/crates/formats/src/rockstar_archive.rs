//! Read-only, bounds-checked inspection of Rockstar archive headers.
//!
//! This first pass deliberately does not decrypt archive tables or extract
//! payloads. Encrypted metadata is reported as such, never guessed.

use serde::Serialize;
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use thiserror::Error;

const IMG_V3_MAGIC: u32 = 0xA94E_2A52;
const IMG_V3_HEADER_SIZE: u64 = 20;
const IMG_V3_ENTRY_SIZE: u16 = 16;
const RPF_TOC_OFFSET: u64 = 0x800;
const RPF_ENTRY_SIZE: u64 = 16;
const MAX_ARCHIVE_SIZE: u64 = 512 * 1024 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: u32 = 4_000_000;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RockstarArchiveKind {
    ImgV3,
    Rpf2,
    Rpf3,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RockstarArchiveReport {
    pub path: PathBuf,
    pub kind: RockstarArchiveKind,
    pub file_size: u64,
    pub entry_count: u32,
    pub toc_offset: u64,
    pub toc_size: u64,
    pub toc_encrypted: bool,
    pub entry_size: u16,
    pub structurally_valid: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Error)]
pub enum RockstarArchiveError {
    #[error("cannot read archive {path}: {source}")]
    Io { path: PathBuf, #[source] source: io::Error },
    #[error("archive is too large ({actual} bytes; limit {limit})")]
    TooLarge { actual: u64, limit: u64 },
    #[error("unrecognized Rockstar archive header")]
    UnknownFormat,
    #[error("unsupported Rockstar archive generation: {format}")]
    UnsupportedVersion { format: &'static str },
    #[error("invalid {format} archive: {reason}")]
    InvalidHeader { format: &'static str, reason: String },
}

fn read_exact_at(file: &mut File, path: &Path, offset: u64, bytes: &mut [u8]) -> Result<(), RockstarArchiveError> {
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(bytes))
        .map_err(|source| RockstarArchiveError::Io { path: path.to_path_buf(), source })
}

fn u16_le(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

fn u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn invalid(format: &'static str, reason: impl Into<String>) -> RockstarArchiveError {
    RockstarArchiveError::InvalidHeader { format, reason: reason.into() }
}

/// Inspect an IMG V3 or RPF2/RPF3/RPF7 archive header without decrypting or
/// extracting any content. All offsets and sizes are checked against the file.
pub fn inspect_rockstar_archive(path: impl AsRef<Path>) -> Result<RockstarArchiveReport, RockstarArchiveError> {
    let path = path.as_ref();
    let mut file = File::open(path).map_err(|source| RockstarArchiveError::Io {
        path: path.to_path_buf(), source,
    })?;
    let file_size = file.metadata().map_err(|source| RockstarArchiveError::Io {
        path: path.to_path_buf(), source,
    })?.len();

    if file_size > MAX_ARCHIVE_SIZE {
        return Err(RockstarArchiveError::TooLarge { actual: file_size, limit: MAX_ARCHIVE_SIZE });
    }
    if file_size < 4 {
        return Err(invalid("Rockstar", "file is shorter than a signature"));
    }

    let mut prefix = [0_u8; 20];
    let prefix_len = usize::try_from(file_size.min(20)).expect("bounded prefix length");
    read_exact_at(&mut file, path, 0, &mut prefix[..prefix_len])?;
    let magic = u32_le(&prefix[..4]);

    if magic == IMG_V3_MAGIC {
        if file_size < IMG_V3_HEADER_SIZE {
            return Err(invalid("IMG V3", "truncated 20-byte header"));
        }
        let version = u32_le(&prefix[4..8]);
        let entry_count = u32_le(&prefix[8..12]);
        let toc_size = u32_le(&prefix[12..16]) as u64;
        let entry_size = u16_le(&prefix[16..18]);

        if version != 3 {
            return Err(invalid("IMG V3", format!("expected version 3, found {version}")));
        }
        if entry_size != IMG_V3_ENTRY_SIZE {
            return Err(invalid("IMG V3", format!("expected 16-byte entries, found {entry_size}")));
        }
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(invalid("IMG V3", "entry count exceeds the safety limit"));
        }
        let minimum_table_size = u64::from(entry_count)
            .checked_mul(u64::from(entry_size))
            .ok_or_else(|| invalid("IMG V3", "entry table size overflow"))?;
        if toc_size < minimum_table_size {
            return Err(invalid("IMG V3", "declared table is smaller than the fixed entry array"));
        }
        let toc_end = IMG_V3_HEADER_SIZE.checked_add(toc_size)
            .ok_or_else(|| invalid("IMG V3", "table end offset overflow"))?;
        if toc_end > file_size {
            return Err(invalid("IMG V3", "declared table extends beyond end of file"));
        }

        return Ok(RockstarArchiveReport {
            path: path.to_path_buf(),
            kind: RockstarArchiveKind::ImgV3,
            file_size,
            entry_count,
            toc_offset: IMG_V3_HEADER_SIZE,
            toc_size,
            toc_encrypted: false,
            entry_size,
            structurally_valid: true,
            warnings: vec![
                "Header and table bounds validated; entry records and filenames are not decoded in this pass.".into(),
                "IMG V3 payload offsets use 2048-byte blocks; payload extraction is not yet enabled.".into(),
            ],
        });
    }

    let kind = match &prefix[..4] {
        b"RPF2" => RockstarArchiveKind::Rpf2,
        b"RPF3" => RockstarArchiveKind::Rpf3,
        b"RPF7" => return Err(RockstarArchiveError::UnsupportedVersion { format: "RPF7" }),
        _ => return Err(RockstarArchiveError::UnknownFormat),
    };
    if file_size < 20 {
        return Err(invalid("RPF", "truncated 20-byte header"));
    }

    let toc_size = u32_le(&prefix[4..8]) as u64;
    let entry_count = u32_le(&prefix[8..12]);
    let encryption_tag = u32_le(&prefix[16..20]);
    if entry_count > MAX_ARCHIVE_ENTRIES {
        return Err(invalid("RPF", "entry count exceeds the safety limit"));
    }
    let minimum_table_size = u64::from(entry_count).checked_mul(RPF_ENTRY_SIZE)
        .ok_or_else(|| invalid("RPF", "entry table size overflow"))?;
    if toc_size < minimum_table_size {
        return Err(invalid("RPF", "declared TOC is smaller than the fixed entry array"));
    }
    let toc_end = RPF_TOC_OFFSET.checked_add(toc_size)
        .ok_or_else(|| invalid("RPF", "TOC end offset overflow"))?;
    if toc_end > file_size {
        return Err(invalid("RPF", "declared TOC extends beyond end of file"));
    }

    let encrypted = encryption_tag != 0;
    let mut warnings = vec![
        "Header and TOC bounds validated; TOC entries, directory hierarchy and payloads are not decoded in this pass.".into(),
    ];
    if encrypted {
        warnings.push(format!(
            "TOC encryption marker is non-zero (0x{encryption_tag:08x}); encrypted metadata was left untouched."
        ));
    } else if matches!(kind, RockstarArchiveKind::Rpf3) {
        warnings.push("RPF3 filenames are hash-based; original paths cannot be inferred from this header alone.".into());
    }

    Ok(RockstarArchiveReport {
        path: path.to_path_buf(),
        kind,
        file_size,
        entry_count,
        toc_offset: RPF_TOC_OFFSET,
        toc_size,
        toc_encrypted: encrypted,
        entry_size: RPF_ENTRY_SIZE as u16,
        structurally_valid: true,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, time::{SystemTime, UNIX_EPOCH}};

    fn temp_file(bytes: &[u8]) -> PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("remakers-rockstar-{nonce}.bin"));
        fs::write(&path, bytes).unwrap();
        path
    }

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn inspects_empty_img_v3_and_checks_table_location() {
        let mut bytes = vec![0; 20];
        put_u32(&mut bytes, 0, IMG_V3_MAGIC);
        put_u32(&mut bytes, 4, 3);
        put_u32(&mut bytes, 8, 0);
        put_u32(&mut bytes, 12, 0);
        put_u16(&mut bytes, 16, 16);
        let path = temp_file(&bytes);
        let report = inspect_rockstar_archive(&path).unwrap();
        assert_eq!(report.kind, RockstarArchiveKind::ImgV3);
        assert_eq!(report.entry_count, 0);
        assert_eq!(report.toc_offset, 20);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_img_v3_table_past_eof() {
        let mut bytes = vec![0; 20];
        put_u32(&mut bytes, 0, IMG_V3_MAGIC);
        put_u32(&mut bytes, 4, 3);
        put_u32(&mut bytes, 12, 64);
        put_u16(&mut bytes, 16, 16);
        let path = temp_file(&bytes);
        assert!(inspect_rockstar_archive(&path).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn inspects_rpf3_and_reports_encrypted_toc_without_decrypting() {
        let mut bytes = vec![0; 0x800 + 16];
        bytes[..4].copy_from_slice(b"RPF3");
        put_u32(&mut bytes, 4, 16);
        put_u32(&mut bytes, 8, 1);
        put_u32(&mut bytes, 16, 0x1234);
        let path = temp_file(&bytes);
        let report = inspect_rockstar_archive(&path).unwrap();
        assert_eq!(report.kind, RockstarArchiveKind::Rpf3);
        assert_eq!(report.entry_count, 1);
        assert!(report.toc_encrypted);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn inspects_empty_rpf2_header() {
        let mut bytes = vec![0; 0x800];
        bytes[..4].copy_from_slice(b"RPF2");
        put_u32(&mut bytes, 4, 0);
        put_u32(&mut bytes, 8, 0);
        let path = temp_file(&bytes);
        let report = inspect_rockstar_archive(&path).unwrap();
        assert_eq!(report.kind, RockstarArchiveKind::Rpf2);
        assert_eq!(report.entry_count, 0);
        assert_eq!(report.toc_offset, 0x800);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn recognizes_but_does_not_parse_rpf7() {
        let mut bytes = vec![0; 20];
        bytes[..4].copy_from_slice(b"RPF7");
        let path = temp_file(&bytes);
        assert!(matches!(
            inspect_rockstar_archive(&path),
            Err(RockstarArchiveError::UnsupportedVersion { format: "RPF7" })
        ));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_rpf_toc_outside_file() {
        let mut bytes = vec![0; 20];
        bytes[..4].copy_from_slice(b"RPF2");
        put_u32(&mut bytes, 4, 16);
        put_u32(&mut bytes, 8, 1);
        let path = temp_file(&bytes);
        assert!(inspect_rockstar_archive(&path).is_err());
        fs::remove_file(path).unwrap();
    }
}
