//! Read-only inspection and conservative extraction for Rockstar archives.
//!
//! IMG V3 extraction supports ordinary (non-RSC) entries from unencrypted
//! archives. RSC payloads and encrypted IMG/RPF tables are deliberately skipped.

use serde::Serialize;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
};
use thiserror::Error;

const IMG_V3_MAGIC: u32 = 0xA94E_2A52;
const IMG_V3_HEADER_SIZE: u64 = 20;
const IMG_V3_ENTRY_SIZE: usize = 16;
const RPF_TOC_OFFSET: u64 = 0x800;
const RPF_ENTRY_SIZE: u64 = 16;
const BLOCK_SIZE: u64 = 2048;
const MAX_ARCHIVE_SIZE: u64 = 512 * 1024 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: u32 = 4_000_000;
const MAX_IMG_DIRECTORY_SIZE: u64 = 128 * 1024 * 1024;
const MAX_ENTRY_SIZE: u64 = 512 * 1024 * 1024;
const MAX_TOTAL_EXTRACTED: u64 = 8 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RockstarArchiveKind { ImgV3, Rpf2, Rpf3 }

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RockstarArchiveEntry {
    pub name: String,
    pub size_bytes: u64,
    pub resource_type: u32,
    pub offset_block: u32,
    pub used_blocks: u16,
    pub padding: u16,
    pub is_rsc: bool,
    pub data_offset: u64,
    pub data_range_valid: bool,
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
    pub entries: Vec<RockstarArchiveEntry>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RockstarImgExtractionReport {
    pub archive: PathBuf,
    pub output: PathBuf,
    pub extracted_files: usize,
    pub skipped_rsc_files: usize,
    pub extracted_bytes: u64,
    pub skipped: Vec<String>,
}

#[derive(Debug, Error)]
pub enum RockstarArchiveError {
    #[error("cannot read archive {path}: {source}")]
    Io { path: PathBuf, #[source] source: io::Error },
    #[error("archive is too large ({actual} bytes; limit {limit})")]
    TooLarge { actual: u64, limit: u64 },
    #[error("unrecognized Rockstar archive header (encrypted IMG headers are not supported yet)")]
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

fn u16_le(bytes: &[u8]) -> u16 { u16::from_le_bytes([bytes[0], bytes[1]]) }
fn u32_le(bytes: &[u8]) -> u32 { u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) }

fn invalid(format: &'static str, reason: impl Into<String>) -> RockstarArchiveError {
    RockstarArchiveError::InvalidHeader { format, reason: reason.into() }
}

fn read_img_v3(path: &Path, file: &mut File, file_size: u64, prefix: &[u8; 20]) -> Result<RockstarArchiveReport, RockstarArchiveError> {
    let version = u32_le(&prefix[4..8]);
    let entry_count = u32_le(&prefix[8..12]);
    let toc_size = u32_le(&prefix[12..16]) as u64;
    let entry_size = u16_le(&prefix[16..18]);

    if version != 3 { return Err(invalid("IMG V3", format!("expected version 3, found {version}"))); }
    if entry_size as usize != IMG_V3_ENTRY_SIZE {
        return Err(invalid("IMG V3", format!("expected 16-byte entries, found {entry_size}")));
    }
    if entry_count > MAX_ARCHIVE_ENTRIES { return Err(invalid("IMG V3", "entry count exceeds the safety limit")); }
    if toc_size > MAX_IMG_DIRECTORY_SIZE { return Err(invalid("IMG V3", "directory exceeds the 128 MiB safety limit")); }

    let descriptor_bytes = u64::from(entry_count).checked_mul(IMG_V3_ENTRY_SIZE as u64)
        .ok_or_else(|| invalid("IMG V3", "descriptor table size overflow"))?;
    if toc_size < descriptor_bytes { return Err(invalid("IMG V3", "directory is smaller than the fixed descriptor array")); }
    let toc_end = IMG_V3_HEADER_SIZE.checked_add(toc_size)
        .ok_or_else(|| invalid("IMG V3", "directory end offset overflow"))?;
    if toc_end > file_size { return Err(invalid("IMG V3", "directory extends beyond end of file")); }

    let mut directory = vec![0_u8; usize::try_from(toc_size).map_err(|_| invalid("IMG V3", "directory size cannot fit memory"))?];
    read_exact_at(file, path, IMG_V3_HEADER_SIZE, &mut directory)?;
    let names = &directory[descriptor_bytes as usize..];
    let mut name_cursor = 0_usize;
    let mut entries = Vec::new();
    entries.try_reserve(entry_count as usize).map_err(|_| invalid("IMG V3", "unable to allocate entry list"))?;

    for index in 0..entry_count as usize {
        let start = index * IMG_V3_ENTRY_SIZE;
        let descriptor = &directory[start..start + IMG_V3_ENTRY_SIZE];
        let raw_size_or_flags = u32_le(&descriptor[0..4]);
        let resource_type = u32_le(&descriptor[4..8]);
        let offset_block = u32_le(&descriptor[8..12]);
        let used_blocks = u16_le(&descriptor[12..14]);
        let padding = u16_le(&descriptor[14..16]);
        let is_rsc = raw_size_or_flags & 0x8000_0000 != 0;
        let size_bytes = if is_rsc { 0 } else { u64::from(raw_size_or_flags) };
        let name_tail = names.get(name_cursor..).ok_or_else(|| invalid("IMG V3", "filename table cursor overflow"))?;
        let name_end = name_tail.iter().position(|byte| *byte == 0)
            .ok_or_else(|| invalid("IMG V3", format!("filename {index} is not NUL-terminated")))?;
        if name_end == 0 { return Err(invalid("IMG V3", format!("filename {index} is empty"))); }
        let name = std::str::from_utf8(&name_tail[..name_end])
            .map_err(|_| invalid("IMG V3", format!("filename {index} is not valid UTF-8")))?.to_owned();
        name_cursor = name_cursor.checked_add(name_end + 1).ok_or_else(|| invalid("IMG V3", "filename cursor overflow"))?;

        let data_offset = u64::from(offset_block).checked_mul(BLOCK_SIZE)
            .ok_or_else(|| invalid("IMG V3", format!("entry {name:?} offset overflow")))?;
        let stored_size = u64::from(used_blocks).checked_mul(BLOCK_SIZE)
            .ok_or_else(|| invalid("IMG V3", format!("entry {name:?} block count overflow")))?;
        let data_end = data_offset.checked_add(stored_size)
            .ok_or_else(|| invalid("IMG V3", format!("entry {name:?} data range overflow")))?;
        let data_range_valid = data_offset >= toc_end && data_end <= file_size
            && (is_rsc || size_bytes <= stored_size);
        if !data_range_valid {
            return Err(invalid("IMG V3", format!("entry {name:?} points outside archive data or has inconsistent size")));
        }
        entries.push(RockstarArchiveEntry {
            name, size_bytes, resource_type, offset_block, used_blocks, padding,
            is_rsc, data_offset, data_range_valid,
        });
    }

    if names[name_cursor..].iter().any(|byte| *byte != 0) {
        return Err(invalid("IMG V3", "filename table contains unexpected non-zero trailing bytes"));
    }

    Ok(RockstarArchiveReport {
        path: path.to_path_buf(), kind: RockstarArchiveKind::ImgV3, file_size,
        entry_count, toc_offset: IMG_V3_HEADER_SIZE, toc_size, toc_encrypted: false,
        entry_size, structurally_valid: true, entries,
        warnings: vec![
            "IMG V3 filenames and descriptors were decoded.".into(),
            "RSC resources are listed but not extracted; ordinary files can be extracted with extract-gta4-img.".into(),
        ],
    })
}

/// Inspect IMG V3 and RPF2/RPF3 archive metadata. IMG V3 directory entries and
/// filenames are decoded when the header is unencrypted.
pub fn inspect_rockstar_archive(path: impl AsRef<Path>) -> Result<RockstarArchiveReport, RockstarArchiveError> {
    let path = path.as_ref();
    let mut file = File::open(path).map_err(|source| RockstarArchiveError::Io { path: path.to_path_buf(), source })?;
    let file_size = file.metadata().map_err(|source| RockstarArchiveError::Io { path: path.to_path_buf(), source })?.len();
    if file_size > MAX_ARCHIVE_SIZE { return Err(RockstarArchiveError::TooLarge { actual: file_size, limit: MAX_ARCHIVE_SIZE }); }
    if file_size < 4 { return Err(invalid("Rockstar", "file is shorter than a signature")); }

    let mut prefix = [0_u8; 20];
    let prefix_len = usize::try_from(file_size.min(20)).expect("bounded prefix length");
    read_exact_at(&mut file, path, 0, &mut prefix[..prefix_len])?;
    if u32_le(&prefix[..4]) == IMG_V3_MAGIC {
        if file_size < IMG_V3_HEADER_SIZE { return Err(invalid("IMG V3", "truncated 20-byte header")); }
        return read_img_v3(path, &mut file, file_size, &prefix);
    }

    let kind = match &prefix[..4] {
        b"RPF2" => RockstarArchiveKind::Rpf2,
        b"RPF3" => RockstarArchiveKind::Rpf3,
        b"RPF7" => return Err(RockstarArchiveError::UnsupportedVersion { format: "RPF7" }),
        _ => return Err(RockstarArchiveError::UnknownFormat),
    };
    if file_size < 20 { return Err(invalid("RPF", "truncated 20-byte header")); }
    let toc_size = u32_le(&prefix[4..8]) as u64;
    let entry_count = u32_le(&prefix[8..12]);
    let encryption_tag = u32_le(&prefix[16..20]);
    if entry_count > MAX_ARCHIVE_ENTRIES { return Err(invalid("RPF", "entry count exceeds the safety limit")); }
    let minimum_table_size = u64::from(entry_count).checked_mul(RPF_ENTRY_SIZE)
        .ok_or_else(|| invalid("RPF", "entry table size overflow"))?;
    if toc_size < minimum_table_size { return Err(invalid("RPF", "declared TOC is smaller than the fixed entry array")); }
    let toc_end = RPF_TOC_OFFSET.checked_add(toc_size).ok_or_else(|| invalid("RPF", "TOC end offset overflow"))?;
    if toc_end > file_size { return Err(invalid("RPF", "declared TOC extends beyond end of file")); }

    let encrypted = encryption_tag != 0;
    let mut warnings = vec!["RPF TOC entries are not yet decoded by this build.".into()];
    if encrypted { warnings.push(format!("TOC encryption marker is non-zero (0x{encryption_tag:08x}); encrypted metadata was left untouched.")); }
    if matches!(kind, RockstarArchiveKind::Rpf3) { warnings.push("RPF3 filenames are hash-based; original paths cannot be inferred from this header alone.".into()); }

    Ok(RockstarArchiveReport {
        path: path.to_path_buf(), kind, file_size, entry_count, toc_offset: RPF_TOC_OFFSET,
        toc_size, toc_encrypted: encrypted, entry_size: RPF_ENTRY_SIZE as u16,
        structurally_valid: true, entries: Vec::new(), warnings,
    })
}

fn safe_relative_path(name: &str) -> Option<PathBuf> {
    if name.is_empty() || name.contains(':') || name.chars().any(char::is_control) { return None; }
    let normalized = name.replace('\\', "/");
    let path = Path::new(&normalized);
    if path.is_absolute() { return None; }
    let mut output = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(value) => output.push(value),
            _ => return None,
        }
    }
    if output.as_os_str().is_empty() { None } else { Some(output) }
}

/// Extract ordinary (non-RSC) files from an unencrypted GTA IV IMG V3 archive.
/// The destination directory must not already exist. Existing files are never overwritten.
pub fn extract_gta4_img(path: impl AsRef<Path>, output: impl AsRef<Path>) -> Result<RockstarImgExtractionReport, RockstarArchiveError> {
    let archive_path = path.as_ref();
    let output_path = output.as_ref();
    let report = inspect_rockstar_archive(archive_path)?;
    if report.kind != RockstarArchiveKind::ImgV3 {
        return Err(invalid("IMG V3", "extract-gta4-img only accepts IMG V3 archives"));
    }
    fs::create_dir(output_path).map_err(|source| RockstarArchiveError::Io { path: output_path.to_path_buf(), source })?;
    let mut archive = File::open(archive_path).map_err(|source| RockstarArchiveError::Io { path: archive_path.to_path_buf(), source })?;
    let mut extracted_files = 0_usize;
    let mut skipped_rsc_files = 0_usize;
    let mut extracted_bytes = 0_u64;
    let mut skipped = Vec::new();
    let mut buffer = vec![0_u8; 1024 * 1024];

    for entry in &report.entries {
        if entry.is_rsc { skipped_rsc_files += 1; skipped.push(format!("{}: RSC resource requires resource-header decoding", entry.name)); continue; }
        if entry.size_bytes > MAX_ENTRY_SIZE { skipped.push(format!("{}: exceeds per-file extraction limit", entry.name)); continue; }
        let next_total = extracted_bytes.checked_add(entry.size_bytes).ok_or_else(|| invalid("IMG V3", "total extraction size overflow"))?;
        if next_total > MAX_TOTAL_EXTRACTED { skipped.push(format!("{}: total extraction budget reached", entry.name)); break; }
        let Some(relative) = safe_relative_path(&entry.name) else {
            skipped.push(format!("{}: unsafe archive path rejected", entry.name));
            continue;
        };
        let destination = output_path.join(relative);
        let parent = destination.parent().ok_or_else(|| invalid("IMG V3", "invalid output path"))?;
        fs::create_dir_all(parent).map_err(|source| RockstarArchiveError::Io { path: parent.to_path_buf(), source })?;
        let mut output_file = match OpenOptions::new().write(true).create_new(true).open(&destination) {
            Ok(file) => file,
            Err(source) => return Err(RockstarArchiveError::Io { path: destination, source }),
        };
        archive.seek(SeekFrom::Start(entry.data_offset)).map_err(|source| RockstarArchiveError::Io { path: archive_path.to_path_buf(), source })?;
        let mut remaining = entry.size_bytes;
        while remaining > 0 {
            let count = usize::try_from(remaining.min(buffer.len() as u64)).expect("bounded copy chunk");
            archive.read_exact(&mut buffer[..count]).map_err(|source| RockstarArchiveError::Io { path: archive_path.to_path_buf(), source })?;
            output_file.write_all(&buffer[..count]).map_err(|source| RockstarArchiveError::Io { path: destination.clone(), source })?;
            remaining -= count as u64;
        }
        extracted_files += 1;
        extracted_bytes = next_total;
    }

    Ok(RockstarImgExtractionReport {
        archive: archive_path.to_path_buf(), output: output_path.to_path_buf(),
        extracted_files, skipped_rsc_files, extracted_bytes, skipped,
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
    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) { bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes()); }
    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) { bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes()); }

    #[test]
    fn decodes_img_v3_filename_and_extracts_plain_file() {
        let mut bytes = vec![0_u8; 4096];
        put_u32(&mut bytes, 0, IMG_V3_MAGIC);
        put_u32(&mut bytes, 4, 3);
        put_u32(&mut bytes, 8, 1);
        put_u32(&mut bytes, 12, 21);
        put_u16(&mut bytes, 16, 16);
        put_u32(&mut bytes, 20, 5);
        put_u32(&mut bytes, 24, 1);
        put_u32(&mut bytes, 28, 1);
        put_u16(&mut bytes, 32, 1);
        bytes[36..41].copy_from_slice(b"test\0");
        bytes[2048..2053].copy_from_slice(b"hello");
        let archive = temp_file(&bytes);
        let output = archive.with_extension("out");
        let report = inspect_rockstar_archive(&archive).unwrap();
        assert_eq!(report.entries[0].name, "test");
        let extracted = extract_gta4_img(&archive, &output).unwrap();
        assert_eq!(extracted.extracted_files, 1);
        assert_eq!(fs::read(output.join("test")).unwrap(), b"hello");
        fs::remove_dir_all(output).unwrap();
        fs::remove_file(archive).unwrap();
    }
}
