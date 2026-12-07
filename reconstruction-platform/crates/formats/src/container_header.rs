//! Bounded structural inspection of Unreal IoStore ContainerHeader chunks.
//! Supports container-header versions 3–5; encrypted UCAS payloads are not handled here.
use crate::FormatError;
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

const MAGIC: u32 = 0x496f_436e;
const MAX_HEADER_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ENTRIES: u32 = 1_000_000;
const MAX_NAME_BYTES: u32 = 16 * 1024 * 1024;

fn invalid(reason: impl Into<String>) -> FormatError {
    FormatError::InvalidHeader { format: "Unreal IoStore ContainerHeader", reason: reason.into() }
}

struct Cursor<'a> { bytes: &'a [u8], pos: usize }
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self { Self { bytes, pos: 0 } }
    fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let end = self.pos.checked_add(n).ok_or_else(|| invalid("offset overflow"))?;
        let out = self.bytes.get(self.pos..end).ok_or_else(|| invalid("truncated ContainerHeader"))?;
        self.pos = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, FormatError> { Ok(self.take(1)?[0]) }
    fn u16_be(&mut self) -> Result<u16, FormatError> { Ok(u16::from_be_bytes(self.take(2)?.try_into().map_err(|_| invalid("invalid u16"))?)) }
    fn u32(&mut self) -> Result<u32, FormatError> { Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| invalid("invalid u32"))?)) }
    fn i32(&mut self) -> Result<i32, FormatError> { Ok(i32::from_le_bytes(self.take(4)?.try_into().map_err(|_| invalid("invalid i32"))?)) }
    fn u64(&mut self) -> Result<u64, FormatError> { Ok(u64::from_le_bytes(self.take(8)?.try_into().map_err(|_| invalid("invalid u64"))?)) }
    fn i64(&mut self) -> Result<i64, FormatError> { Ok(i64::from_le_bytes(self.take(8)?.try_into().map_err(|_| invalid("invalid i64"))?)) }
    fn remaining(&self) -> usize { self.bytes.len() - self.pos }
}

fn read_count(c: &mut Cursor<'_>, label: &str) -> Result<u32, FormatError> {
    let count = c.u32()?;
    if count > MAX_ENTRIES { return Err(invalid(format!("{label} count exceeds the safety limit"))); }
    Ok(count)
}
fn read_u64_array(c: &mut Cursor<'_>, label: &str) -> Result<Vec<u64>, FormatError> {
    let count = read_count(c, label)?;
    let bytes = (count as usize).checked_mul(8).ok_or_else(|| invalid(format!("{label} size overflows")))?;
    let raw = c.take(bytes)?;
    Ok(raw.chunks_exact(8).map(|b| u64::from_le_bytes(b.try_into().expect("fixed-width chunk"))).collect())
}
fn read_byte_array(c: &mut Cursor<'_>, label: &str) -> Result<Vec<u8>, FormatError> {
    let count = c.u32()? as usize;
    if count as u64 > MAX_HEADER_BYTES { return Err(invalid(format!("{label} exceeds the 64 MiB safety limit"))); }
    Ok(c.take(count)?.to_vec())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStorePackageStoreEntry {
    pub package_id: u64,
    pub imported_package_ids: Vec<u64>,
    pub shader_map_hashes: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStoreLocalizedPackage {
    pub source_package_id: u64,
    pub source_package_name_raw: u64,
    pub source_package_name: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStorePackageRedirect {
    pub source_package_id: u64,
    pub target_package_id: u64,
    pub source_package_name_raw: u64,
    pub source_package_name: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStoreContainerHeaderReport {
    pub version: u32,
    pub container_id: u64,
    pub package_count: u32,
    pub packages: Vec<IoStorePackageStoreEntry>,
    pub optional_segment_package_count: u32,
    pub optional_segment_packages: Vec<IoStorePackageStoreEntry>,
    pub redirect_names: Vec<String>,
    pub localized_packages: Vec<IoStoreLocalizedPackage>,
    pub package_redirects: Vec<IoStorePackageRedirect>,
    pub soft_package_references_present: bool,
    pub soft_package_ids: Vec<u64>,
    pub soft_package_indices: Vec<u8>,
    pub trailing_bytes: u64,
    pub warnings: Vec<String>,
}

fn read_name_map(c: &mut Cursor<'_>) -> Result<Vec<String>, FormatError> {
    let count = read_count(c, "redirect name")?;
    if count == 0 { return Ok(Vec::new()); }
    let string_bytes = c.u32()?;
    if string_bytes > MAX_NAME_BYTES { return Err(invalid("redirect name string data exceeds 16 MiB")); }
    let _hash_algorithm = c.u64()?;
    let hash_bytes = (count as usize).checked_mul(8).ok_or_else(|| invalid("redirect name hash table size overflows"))?;
    c.take(hash_bytes)?;
    let mut lengths = Vec::with_capacity(count as usize);
    for _ in 0..count { lengths.push(c.u16_be()? as i16); }
    let start = c.pos;
    let mut names = Vec::with_capacity(count as usize);
    for raw_length in lengths {
        let name = if raw_length >= 0 {
            let bytes = c.take(raw_length as usize)?;
            std::str::from_utf8(bytes).map_err(|_| invalid("redirect name is not valid UTF-8"))?.to_owned()
        } else {
            let units = (i16::MIN - raw_length).unsigned_abs() as usize;
            let byte_len = units.checked_mul(2).ok_or_else(|| invalid("UTF-16 name length overflows"))?;
            let bytes = c.take(byte_len)?;
            let words = bytes.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect::<Vec<_>>();
            String::from_utf16(&words).map_err(|_| invalid("redirect name is not valid UTF-16LE"))?
        };
        if name.contains('\0') { return Err(invalid("redirect name contains an embedded NUL")); }
        names.push(name);
    }
    if c.pos - start != string_bytes as usize {
        return Err(invalid("redirect name byte count does not match the serialized string lengths"));
    }
    Ok(names)
}

fn mapped_name(raw: u64, names: &[String]) -> Result<String, FormatError> {
    let index_and_type = raw as u32;
    let kind = index_and_type >> 30;
    let index = (index_and_type & 0x3fff_ffff) as usize;
    let number = (raw >> 32) as u32;
    if kind != 1 { return Err(invalid("ContainerHeader mapped name has a non-container name type")); }
    let name = names.get(index).ok_or_else(|| invalid("ContainerHeader mapped name index is outside the redirect name map"))?;
    if number == 0 { Ok(name.clone()) } else { Ok(format!("{name}_{}", number - 1)) }
}

fn parse_store_entries(
    package_ids: &[u64],
    buffer: &[u8],
    label: &str,
) -> Result<Vec<IoStorePackageStoreEntry>, FormatError> {
    let entry_size = 16_usize;
    let fixed_size = package_ids.len().checked_mul(entry_size).ok_or_else(|| invalid(format!("{label} fixed table size overflows")))?;
    if fixed_size > buffer.len() { return Err(invalid(format!("{label} fixed table is truncated"))); }
    let mut entries = Vec::with_capacity(package_ids.len());
    for (index, package_id) in package_ids.iter().copied().enumerate() {
        let base = index * entry_size;
        let view = |at: usize| -> Result<(u32, u32), FormatError> {
            let count = u32::from_le_bytes(buffer[at..at + 4].try_into().map_err(|_| invalid("truncated package-store array view"))?);
            let offset = u32::from_le_bytes(buffer[at + 4..at + 8].try_into().map_err(|_| invalid("truncated package-store array view"))?);
            if count > MAX_ENTRIES { return Err(invalid(format!("{label} array count exceeds the safety limit"))); }
            Ok((count, offset))
        };
        let (import_count, import_offset) = view(base)?;
        let (shader_count, shader_offset) = view(base + 8)?;
        let import_start = base.checked_add(import_offset as usize).ok_or_else(|| invalid("imported package array offset overflows"))?;
        let import_bytes = (import_count as usize).checked_mul(8).ok_or_else(|| invalid("imported package array size overflows"))?;
        let import_end = import_start.checked_add(import_bytes).ok_or_else(|| invalid("imported package array end overflows"))?;
        if import_count > 0 && (import_start < fixed_size || import_end > buffer.len()) {
            return Err(invalid(format!("{label} entry {index} imported-package array is outside its buffer")));
        }
        let imported_package_ids = if import_count == 0 { Vec::new() } else {
            buffer[import_start..import_end].chunks_exact(8)
                .map(|b| u64::from_le_bytes(b.try_into().expect("fixed-width chunk"))).collect()
        };
        let shader_start = base.checked_add(8).and_then(|v| v.checked_add(shader_offset as usize))
            .ok_or_else(|| invalid("shader-map array offset overflows"))?;
        let shader_bytes = (shader_count as usize).checked_mul(20).ok_or_else(|| invalid("shader-map array size overflows"))?;
        let shader_end = shader_start.checked_add(shader_bytes).ok_or_else(|| invalid("shader-map array end overflows"))?;
        if shader_count > 0 && (shader_start < fixed_size || shader_end > buffer.len()) {
            return Err(invalid(format!("{label} entry {index} shader-map array is outside its buffer")));
        }
        let shader_map_hashes = if shader_count == 0 { Vec::new() } else {
            buffer[shader_start..shader_end].chunks_exact(20)
                .map(|b| b.iter().map(|v| format!("{v:02x}")).collect::<String>()).collect()
        };
        entries.push(IoStorePackageStoreEntry { package_id, imported_package_ids, shader_map_hashes });
    }
    Ok(entries)
}

/// Inspect an already extracted IoStore ContainerHeader chunk (UE 5.3–5.6 layout).
pub fn inspect_unreal_iostore_container_header(
    path: impl AsRef<Path>,
) -> Result<IoStoreContainerHeaderReport, FormatError> {
    let path = path.as_ref();
    let metadata = fs::metadata(path).map_err(|e| crate::io_error(path, e))?;
    if metadata.len() < 16 || metadata.len() > MAX_HEADER_BYTES {
        return Err(invalid(format!("ContainerHeader size {} is outside the supported range", metadata.len())));
    }
    let bytes = fs::read(path).map_err(|e| crate::io_error(path, e))?;
    let mut c = Cursor::new(&bytes);
    if c.u32()? != MAGIC { return Err(FormatError::UnknownFormat); }
    let version = c.u32()?;
    if !(3..=5).contains(&version) {
        return Err(FormatError::UnsupportedVersion { format: "Unreal IoContainerHeaderVersion", version });
    }
    let container_id = c.u64()?;
    let package_ids = read_u64_array(&mut c, "package ID")?;
    let mut unique_package_ids = std::collections::HashSet::with_capacity(package_ids.len());
    if package_ids.iter().any(|id| !unique_package_ids.insert(*id)) {
        return Err(invalid("package ID table contains duplicates"));
    }
    let store_buffer = read_byte_array(&mut c, "package-store buffer")?;
    let packages = parse_store_entries(&package_ids, &store_buffer, "package store")?;
    let (optional_segment_package_ids, optional_segment_packages) = if version >= 2 {
        let ids = read_u64_array(&mut c, "optional-segment package ID")?;
        let mut unique_ids = std::collections::HashSet::with_capacity(ids.len());
        if ids.iter().any(|id| !unique_ids.insert(*id)) {
            return Err(invalid("optional-segment package ID table contains duplicates"));
        }
        let buffer = read_byte_array(&mut c, "optional-segment package-store buffer")?;
        let entries = parse_store_entries(&ids, &buffer, "optional-segment package store")?;
        (ids, entries)
    } else { (Vec::new(), Vec::new()) };
    let redirect_names = read_name_map(&mut c)?;
    let localized_count = read_count(&mut c, "localized package")?;
    let mut localized_packages = Vec::with_capacity(localized_count as usize);
    for _ in 0..localized_count {
        let source_package_id = c.u64()?;
        let source_package_name_raw = c.u64()?;
        localized_packages.push(IoStoreLocalizedPackage {
            source_package_id,
            source_package_name_raw,
            source_package_name: mapped_name(source_package_name_raw, &redirect_names)?,
        });
    }
    let redirect_count = read_count(&mut c, "package redirect")?;
    let mut package_redirects = Vec::with_capacity(redirect_count as usize);
    for _ in 0..redirect_count {
        let source_package_id = c.u64()?;
        let target_package_id = c.u64()?;
        let source_package_name_raw = c.u64()?;
        package_redirects.push(IoStorePackageRedirect {
            source_package_id, target_package_id, source_package_name_raw,
            source_package_name: mapped_name(source_package_name_raw, &redirect_names)?,
        });
    }
    let (soft_package_references_present, soft_package_ids, soft_package_indices) = if version == 4 {
        let present = c.u8()?;
        if present > 1 { return Err(invalid("soft-package-reference flag is not boolean")); }
        if present == 0 { (false, Vec::new(), Vec::new()) }
        else { (true, read_u64_array(&mut c, "soft package ID")?, read_byte_array(&mut c, "soft package index")?) }
    } else if version == 5 {
        let offset = c.i64()?;
        let size = c.i64()?;
        if offset < 0 || size < 0 { return Err(invalid("soft-package-reference serial range is negative")); }
        if size == 0 { (false, Vec::new(), Vec::new()) }
        else {
            let start = usize::try_from(offset).map_err(|_| invalid("soft-package-reference offset is too large"))?;
            let len = usize::try_from(size).map_err(|_| invalid("soft-package-reference size is too large"))?;
            let end = start.checked_add(len).ok_or_else(|| invalid("soft-package-reference range overflows"))?;
            let raw = bytes.get(start..end).ok_or_else(|| invalid("soft-package-reference range exceeds ContainerHeader"))?;
            if start != c.pos { return Err(invalid("soft-package-reference offset does not match its serialized position")); }
            let mut refs = Cursor::new(raw);
            let present = refs.u8()?;
            if present > 1 { return Err(invalid("soft-package-reference flag is not boolean")); }
            if present == 0 {
                if refs.remaining() != 0 { return Err(invalid("unexpected bytes in empty soft-package-reference section")); }
                c.pos = end;
                (false, Vec::new(), Vec::new())
            } else {
                let ids = read_u64_array(&mut refs, "soft package ID")?;
                let indices = read_byte_array(&mut refs, "soft package index")?;
                if refs.remaining() != 0 { return Err(invalid("trailing bytes in soft-package-reference section")); }
                c.pos = end;
                (true, ids, indices)
            }
        }
    } else { (false, Vec::new(), Vec::new()) };
    let trailing_bytes = c.remaining() as u64;
    if trailing_bytes != 0 { return Err(invalid(format!("unexpected {trailing_bytes} trailing bytes"))); }
    let mut warnings = Vec::new();
    if !optional_segment_package_ids.is_empty() {
        warnings.push("Optional-segment package IDs are listed separately from base package IDs".into());
    }
    Ok(IoStoreContainerHeaderReport {
        version, container_id, package_count: package_ids.len() as u32, packages,
        optional_segment_package_count: optional_segment_package_ids.len() as u32,
        optional_segment_packages, redirect_names, localized_packages, package_redirects,
        soft_package_references_present, soft_package_ids, soft_package_indices,
        trailing_bytes, warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, time::{SystemTime, UNIX_EPOCH}};
    fn temp_file(bytes: &[u8]) -> std::path::PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("reconstruction-container-header-{nonce}.bin"));
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(bytes).unwrap();
        path
    }
    fn put_u32(b: &mut Vec<u8>, v: u32) { b.extend_from_slice(&v.to_le_bytes()); }
    fn put_u64(b: &mut Vec<u8>, v: u64) { b.extend_from_slice(&v.to_le_bytes()); }
    fn minimal_v3_header() -> Vec<u8> {
        let mut b = Vec::new();
        put_u32(&mut b, MAGIC); put_u32(&mut b, 3); put_u64(&mut b, 0x1122);
        put_u32(&mut b, 1); put_u64(&mut b, 0xAABBCCDD);
        put_u32(&mut b, 16);
        b.extend_from_slice(&[0; 16]);
        put_u32(&mut b, 0); put_u32(&mut b, 0);
        put_u32(&mut b, 0); put_u32(&mut b, 0);
        put_u32(&mut b, 0);
        b
    }
    #[test]
    fn parses_ue5_container_header_package_store() {
        let path = temp_file(&minimal_v3_header());
        let report = inspect_unreal_iostore_container_header(&path).unwrap();
        assert_eq!(report.version, 3);
        assert_eq!(report.container_id, 0x1122);
        assert_eq!(report.package_count, 1);
        assert_eq!(report.packages[0].package_id, 0xAABBCCDD);
        assert!(report.packages[0].imported_package_ids.is_empty());
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn parses_v5_soft_package_reference_section() {
        let mut bytes = minimal_v3_header();
        bytes[4..8].copy_from_slice(&5_u32.to_le_bytes());
        let offset = bytes.len() as i64 + 16;
        bytes.extend_from_slice(&offset.to_le_bytes());
        bytes.extend_from_slice(&1_i64.to_le_bytes());
        bytes.push(0);
        let path = temp_file(&bytes);
        let report = inspect_unreal_iostore_container_header(&path).unwrap();
        assert_eq!(report.version, 5);
        assert!(!report.soft_package_references_present);
        assert_eq!(report.trailing_bytes, 0);
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn rejects_invalid_container_header_magic_and_version() {
        let mut bytes = minimal_v3_header();
        bytes[0] = 0;
        let path = temp_file(&bytes);
        assert!(matches!(inspect_unreal_iostore_container_header(&path), Err(FormatError::UnknownFormat)));
        fs::remove_file(path).unwrap();
        let mut bytes = minimal_v3_header();
        bytes[4..8].copy_from_slice(&6_u32.to_le_bytes());
        let path = temp_file(&bytes);
        assert!(matches!(inspect_unreal_iostore_container_header(&path), Err(FormatError::UnsupportedVersion { .. })));
        fs::remove_file(path).unwrap();
    }
}
