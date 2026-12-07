//! Bounded parser for the global Unreal Zen ScriptObjects chunk.
//! The parser resolves global FMappedName values but never executes or loads script code.
use crate::FormatError;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fs, path::Path};

const MAX_SCRIPT_OBJECT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_NAMES: u32 = 1_000_000;
const MAX_SCRIPT_OBJECTS: u32 = 4_000_000;
const MAX_NAME_BYTES: usize = 64 * 1024 * 1024;
const SCRIPT_OBJECT_ENTRY_SIZE: usize = 32;
const GLOBAL_NAME_KIND: u32 = 2;

fn invalid(reason: impl Into<String>) -> FormatError {
    FormatError::InvalidHeader { format: "Unreal Zen ScriptObjects", reason: reason.into() }
}

struct Cursor<'a> { bytes: &'a [u8], pos: usize }
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self { Self { bytes, pos: 0 } }
    fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let end = self.pos.checked_add(n).ok_or_else(|| invalid("offset overflow"))?;
        let out = self.bytes.get(self.pos..end).ok_or_else(|| invalid("truncated ScriptObjects chunk"))?;
        self.pos = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, FormatError> { Ok(self.take(1)?[0]) }
    fn u16_le(&mut self) -> Result<u16, FormatError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().map_err(|_| invalid("invalid u16"))?))
    }
    fn i16_be(&mut self) -> Result<i16, FormatError> {
        Ok(i16::from_be_bytes(self.take(2)?.try_into().map_err(|_| invalid("invalid i16"))?))
    }
    fn u32_le(&mut self) -> Result<u32, FormatError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| invalid("invalid u32"))?))
    }
    fn u64_le(&mut self) -> Result<u64, FormatError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().map_err(|_| invalid("invalid u64"))?))
    }
    fn remaining(&self) -> usize { self.bytes.len() - self.pos }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenScriptObject {
    pub index: u32,
    pub object_name_raw: u64,
    pub object_name: String,
    pub global_index_raw: u64,
    pub global_index_kind: &'static str,
    pub global_index_value: u64,
    pub outer_index_raw: u64,
    pub outer_index_kind: &'static str,
    pub outer_index_value: u64,
    pub cdo_class_index_raw: u64,
    pub cdo_class_index_kind: &'static str,
    pub cdo_class_index_value: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenScriptObjectsReport {
    pub format_version: &'static str,
    pub name_hash_version: u64,
    pub global_name_map: Vec<String>,
    pub script_objects: Vec<ZenScriptObject>,
    pub warnings: Vec<String>,
}

fn index_kind(raw: u64) -> &'static str {
    match raw >> 62 {
        0 => "export",
        1 => "script_import",
        2 => "package_import",
        _ => "null",
    }
}

fn resolve_mapped_name(raw: u64, names: &[String]) -> Result<String, FormatError> {
    let index_and_type = raw as u32;
    let index = index_and_type & 0x3fff_ffff;
    let kind = index_and_type >> 30;
    let number = (raw >> 32) as u32;
    if kind != GLOBAL_NAME_KIND {
        return Err(invalid(format!("mapped name uses kind {kind}, expected Global ({GLOBAL_NAME_KIND})")));
    }
    let base = names.get(index as usize)
        .ok_or_else(|| invalid(format!("mapped name index {index} is outside global name map")))?;
    if number == 0 { Ok(base.clone()) } else { Ok(format!("{base}_{}", number - 1)) }
}

fn parse_name_batch(c: &mut Cursor<'_>) -> Result<(Vec<String>, u64), FormatError> {
    let count = c.u32_le()?;
    if count > MAX_NAMES {
        return Err(invalid(format!("global name count {count} exceeds limit {MAX_NAMES}")));
    }
    if count == 0 { return Ok((Vec::new(), 0)); }
    let declared_string_bytes = c.u32_le()? as usize;
    if declared_string_bytes > MAX_NAME_BYTES {
        return Err(invalid("global name string data exceeds 64 MiB limit"));
    }
    let hash_version = c.u64_le()?;
    let hash_bytes = (count as usize).checked_mul(8).ok_or_else(|| invalid("name hash table size overflows"))?;
    c.take(hash_bytes)?;
    let lengths_bytes = (count as usize).checked_mul(2).ok_or_else(|| invalid("name length table size overflows"))?;
    if lengths_bytes > c.remaining() { return Err(invalid("global name length table is truncated")); }
    let mut lengths = Vec::with_capacity(count as usize);
    let mut actual_string_bytes = 0usize;
    for _ in 0..count {
        let length = c.i16_be()?;
        if length == i16::MIN {
            return Err(invalid("global name length uses the unrepresentable i16 minimum"));
        }
        let bytes = if length < 0 {
            usize::from(length.unsigned_abs()).checked_mul(2)
                .ok_or_else(|| invalid("UTF-16 name byte length overflows"))?
        } else {
            length as usize
        };
        actual_string_bytes = actual_string_bytes.checked_add(bytes)
            .ok_or_else(|| invalid("global name string byte total overflows"))?;
        if actual_string_bytes > MAX_NAME_BYTES {
            return Err(invalid("global name strings exceed 64 MiB limit"));
        }
        lengths.push(length);
    }
    if actual_string_bytes != declared_string_bytes {
        return Err(invalid(format!(
            "name batch declares {declared_string_bytes} string bytes but lengths describe {actual_string_bytes}"
        )));
    }
    let mut names = Vec::with_capacity(count as usize);
    for length in lengths {
        let name = if length < 0 {
            let units = usize::from(length.unsigned_abs());
            let raw = c.take(units.checked_mul(2).ok_or_else(|| invalid("UTF-16 name size overflows"))?)?;
            let values = raw.chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>();
            let end = values.iter().position(|unit| *unit == 0).unwrap_or(values.len());
            String::from_utf16(&values[..end]).map_err(|_| invalid("global name contains invalid UTF-16"))?
        } else {
            let raw = c.take(length as usize)?;
            let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
            std::str::from_utf8(&raw[..end]).map_err(|_| invalid("global name contains invalid UTF-8"))?.to_owned()
        };
        if name.contains('\0') { return Err(invalid("global name contains an embedded NUL")); }
        names.push(name);
    }
    Ok((names, hash_version))
}

/// Parse the UE5 global ScriptObjects chunk using its self-contained name-batch format.
pub fn inspect_unreal_script_objects(path: impl AsRef<Path>) -> Result<ZenScriptObjectsReport, FormatError> {
    let path = path.as_ref();
    let metadata = fs::metadata(path).map_err(|source| crate::io_error(path, source))?;
    if metadata.len() < 4 || metadata.len() > MAX_SCRIPT_OBJECT_BYTES {
        return Err(invalid(format!("chunk size {} is outside supported bounds", metadata.len())));
    }
    let bytes = fs::read(path).map_err(|source| crate::io_error(path, source))?;
    let mut c = Cursor::new(&bytes);
    let (global_name_map, name_hash_version) = parse_name_batch(&mut c)?;
    let count = c.u32_le()?;
    if count > MAX_SCRIPT_OBJECTS {
        return Err(invalid(format!("script object count {count} exceeds limit {MAX_SCRIPT_OBJECTS}")));
    }
    let expected = (count as usize).checked_mul(SCRIPT_OBJECT_ENTRY_SIZE)
        .ok_or_else(|| invalid("script object table size overflows"))?;
    if expected != c.remaining() {
        return Err(invalid(format!(
            "script object table has {} bytes remaining; expected exactly {expected}",
            c.remaining()
        )));
    }
    let mut script_objects = Vec::with_capacity(count as usize);
    let mut global_indices = HashSet::with_capacity(count as usize);
    let mut warnings = Vec::new();
    for index in 0..count {
        let mapped_name_index_and_type = c.u32_le()?;
        let mapped_name_number = c.u32_le()?;
        let object_name_raw = u64::from(mapped_name_index_and_type) | (u64::from(mapped_name_number) << 32);
        let object_name = resolve_mapped_name(object_name_raw, &global_name_map)?;
        let global_index_raw = c.u64_le()?;
        let outer_index_raw = c.u64_le()?;
        let cdo_class_index_raw = c.u64_le()?;
        if index_kind(global_index_raw) != "script_import" {
            return Err(invalid(format!("script object {index} global index is not a ScriptImport")));
        }
        if !global_indices.insert(global_index_raw) {
            return Err(invalid(format!("duplicate global script-object index {global_index_raw:#018x}")));
        }
        if index_kind(outer_index_raw) == "export" {
            warnings.push(format!("script object {index} outer index references a package-local export"));
        }
        script_objects.push(ZenScriptObject {
            index,
            object_name_raw,
            object_name,
            global_index_raw,
            global_index_kind: index_kind(global_index_raw),
            global_index_value: global_index_raw & ((1_u64 << 62) - 1),
            outer_index_raw,
            outer_index_kind: index_kind(outer_index_raw),
            outer_index_value: outer_index_raw & ((1_u64 << 62) - 1),
            cdo_class_index_raw,
            cdo_class_index_kind: index_kind(cdo_class_index_raw),
            cdo_class_index_value: cdo_class_index_raw & ((1_u64 << 62) - 1),
        });
    }
    Ok(ZenScriptObjectsReport {
        format_version: "UE5 self-contained global NameBatch + FScriptObjectEntry",
        name_hash_version,
        global_name_map,
        script_objects,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, time::{SystemTime, UNIX_EPOCH}};

    fn fixture(names: &[&str], entries: &[(u32, u32, u64, u64, u64)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(names.len() as u32).to_le_bytes());
        if !names.is_empty() {
            let strings_size: usize = names.iter().map(|name| name.len()).sum();
            bytes.extend_from_slice(&(strings_size as u32).to_le_bytes());
            bytes.extend_from_slice(&0xC164_0000_u64.to_le_bytes());
            bytes.resize(bytes.len() + names.len() * 8, 0); // name hashes
            for name in names {
                bytes.extend_from_slice(&(name.len() as u16).to_be_bytes());
            }
            for name in names { bytes.extend_from_slice(name.as_bytes()); }
        }
        bytes.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for (name_index, number, global, outer, cdo) in entries {
            bytes.extend_from_slice(&((GLOBAL_NAME_KIND << 30) | name_index).to_le_bytes());
            bytes.extend_from_slice(&number.to_le_bytes());
            bytes.extend_from_slice(&global.to_le_bytes());
            bytes.extend_from_slice(&outer.to_le_bytes());
            bytes.extend_from_slice(&cdo.to_le_bytes());
        }
        bytes
    }

    fn with_temp_file(bytes: &[u8]) -> std::path::PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("zen-script-objects-{nonce}.bin"));
        fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn parses_global_names_and_script_object_links() {
        let bytes = fixture(
            &["CoreUObject", "UObject"],
            &[(0, 0, (1_u64 << 62) | 17, 0, (1_u64 << 62) | 18)],
        );
        let path = with_temp_file(&bytes);
        let report = inspect_unreal_script_objects(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(report.global_name_map, vec!["CoreUObject", "UObject"]);
        assert_eq!(report.script_objects[0].object_name, "CoreUObject");
        assert_eq!(report.script_objects[0].global_index_value, 17);
        assert_eq!(report.script_objects[0].cdo_class_index_value, 18);
    }

    #[test]
    fn resolves_numbered_global_names() {
        let path = with_temp_file(&fixture(
            &["UClass"],
            &[(0, 2, (1_u64 << 62) | 1, 0, 0)],
        ));
        let report = inspect_unreal_script_objects(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(report.script_objects[0].object_name, "UClass_1");
    }

    #[test]
    fn rejects_wrong_mapped_name_kind_and_duplicate_global_indices() {
        let mut bytes = fixture(&["UClass"], &[(0, 0, (1_u64 << 62) | 1, 0, 0)]);
        bytes[4..8].copy_from_slice(&0_u32.to_le_bytes());
        let path = with_temp_file(&bytes);
        assert!(inspect_unreal_script_objects(&path).is_err());
        fs::remove_file(path).unwrap();

        let path = with_temp_file(&fixture(
            &["UClass"],
            &[
                (0, 0, (1_u64 << 62) | 1, 0, 0),
                (0, 0, (1_u64 << 62) | 1, 0, 0),
            ],
        ));
        assert!(inspect_unreal_script_objects(&path).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_truncated_and_oversized_name_batches() {
        let mut bytes = fixture(&["UClass"], &[]);
        bytes.truncate(bytes.len() - 1);
        let path = with_temp_file(&bytes);
        assert!(inspect_unreal_script_objects(&path).is_err());
        fs::remove_file(path).unwrap();

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(MAX_NAMES + 1).to_le_bytes());
        let path = with_temp_file(&bytes);
        assert!(inspect_unreal_script_objects(&path).is_err());
        fs::remove_file(path).unwrap();
    }
}
