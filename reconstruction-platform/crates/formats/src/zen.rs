//! Bounded structural inspection of Unreal Engine Zen package headers.
//! The parser reads metadata tables only; it never deserializes UObject payloads.
use crate::FormatError;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs, path::Path};

const MAX_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_TABLE_ENTRIES: u32 = 4_000_000;
const IMPORT_INDEX_SIZE: usize = 8;
const EXPORT_ENTRY_SIZE: usize = 72;
const EXPORT_BUNDLE_ENTRY_SIZE: usize = 8;
const DEPENDENCY_BUNDLE_HEADER_SIZE: usize = 20;
const DEPENDENCY_ENTRY_SIZE: usize = 4;
const MAX_CUSTOM_VERSIONS: usize = 65_536;
const MAX_ZEN_NAME_COUNT: usize = 1_000_000;
const MAX_ZEN_NAME_BYTES: usize = 64 * 1024 * 1024;
const MAX_DEPENDENCY_GRAPH_NODES: usize = 1_000_000;
const MAX_UNVERSIONED_FRAGMENTS: usize = 65_536;
const MAX_UNVERSIONED_PROPERTY_INDEX: u32 = 1_000_000;

fn invalid(reason: impl Into<String>) -> FormatError {
    FormatError::InvalidHeader { format: "Unreal Zen package", reason: reason.into() }
}

struct Cursor<'a> { bytes: &'a [u8], pos: usize }
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self { Self { bytes, pos: 0 } }
    fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let end = self.pos.checked_add(n).ok_or_else(|| invalid("offset overflow"))?;
        let out = self.bytes.get(self.pos..end).ok_or_else(|| invalid("truncated Zen package summary"))?;
        self.pos = end;
        Ok(out)
    }
    fn u32(&mut self) -> Result<u32, FormatError> { Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| invalid("invalid u32"))?)) }
    fn i32(&mut self) -> Result<i32, FormatError> { Ok(i32::from_le_bytes(self.take(4)?.try_into().map_err(|_| invalid("invalid i32"))?)) }
    fn u64(&mut self) -> Result<u64, FormatError> { Ok(u64::from_le_bytes(self.take(8)?.try_into().map_err(|_| invalid("invalid u64"))?)) }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenPackageExport {
    pub index: u32,
    pub cooked_serial_offset: u64,
    pub cooked_serial_size: u64,
    pub object_name_raw: u64,
    pub outer_index_raw: u64,
    pub class_index_raw: u64,
    pub super_index_raw: u64,
    pub template_index_raw: u64,
    pub public_export_hash: u64,
    pub object_flags: u32,
    pub filter_flags: u8,
    pub absolute_serial_offset: u64,
    pub object_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenExportBundleEntry {
    pub local_export_index: u32,
    pub command_type: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenDependencyBundleHeader {
    pub first_entry_index: u32,
    pub create_before_create: u32,
    pub serialize_before_create: u32,
    pub create_before_serialize: u32,
    pub serialize_before_serialize: u32,
}

/// Directed preload edge: the source export command depends on the target command.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenDependencyEdge {
    pub source_export_index: u32,
    pub source_export_kind: String,
    pub source_command_type: String,
    pub dependency_command_type: String,
    pub target_kind: String,
    pub target_index: Option<u32>,
    pub target_raw_index: i32,
    pub target_package_object_kind: Option<String>,
    pub target_package_object_raw: Option<u64>,
}

/// One compact skip/value run in an Unreal unversioned property header.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenUnversionedPropertyFragment {
    pub skip_num: u8,
    pub value_num: u8,
    pub has_any_zeroes: bool,
    pub is_last: bool,
    pub first_property_index: u32,
}

/// A schema-indexed property slot described by an unversioned header.
/// A zero value is omitted from the serialized value stream and must be
/// reconstructed from the class schema's default/zero representation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenUnversionedPropertySlot {
    pub property_index: u32,
    pub is_zero: bool,
}

/// Bounded structural decode of FUnversionedHeader. This deliberately does not
/// decode property values: doing so requires the exact class schema and version.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenUnversionedPropertyHeader {
    pub fragments: Vec<ZenUnversionedPropertyFragment>,
    pub property_slots: Vec<ZenUnversionedPropertySlot>,
    pub zero_mask_bit_count: u32,
    pub bytes_consumed: u32,
    pub has_non_zero_values: bool,
}

/// Decode the compact UE unversioned-property header from the beginning of an
/// export serial payload. The returned byte count marks where property values
/// begin; no schema-dependent value decoding is attempted.
pub fn inspect_unreal_unversioned_property_header(
    bytes: &[u8],
) -> Result<ZenUnversionedPropertyHeader, FormatError> {
    if bytes.len() < 2 {
        return Err(invalid("unversioned property header is truncated before its first fragment"));
    }
    let mut cursor = Cursor::new(bytes);
    let mut fragments = Vec::new();
    let mut next_property_index = 0_u32;
    let mut zero_mask_bit_count = 0_u32;
    let mut non_zero_unmasked_count = 0_u32;
    loop {
        if fragments.len() >= MAX_UNVERSIONED_FRAGMENTS {
            return Err(invalid("unversioned property fragment count exceeds the safety limit"));
        }
        let raw = u16::from_le_bytes(cursor.take(2)?.try_into().map_err(|_| invalid("invalid unversioned fragment"))?);
        let skip_num = (raw & 0x007f) as u8;
        let has_any_zeroes = (raw & 0x0080) != 0;
        let is_last = (raw & 0x0100) != 0;
        let value_num = (raw >> 9) as u8;
        let first_property_index = next_property_index.checked_add(u32::from(skip_num))
            .ok_or_else(|| invalid("unversioned property index overflows"))?;
        let end_property_index = first_property_index.checked_add(u32::from(value_num))
            .ok_or_else(|| invalid("unversioned property range overflows"))?;
        if end_property_index > MAX_UNVERSIONED_PROPERTY_INDEX {
            return Err(invalid("unversioned property index exceeds the safety limit"));
        }
        if has_any_zeroes {
            zero_mask_bit_count = zero_mask_bit_count.checked_add(u32::from(value_num))
                .ok_or_else(|| invalid("unversioned zero-mask bit count overflows"))?;
        } else {
            non_zero_unmasked_count = non_zero_unmasked_count.checked_add(u32::from(value_num))
                .ok_or_else(|| invalid("unversioned non-zero property count overflows"))?;
        }
        fragments.push(ZenUnversionedPropertyFragment {
            skip_num, value_num, has_any_zeroes, is_last, first_property_index,
        });
        next_property_index = end_property_index;
        if is_last { break; }
    }

    let zero_mask_bytes = if zero_mask_bit_count == 0 {
        0
    } else if zero_mask_bit_count <= 8 {
        1
    } else if zero_mask_bit_count <= 16 {
        2
    } else {
        let words = zero_mask_bit_count.checked_add(31)
            .ok_or_else(|| invalid("unversioned zero-mask word count overflows"))? / 32;
        usize::try_from(words).map_err(|_| invalid("unversioned zero-mask size exceeds address space"))?
            .checked_mul(4).ok_or_else(|| invalid("unversioned zero-mask size overflows"))?
    };
    let zero_mask = cursor.take(zero_mask_bytes)?;
    let mut zero_mask_index = 0_u32;
    let mut property_slots = Vec::new();
    let slot_count = fragments.iter().try_fold(0_usize, |count, fragment| {
        count.checked_add(usize::from(fragment.value_num))
            .ok_or_else(|| invalid("unversioned property slot count overflows"))
    })?;
    property_slots.reserve(slot_count);
    for fragment in &fragments {
        for offset in 0..u32::from(fragment.value_num) {
            let is_zero = if fragment.has_any_zeroes {
                let byte_index = (zero_mask_index / 8) as usize;
                let bit_index = zero_mask_index % 8;
                let byte = *zero_mask.get(byte_index)
                    .ok_or_else(|| invalid("unversioned zero mask is shorter than its declared bit count"))?;
                zero_mask_index += 1;
                (byte & (1_u8 << bit_index)) != 0
            } else {
                false
            };
            property_slots.push(ZenUnversionedPropertySlot {
                property_index: fragment.first_property_index + offset,
                is_zero,
            });
        }
    }
    if zero_mask_index != zero_mask_bit_count {
        return Err(invalid("unversioned zero-mask bit count does not match fragment runs"));
    }
    let has_non_zero_values = non_zero_unmasked_count > 0 || property_slots.iter().any(|slot| !slot.is_zero);
    let bytes_consumed = u32::try_from(cursor.pos)
        .map_err(|_| invalid("unversioned header byte length exceeds u32"))?;
    Ok(ZenUnversionedPropertyHeader {
        fragments, property_slots, zero_mask_bit_count, bytes_consumed, has_non_zero_values,
    })
}

/// A resolved entry in a UE5 Zen package import map.
/// Indices are retained with their resolved metadata for traceable evidence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenPackageImportReference {
    pub map_kind: String,
    pub map_index: u32,
    pub imported_package_index: u32,
    pub imported_public_export_hash_index: u32,
    pub package_name: String,
    pub public_export_hash: u64,
}

fn decode_package_import_references(
    imports: &[u64],
    cell_imports: &[u64],
    imported_package_names: &[String],
    imported_public_export_hashes: &[u64],
) -> Result<Vec<ZenPackageImportReference>, FormatError> {
    let mut resolved = Vec::new();
    for (map_kind, values) in [("import", imports), ("cell_import", cell_imports)] {
        for (map_index, raw) in values.iter().copied().enumerate() {
            if raw >> 62 != 2 { continue; }
            let payload = raw & ((1_u64 << 62) - 1);
            let imported_package_index = (payload >> 32) as u32;
            let imported_public_export_hash_index = payload as u32;
            let package_name = imported_package_names.get(imported_package_index as usize)
                .ok_or_else(|| invalid(format!("{map_kind} {map_index} references missing imported package-name index {imported_package_index}")))?;
            let public_export_hash = *imported_public_export_hashes.get(imported_public_export_hash_index as usize)
                .ok_or_else(|| invalid(format!("{map_kind} {map_index} references missing public export-hash index {imported_public_export_hash_index}")))?;
            resolved.push(ZenPackageImportReference {
                map_kind: map_kind.into(),
                map_index: u32::try_from(map_index).map_err(|_| invalid("package import map index exceeds u32"))?,
                imported_package_index,
                imported_public_export_hash_index,
                package_name: package_name.clone(),
                public_export_hash,
            });
        }
    }
    Ok(resolved)
}

/// Deterministic package-local order for Create/Serialize nodes. Node IDs encode
/// (extended export index * 2) + command (0 = Create, 1 = Serialize).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenDependencyLoadOrder {
    pub status: String,
    pub total_node_count: u32,
    pub ordered_node_ids: Vec<u32>,
    pub blocked_node_ids: Vec<u32>,
    pub external_package_dependency_count: u32,
    pub script_import_dependency_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenCustomVersion {
    /// FGuid serialized bytes, preserved in on-disk byte order.
    pub guid: [u8; 16],
    pub version: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenPackageVersioningInfo {
    /// EZenPackageVersion raw value. Unknown future values are retained.
    pub zen_version: u32,
    pub package_file_version_ue4: i32,
    pub package_file_version_ue5: i32,
    pub licensee_version: i32,
    pub custom_versions: Vec<ZenCustomVersion>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenCellExport {
    pub cooked_serial_offset: u64,
    pub cooked_serial_layout_size: u64,
    pub cooked_serial_size: u64,
    pub cpp_class_info_raw: u64,
    pub public_export_hash: u64,
    pub absolute_serial_offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZenPackageSummaryReport {
    pub container_header_version: u32,
    pub has_versioning_info: bool,
    pub versioning_info: Option<ZenPackageVersioningInfo>,
    pub imported_public_export_hashes: Vec<u64>,
    pub name_map: Vec<String>,
    pub name_map_hash_version: Option<u64>,
    pub package_name: Option<String>,
    pub cell_import_map_offset: Option<u32>,
    pub cell_export_map_offset: Option<u32>,
    pub cell_imports_raw: Vec<u64>,
    pub cell_exports: Vec<ZenCellExport>,
    pub header_size: u32,
    pub name_raw: u64,
    pub source_name_raw: Option<u64>,
    pub package_flags: u32,
    pub cooked_header_size: u32,
    pub imported_public_export_hashes_offset: Option<u32>,
    pub name_map_names_offset: Option<u32>,
    pub name_map_names_size: Option<u32>,
    pub name_map_hashes_offset: Option<u32>,
    pub name_map_hashes_size: Option<u32>,
    pub import_map_offset: u32,
    pub export_map_offset: u32,
    pub export_bundle_entries_offset: u32,
    pub graph_data_offset: Option<u32>,
    pub graph_data_size: Option<u32>,
    pub dependency_bundle_headers_offset: Option<u32>,
    pub dependency_bundle_entries_offset: Option<u32>,
    pub imported_package_names_offset: Option<u32>,
    pub summary_size: u32,
    pub import_count: u32,
    pub imports_raw: Vec<u64>,
    pub package_import_references: Vec<ZenPackageImportReference>,
    pub export_count: u32,
    pub exports: Vec<ZenPackageExport>,
    pub export_bundle_entry_count: u32,
    pub export_bundle_entries: Vec<ZenExportBundleEntry>,
    pub dependency_bundle_header_count: u32,
    pub dependency_bundle_headers: Vec<ZenDependencyBundleHeader>,
    pub dependency_entry_count: u32,
    pub dependency_entries_raw: Vec<i32>,
    pub dependency_edges: Vec<ZenDependencyEdge>,
    pub dependency_load_order: ZenDependencyLoadOrder,
    pub imported_package_names: Vec<String>,
    pub warnings: Vec<String>,
}

fn resolve_mapped_name(raw: u64, names: &[String]) -> Option<String> {
    let index_and_type = raw as u32;
    let index = (index_and_type & 0x3fff_ffff) as usize;
    let kind = index_and_type >> 30;
    let number = (raw >> 32) as u32;
    if kind != 0 { return None; }
    let base = names.get(index)?;
    if number == 0 { Some(base.clone()) } else { Some(format!("{base}_{}", number - 1)) }
}

fn checked_offset(value: i32, label: &str, data_len: usize) -> Result<usize, FormatError> {
    let value = usize::try_from(value).map_err(|_| invalid(format!("{label} is negative")))?;
    if value > data_len { return Err(invalid(format!("{label} is outside the package"))); }
    Ok(value)
}
fn table_count(start: usize, end: usize, width: usize, label: &str) -> Result<u32, FormatError> {
    if end < start { return Err(invalid(format!("{label} offsets are not monotonic"))); }
    let bytes = end - start;
    if bytes % width != 0 { return Err(invalid(format!("{label} byte range is not aligned to {width}"))); }
    let count = bytes / width;
    if count > MAX_TABLE_ENTRIES as usize { return Err(invalid(format!("{label} count exceeds the safety limit"))); }
    Ok(count as u32)
}

fn decode_imported_package_names(bytes: &[u8], start: usize, end: usize) -> Result<Vec<String>, FormatError> {
    if end < start || end > bytes.len() {
        return Err(invalid("imported package-name range is outside the package header"));
    }
    if start == end {
        return Ok(Vec::new());
    }
    let mut c = Cursor::new(&bytes[start..end]);
    let count = c.u32()? as usize;
    if count > MAX_ZEN_NAME_COUNT {
        return Err(invalid(format!("imported package-name count {count} exceeds the safety limit")));
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let string_bytes = c.u32()? as usize;
    if string_bytes > MAX_ZEN_NAME_BYTES {
        return Err(invalid("imported package-name strings exceed the safety limit"));
    }
    let _hash_version = c.u64()?;
    let hash_bytes = count.checked_mul(8).ok_or_else(|| invalid("imported package-name hash table size overflows"))?;
    let lengths_bytes = count.checked_mul(2).ok_or_else(|| invalid("imported package-name length table size overflows"))?;
    if c.pos.checked_add(hash_bytes).and_then(|v| v.checked_add(lengths_bytes))
        .is_none_or(|limit| limit > c.bytes.len()) {
        return Err(invalid("imported package-name hash or length table exceeds its bounded section"));
    }
    c.take(hash_bytes)?;
    let mut lengths = Vec::with_capacity(count);
    let mut expected_string_bytes = 0_usize;
    for _ in 0..count {
        let raw = i16::from_be_bytes(c.take(2)?.try_into().map_err(|_| invalid("invalid imported package-name length"))?);
        let (units, utf16) = if raw < 0 {
            ((i32::from(raw) - i32::from(i16::MIN)) as usize, true)
        } else {
            (raw as usize, false)
        };
        let byte_len = units.checked_mul(if utf16 { 2 } else { 1 })
            .ok_or_else(|| invalid("imported package-name length overflows"))?;
        expected_string_bytes = expected_string_bytes.checked_add(byte_len)
            .ok_or_else(|| invalid("imported package-name byte total overflows"))?;
        lengths.push((units, utf16));
    }
    if expected_string_bytes != string_bytes {
        return Err(invalid(format!("imported package-name batch declares {string_bytes} string bytes but lengths require {expected_string_bytes}")));
    }
    let string_data = c.take(string_bytes)?;
    let mut string_pos = 0_usize;
    let mut names = Vec::with_capacity(count);
    for (units, utf16) in lengths {
        let byte_len = units * if utf16 { 2 } else { 1 };
        let raw = string_data.get(string_pos..string_pos + byte_len)
            .ok_or_else(|| invalid("imported package-name string is truncated"))?;
        string_pos += byte_len;
        let name = if utf16 {
            let words = raw.chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>();
            String::from_utf16(&words).map_err(|_| invalid("imported package-name contains invalid UTF-16"))?
        } else {
            String::from_utf8(raw.to_vec()).map_err(|_| invalid("imported package-name contains invalid UTF-8"))?
        };
        names.push(name);
    }
    let number_bytes = count.checked_mul(4).ok_or_else(|| invalid("imported package-name number table size overflows"))?;
    if c.pos.checked_add(number_bytes).is_none_or(|limit| limit > c.bytes.len()) {
        return Err(invalid("imported package-name number table exceeds its bounded section"));
    }
    for name in &mut names {
        let number = c.i32()?;
        if number < 0 {
            return Err(invalid("imported package-name number is negative"));
        }
        if number > 0 {
            name.push_str(&format!("_{}", number - 1));
        }
    }
    Ok(names)
}

fn package_object_kind(raw: u64) -> &'static str {
    match raw >> 62 {
        0 => "export",
        1 => "script_import",
        2 => "package_import",
        _ => "null",
    }
}

fn build_dependency_edges(
    headers: &[ZenDependencyBundleHeader],
    entries: &[i32],
    export_count: u32,
    cell_export_count: u32,
    imports: &[u64],
    cell_imports: &[u64],
) -> Result<Vec<ZenDependencyEdge>, FormatError> {
    let total_exports = export_count.checked_add(cell_export_count)
        .ok_or_else(|| invalid("combined export count overflows"))?;
    if headers.len() != total_exports as usize {
        return Err(invalid(format!(
            "dependency bundle header count {} does not match the {} regular and cell exports",
            headers.len(), total_exports
        )));
    }
    let total_imports = imports.len().checked_add(cell_imports.len())
        .ok_or_else(|| invalid("combined import count overflows"))?;
    let mut cursor = 0_usize;
    let mut edges = Vec::with_capacity(entries.len());
    for (source_index, header) in headers.iter().enumerate() {
        if header.first_entry_index as usize != cursor {
            return Err(invalid("dependency bundle entry ranges are not contiguous and ordered"));
        }
        let groups = [
            ("create", "create", header.create_before_create),
            ("create", "serialize", header.serialize_before_create),
            ("serialize", "create", header.create_before_serialize),
            ("serialize", "serialize", header.serialize_before_serialize),
        ];
        for (source_command, dependency_command, count) in groups {
            let end = cursor.checked_add(count as usize)
                .ok_or_else(|| invalid("dependency bundle entry range overflows"))?;
            let group = entries.get(cursor..end)
                .ok_or_else(|| invalid("dependency bundle entry range exceeds its table"))?;
            for &raw_index in group {
                let (target_kind, target_index, target_package_object_raw) = if raw_index == 0 {
                    ("null", None, None)
                } else if raw_index > 0 {
                    let index = raw_index as u32 - 1;
                    if index < export_count {
                        ("export", Some(index), None)
                    } else if index < total_exports {
                        ("cell_export", Some(index - export_count), None)
                    } else {
                        return Err(invalid("dependency references an export outside the combined export and cell-export maps"));
                    }
                } else {
                    let index = raw_index.unsigned_abs() - 1;
                    let index_usize = index as usize;
                    if index_usize >= total_imports {
                        return Err(invalid("dependency references an import outside the combined import and cell-import maps"));
                    }
                    if index_usize < imports.len() {
                        ("import", Some(index), Some(imports[index_usize]))
                    } else {
                        ("cell_import", Some(index - imports.len() as u32), Some(cell_imports[index_usize - imports.len()]))
                    }
                };
                edges.push(ZenDependencyEdge {
                    source_export_index: source_index as u32,
                    source_export_kind: if source_index < export_count as usize { "export" } else { "cell_export" }.into(),
                    source_command_type: source_command.into(),
                    dependency_command_type: dependency_command.into(),
                    target_kind: target_kind.into(),
                    target_index,
                    target_raw_index: raw_index,
                    target_package_object_kind: target_package_object_raw.map(package_object_kind).map(str::to_owned),
                    target_package_object_raw,
                });
            }
            cursor = end;
        }
    }
    if cursor != entries.len() {
        return Err(invalid("dependency bundle entries contain unreferenced trailing records"));
    }
    Ok(edges)
}


fn build_dependency_load_order(
    edges: &[ZenDependencyEdge],
    export_count: u32,
    cell_export_count: u32,
) -> ZenDependencyLoadOrder {
    let total_exports = export_count.saturating_add(cell_export_count);
    let total_nodes = total_exports.saturating_mul(2);
    let mut external_package_dependency_count = 0_u32;
    let mut script_import_dependency_count = 0_u32;
    for edge in edges {
        match edge.target_package_object_kind.as_deref() {
            Some("package_import") => external_package_dependency_count = external_package_dependency_count.saturating_add(1),
            Some("script_import") => script_import_dependency_count = script_import_dependency_count.saturating_add(1),
            _ => {}
        }
    }
    if total_nodes as usize > MAX_DEPENDENCY_GRAPH_NODES {
        return ZenDependencyLoadOrder {
            status: "skipped_node_limit".into(),
            total_node_count: total_nodes,
            ordered_node_ids: Vec::new(),
            blocked_node_ids: Vec::new(),
            external_package_dependency_count,
            script_import_dependency_count,
        };
    }

    let node_count = total_nodes as usize;
    let mut indegree = vec![0_u32; node_count];
    let mut dependants = vec![Vec::<u32>::new(); node_count];
    let mut add_dependency = |dependent: usize, prerequisite: usize| {
        if dependent != prerequisite {
            indegree[dependent] = indegree[dependent].saturating_add(1);
            dependants[prerequisite].push(dependent as u32);
        }
    };

    // Every export's Serialize command necessarily follows its Create command.
    for export_index in 0..total_exports as usize {
        add_dependency(export_index * 2 + 1, export_index * 2);
    }

    for edge in edges {
        let source_command = match edge.source_command_type.as_str() {
            "create" => 0_usize,
            "serialize" => 1_usize,
            _ => continue,
        };
        let dependency_command = match edge.dependency_command_type.as_str() {
            "create" => 0_usize,
            "serialize" => 1_usize,
            _ => continue,
        };
        let source_export = edge.source_export_index as usize;
        if source_export >= total_exports as usize { continue; }
        let target_export = match (edge.target_kind.as_str(), edge.target_index) {
            ("export", Some(index)) if index < export_count => Some(index as usize),
            ("cell_export", Some(index)) if index < cell_export_count => Some(export_count as usize + index as usize),
            _ => None,
        };
        let Some(target_export) = target_export else { continue };
        let dependent = source_export * 2 + source_command;
        let prerequisite = target_export * 2 + dependency_command;
        add_dependency(dependent, prerequisite);
    }

    let mut ready = BTreeSet::new();
    for (node_id, count) in indegree.iter().enumerate() {
        if *count == 0 { ready.insert(node_id as u32); }
    }
    let mut ordered_node_ids = Vec::with_capacity(node_count);
    while let Some(node_id) = ready.pop_first() {
        ordered_node_ids.push(node_id);
        for &dependent in &dependants[node_id as usize] {
            let count = &mut indegree[dependent as usize];
            *count -= 1;
            if *count == 0 { ready.insert(dependent); }
        }
    }
    let blocked_node_ids = indegree.iter().enumerate()
        .filter_map(|(node_id, count)| (*count > 0).then_some(node_id as u32))
        .collect::<Vec<_>>();
    ZenDependencyLoadOrder {
        status: if blocked_node_ids.is_empty() { "complete" } else { "cycle_detected" }.into(),
        total_node_count: total_nodes,
        ordered_node_ids,
        blocked_node_ids,
        external_package_dependency_count,
        script_import_dependency_count,
    }
}


const MAX_ZEN_EXPORT_PAYLOAD_BYTES: u64 = 256 * 1024 * 1024;

fn read_zen_serial_range(bytes: &[u8], offset: u64, size: u64, label: &str) -> Result<Vec<u8>, FormatError> {
    if size > MAX_ZEN_EXPORT_PAYLOAD_BYTES {
        return Err(invalid(format!("{label} payload exceeds the 256 MiB extraction limit")));
    }
    let start = usize::try_from(offset).map_err(|_| invalid(format!("{label} offset does not fit memory address space")))?;
    let length = usize::try_from(size).map_err(|_| invalid(format!("{label} size does not fit memory address space")))?;
    let end = start.checked_add(length).ok_or_else(|| invalid(format!("{label} range overflows")))?;
    Ok(bytes.get(start..end).ok_or_else(|| invalid(format!("{label} range exceeds the package chunk")))?.to_vec())
}

/// Read one validated regular export payload from the same extracted Zen package chunk.
pub fn read_unreal_zen_export_payload(path: impl AsRef<Path>, report: &ZenPackageSummaryReport, export_index: u32) -> Result<Vec<u8>, FormatError> {
    let path = path.as_ref();
    let metadata = fs::metadata(path).map_err(|e| crate::io_error(path, e))?;
    if metadata.len() < 32 || metadata.len() > MAX_PACKAGE_BYTES { return Err(invalid(format!("package size {} is outside the supported range", metadata.len()))); }
    let export = report.exports.get(export_index as usize).filter(|entry| entry.index == export_index)
        .ok_or_else(|| invalid(format!("regular export index {export_index} does not exist")))?;
    let bytes = fs::read(path).map_err(|e| crate::io_error(path, e))?;
    read_zen_serial_range(&bytes, export.absolute_serial_offset, export.cooked_serial_size, "regular export")
}

/// Read one validated Verse Cell export payload from the same extracted Zen package chunk.
pub fn read_unreal_zen_cell_export_payload(path: impl AsRef<Path>, report: &ZenPackageSummaryReport, export_index: u32) -> Result<Vec<u8>, FormatError> {
    let path = path.as_ref();
    let metadata = fs::metadata(path).map_err(|e| crate::io_error(path, e))?;
    if metadata.len() < 32 || metadata.len() > MAX_PACKAGE_BYTES { return Err(invalid(format!("package size {} is outside the supported range", metadata.len()))); }
    let export = report.cell_exports.get(export_index as usize)
        .ok_or_else(|| invalid(format!("Verse Cell export index {export_index} does not exist")))?;
    let bytes = fs::read(path).map_err(|e| crate::io_error(path, e))?;
    read_zen_serial_range(&bytes, export.absolute_serial_offset, export.cooked_serial_size, "Verse Cell export")
}

/// Inspect an already extracted Zen package chunk. The version argument is the
/// EIoContainerHeaderVersion read from the matching ContainerHeader chunk.
pub fn inspect_unreal_zen_package_summary(
    path: impl AsRef<Path>,
    container_header_version: u32,
) -> Result<ZenPackageSummaryReport, FormatError> {
    let path = path.as_ref();
    let metadata = fs::metadata(path).map_err(|e| crate::io_error(path, e))?;
    if metadata.len() < 32 || metadata.len() > MAX_PACKAGE_BYTES {
        return Err(invalid(format!("package size {} is outside the supported range", metadata.len())));
    }
    if container_header_version > 5 {
        return Err(FormatError::UnsupportedVersion { format: "Unreal IoContainerHeaderVersion", version: container_header_version });
    }
    let bytes = fs::read(path).map_err(|e| crate::io_error(path, e))?;
    let mut c = Cursor::new(&bytes);

    let (has_versioning_info, mut header_size) = if container_header_version > 0 {
        let has = c.u32()?;
        let size = c.u32()?;
        if has > 1 { return Err(invalid("versioning-info flag is not boolean")); }
        (has != 0, size)
    } else { (false, 0) };
    let name_raw = c.u64()?;
    let source_name_raw = if container_header_version <= 0 { Some(c.u64()?) } else { None };
    let package_flags = c.u32()?;
    let cooked_header_size = c.u32()?;

    let (name_map_names_offset, name_map_names_size, name_map_hashes_offset, name_map_hashes_size, imported_hashes_offset) =
        if container_header_version <= 0 {
            let names = c.i32()?;
            let names_size = c.i32()?;
            let hashes = c.i32()?;
            let hashes_size = c.i32()?;
            (Some(names), Some(names_size), Some(hashes), Some(hashes_size), None)
        } else {
            (None, None, None, None, Some(c.i32()?))
        };

    let import_map_offset_raw = c.i32()?;
    let export_map_offset_raw = c.i32()?;
    let export_bundle_entries_offset_raw = c.i32()?;
    let (graph_data_offset_raw, dependency_bundle_headers_offset_raw, dependency_bundle_entries_offset_raw, imported_package_names_offset_raw) =
        if container_header_version >= 3 {
            (None, Some(c.i32()?), Some(c.i32()?), Some(c.i32()?))
        } else {
            (Some(c.i32()?), None, None, None)
        };
    let graph_data_size_raw = if container_header_version <= 0 {
        let size = c.i32()?;
        let _padding = c.i32()?;
        Some(size)
    } else { None };
    let summary_size = c.pos;
    let versioning_info = if has_versioning_info {
        let zen_version = c.u32()?;
        let package_file_version_ue4 = c.i32()?;
        let package_file_version_ue5 = c.i32()?;
        let licensee_version = c.i32()?;
        let custom_count_raw = c.i32()?;
        let custom_count = usize::try_from(custom_count_raw)
            .map_err(|_| invalid("custom-version count is negative"))?;
        if custom_count > MAX_CUSTOM_VERSIONS {
            return Err(invalid(format!("custom-version count {custom_count} exceeds the safety limit")));
        }
        let custom_bytes = custom_count.checked_mul(20)
            .ok_or_else(|| invalid("custom-version byte size overflows"))?;
        if c.pos.checked_add(custom_bytes).is_none_or(|end| end > bytes.len()) {
            return Err(invalid("custom-version table exceeds the package"));
        }
        let mut custom_versions = Vec::with_capacity(custom_count);
        for _ in 0..custom_count {
            let guid: [u8; 16] = c.take(16)?.try_into()
                .map_err(|_| invalid("invalid custom-version GUID"))?;
            let version = c.i32()?;
            custom_versions.push(ZenCustomVersion { guid, version });
        }
        Some(ZenPackageVersioningInfo {
            zen_version,
            package_file_version_ue4,
            package_file_version_ue5,
            licensee_version,
            custom_versions,
        })
    } else {
        None
    };
    let (cell_import_map_offset_raw, cell_export_map_offset_raw) = if container_header_version >= 5 {
        (Some(c.i32()?), Some(c.i32()?))
    } else {
        (None, None)
    };
    let (name_map, name_map_hash_version) = if container_header_version > 0 {
        let count = c.u32()? as usize;
        if count > MAX_ZEN_NAME_COUNT {
            return Err(invalid(format!("Zen name-map count {count} exceeds the safety limit")));
        }
        if count == 0 {
            (Vec::new(), None)
        } else {
            let string_bytes = c.u32()? as usize;
            if string_bytes > MAX_ZEN_NAME_BYTES {
                return Err(invalid("Zen name-map string data exceeds the safety limit"));
            }
            let hash_version = c.u64()?;
            let hash_bytes = count.checked_mul(8).ok_or_else(|| invalid("name hash table size overflows"))?;
            let lengths_bytes = count.checked_mul(2).ok_or_else(|| invalid("name length table size overflows"))?;
            if c.pos.checked_add(hash_bytes).and_then(|v| v.checked_add(lengths_bytes))
                .is_none_or(|end| end > header_size as usize) {
                return Err(invalid("Zen name-map hash or length table exceeds the declared header"));
            }
            c.take(hash_bytes)?;
            let mut lengths = Vec::with_capacity(count);
            let mut expected_string_bytes = 0_usize;
            for _ in 0..count {
                let raw = i16::from_be_bytes(c.take(2)?.try_into().map_err(|_| invalid("invalid name length"))?);
                let (units, utf16) = if raw < 0 {
                    ((i32::from(raw) - i32::from(i16::MIN)) as usize, true)
                } else {
                    (raw as usize, false)
                };
                let bytes_len = units.checked_mul(if utf16 { 2 } else { 1 })
                    .ok_or_else(|| invalid("name string length overflows"))?;
                expected_string_bytes = expected_string_bytes.checked_add(bytes_len)
                    .ok_or_else(|| invalid("name-map string byte total overflows"))?;
                lengths.push((units, utf16));
            }
            if expected_string_bytes != string_bytes {
                return Err(invalid(format!("Zen name-map declares {string_bytes} string bytes but lengths require {expected_string_bytes}")));
            }
            if c.pos.checked_add(string_bytes).is_none_or(|end| end > header_size as usize) {
                return Err(invalid("Zen name-map strings exceed the declared package header"));
            }
            let mut names = Vec::with_capacity(count);
            for (units, utf16) in lengths {
                let byte_len = units * if utf16 { 2 } else { 1 };
                let raw = c.take(byte_len)?;
                let name = if utf16 {
                    let words = raw.chunks_exact(2)
                        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                        .collect::<Vec<_>>();
                    String::from_utf16(&words).map_err(|_| invalid("Zen name-map contains invalid UTF-16"))?
                } else {
                    String::from_utf8(raw.to_vec()).map_err(|_| invalid("Zen name-map contains invalid UTF-8"))?
                };
                names.push(name);
            }
            (names, Some(hash_version))
        }
    } else {
        (Vec::new(), None)
    };
    if container_header_version > 0 && (c.pos > header_size as usize || header_size as usize > bytes.len()) {
        return Err(invalid("versioning info or name map extends beyond the declared package header"));
    }
    if graph_data_size_raw.is_some_and(|size| size < 0) { return Err(invalid("legacy graph-data size is negative")); }
    if container_header_version <= 0 {
        let graph_offset = graph_data_offset_raw.ok_or_else(|| invalid("legacy graph-data offset is missing"))?;
        let graph_size = graph_data_size_raw.ok_or_else(|| invalid("legacy graph-data size is missing"))?;
        let end = graph_offset.checked_add(graph_size).ok_or_else(|| invalid("legacy header size overflows"))?;
        header_size = u32::try_from(end).map_err(|_| invalid("legacy header size is invalid"))?;
    }

    if let Some(offset) = imported_hashes_offset {
        checked_offset(offset, "imported public-export hashes offset", bytes.len())?;
        if import_map_offset_raw < 0 || offset > import_map_offset_raw {
            return Err(invalid("imported public-export hashes overlap the import map"));
        }
    }
    if let (Some(offset), Some(size)) = (name_map_names_offset, name_map_names_size) {
        let start = checked_offset(offset, "legacy name-map names offset", bytes.len())?;
        let size = usize::try_from(size).map_err(|_| invalid("legacy name-map names size is negative"))?;
        if start.checked_add(size).is_none_or(|end| end > bytes.len()) {
            return Err(invalid("legacy name-map names range exceeds the package"));
        }
    }
    if let (Some(offset), Some(size)) = (name_map_hashes_offset, name_map_hashes_size) {
        let start = checked_offset(offset, "legacy name-map hashes offset", bytes.len())?;
        let size = usize::try_from(size).map_err(|_| invalid("legacy name-map hashes size is negative"))?;
        if start.checked_add(size).is_none_or(|end| end > bytes.len()) {
            return Err(invalid("legacy name-map hashes range exceeds the package"));
        }
    }
    let import_map_offset = checked_offset(import_map_offset_raw, "import-map offset", bytes.len())?;
    let imported_public_export_hashes = if let Some(offset) = imported_hashes_offset {
        let start = checked_offset(offset, "imported public-export hashes offset", bytes.len())?;
        if start < summary_size || start > import_map_offset {
            return Err(invalid("imported public-export hashes overlap the summary or import map"));
        }
        let byte_len = import_map_offset - start;
        if byte_len % 8 != 0 {
            return Err(invalid("imported public-export hash table is not aligned to 8 bytes"));
        }
        let count = byte_len / 8;
        if count > MAX_TABLE_ENTRIES as usize {
            return Err(invalid("imported public-export hash count exceeds the safety limit"));
        }
        bytes[start..import_map_offset].chunks_exact(8)
            .map(|record| u64::from_le_bytes(record.try_into().expect("fixed-width chunk")))
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let export_map_offset = checked_offset(export_map_offset_raw, "export-map offset", bytes.len())?;
    let export_bundle_entries_offset = checked_offset(export_bundle_entries_offset_raw, "export-bundle offset", bytes.len())?;
    let cell_import_map_offset = match cell_import_map_offset_raw {
        Some(value) => Some(checked_offset(value, "cell import-map offset", bytes.len())?),
        None => None,
    };
    let cell_export_map_offset = match cell_export_map_offset_raw {
        Some(value) => Some(checked_offset(value, "cell export-map offset", bytes.len())?),
        None => None,
    };
    let export_map_end = cell_import_map_offset.unwrap_or(export_bundle_entries_offset);
    if import_map_offset < summary_size || export_map_offset < import_map_offset
        || export_map_end < export_map_offset || (header_size as usize) > bytes.len()
        || (header_size as usize) < export_bundle_entries_offset {
        return Err(invalid("summary offsets overlap the summary or header size exceeds the package"));
    }
    let import_count = table_count(import_map_offset, export_map_offset, IMPORT_INDEX_SIZE, "import map")?;
    let imports_raw = bytes[import_map_offset..export_map_offset].chunks_exact(8)
        .map(|b| u64::from_le_bytes(b.try_into().expect("fixed-width chunk"))).collect::<Vec<_>>();

    let export_count = table_count(export_map_offset, export_map_end, EXPORT_ENTRY_SIZE, "export map")?;
    let mut exports = Vec::with_capacity(export_count as usize);
    for (index, record) in bytes[export_map_offset..export_map_end].chunks_exact(EXPORT_ENTRY_SIZE).enumerate() {
        let mut r = Cursor::new(record);
        let cooked_serial_offset = r.u64()?;
        let cooked_serial_size = r.u64()?;
        let object_name_raw = r.u64()?;
        let outer_index_raw = r.u64()?;
        let class_index_raw = r.u64()?;
        let super_index_raw = r.u64()?;
        let template_index_raw = r.u64()?;
        let public_export_hash = r.u64()?;
        let object_flags = r.u32()?;
        let filter_flags = r.take(1)?[0];
        let padding = r.take(3)?;
        if filter_flags > 2 || padding.iter().any(|b| *b != 0) {
            return Err(invalid(format!("export {index} has invalid filter flags or padding")));
        }
        let absolute_serial_offset = u64::from(header_size).checked_add(cooked_serial_offset)
            .ok_or_else(|| invalid(format!("export {index} serial offset overflows")))?;
        let serial_end = absolute_serial_offset.checked_add(cooked_serial_size)
            .ok_or_else(|| invalid(format!("export {index} serial range overflows")))?;
        if serial_end > bytes.len() as u64 {
            return Err(invalid(format!("export {index} serial range exceeds the package chunk")));
        }
        exports.push(ZenPackageExport {
            index: index as u32, cooked_serial_offset, cooked_serial_size, object_name_raw,
            outer_index_raw, class_index_raw, super_index_raw, template_index_raw,
            public_export_hash, object_flags, filter_flags, absolute_serial_offset,
            object_name: resolve_mapped_name(object_name_raw, &name_map),
        });
    }

    let (cell_imports_raw, cell_exports) = if let (Some(cell_import_start), Some(cell_export_start)) =
        (cell_import_map_offset, cell_export_map_offset) {
        if cell_import_start < export_map_end || cell_export_start < cell_import_start
            || export_bundle_entries_offset < cell_export_start {
            return Err(invalid("cell import/export map offsets are not monotonic"));
        }
        let imports = bytes[cell_import_start..cell_export_start].chunks_exact(8)
            .map(|record| u64::from_le_bytes(record.try_into().expect("fixed-width chunk")))
            .collect::<Vec<_>>();
        let _import_count = table_count(cell_import_start, cell_export_start, 8, "cell import map")?;
        let export_count = table_count(cell_export_start, export_bundle_entries_offset, 40, "cell export map")?;
        let mut exports = Vec::with_capacity(export_count as usize);
        for (index, record) in bytes[cell_export_start..export_bundle_entries_offset].chunks_exact(40).enumerate() {
            let cooked_serial_offset = u64::from_le_bytes(record[0..8].try_into().expect("fixed-width chunk"));
            let cooked_serial_layout_size = u64::from_le_bytes(record[8..16].try_into().expect("fixed-width chunk"));
            let cooked_serial_size = u64::from_le_bytes(record[16..24].try_into().expect("fixed-width chunk"));
            let cpp_class_info_raw = u64::from_le_bytes(record[24..32].try_into().expect("fixed-width chunk"));
            let public_export_hash = u64::from_le_bytes(record[32..40].try_into().expect("fixed-width chunk"));
            let absolute_serial_offset = u64::from(header_size).checked_add(cooked_serial_offset)
                .ok_or_else(|| invalid(format!("cell export {index} serial offset overflows")))?;
            if absolute_serial_offset.checked_add(cooked_serial_size)
                .is_none_or(|end| end > bytes.len() as u64) {
                return Err(invalid(format!("cell export {index} serial range exceeds the package chunk")));
            }
            exports.push(ZenCellExport {
                cooked_serial_offset, cooked_serial_layout_size, cooked_serial_size,
                cpp_class_info_raw, public_export_hash, absolute_serial_offset,
            });
        }
        (imports, exports)
    } else {
        (Vec::new(), Vec::new())
    };
    let package_name = resolve_mapped_name(name_raw, &name_map);
    let (bundle_end, dependency_bundle_headers_offset, dependency_bundle_entries_offset, imported_package_names_offset, graph_data_offset, graph_data_size) =
        if container_header_version >= 3 {
            let headers = checked_offset(dependency_bundle_headers_offset_raw.ok_or_else(|| invalid("dependency-header offset missing"))?, "dependency-header offset", bytes.len())?;
            let entries = checked_offset(dependency_bundle_entries_offset_raw.ok_or_else(|| invalid("dependency-entry offset missing"))?, "dependency-entry offset", bytes.len())?;
            let names = checked_offset(imported_package_names_offset_raw.ok_or_else(|| invalid("imported-package-name offset missing"))?, "imported-package-name offset", bytes.len())?;
            if headers < export_bundle_entries_offset || entries < headers || names < entries {
                return Err(invalid("dependency table offsets are not monotonic"));
            }
            (headers, Some(headers as u32), Some(entries as u32), Some(names as u32), None, None)
        } else {
            let graph = checked_offset(graph_data_offset_raw.ok_or_else(|| invalid("graph-data offset missing"))?, "graph-data offset", bytes.len())?;
            if graph < export_bundle_entries_offset { return Err(invalid("graph-data offset precedes export bundle entries")); }
            (graph, None, None, None, Some(graph as u32), graph_data_size_raw.map(|v| v as u32))
        };
    if (header_size as usize) < bundle_end { return Err(invalid("package header size ends before its export/dependency tables")); }
    let export_bundle_entry_count = table_count(export_bundle_entries_offset, bundle_end, EXPORT_BUNDLE_ENTRY_SIZE, "export bundle entry")?;
    let mut export_bundle_entries = Vec::with_capacity(export_bundle_entry_count as usize);
    for record in bytes[export_bundle_entries_offset..bundle_end].chunks_exact(8) {
        let local_export_index = u32::from_le_bytes(record[0..4].try_into().map_err(|_| invalid("invalid bundle export index"))?);
        let command_type = u32::from_le_bytes(record[4..8].try_into().map_err(|_| invalid("invalid bundle command"))?);
        if local_export_index >= export_count || command_type > 1 {
            return Err(invalid("export bundle entry references an invalid export or command"));
        }
        export_bundle_entries.push(ZenExportBundleEntry { local_export_index, command_type });
    }

    let (dependency_bundle_header_count, dependency_bundle_headers, dependency_entry_count, dependency_entries_raw) =
        if container_header_version >= 3 {
            let headers_start = bundle_end;
            let entries_start = dependency_bundle_entries_offset.unwrap() as usize;
            let names_start = imported_package_names_offset.unwrap() as usize;
            let header_count = table_count(headers_start, entries_start, DEPENDENCY_BUNDLE_HEADER_SIZE, "dependency bundle header")?;
            let entry_count = table_count(entries_start, names_start, DEPENDENCY_ENTRY_SIZE, "dependency entry")?;
            let mut headers = Vec::with_capacity(header_count as usize);
            let mut expected_first_entry = 0_u32;
            for record in bytes[headers_start..entries_start].chunks_exact(20) {
                let mut r = Cursor::new(record);
                let first_entry_index = r.i32()?;
                let counts = [r.u32()?, r.u32()?, r.u32()?, r.u32()?];
                let first = u32::try_from(first_entry_index).map_err(|_| invalid("dependency first-entry index is negative"))?;
                if first != expected_first_entry {
                    return Err(invalid("dependency bundle entry ranges are not contiguous and ordered"));
                }
                expected_first_entry = counts.iter().try_fold(expected_first_entry, |sum, value| sum.checked_add(*value))
                    .ok_or_else(|| invalid("dependency count sum overflows"))?;
                if expected_first_entry > entry_count {
                    return Err(invalid("dependency bundle header references entries outside its table"));
                }
                headers.push(ZenDependencyBundleHeader {
                    first_entry_index: first, create_before_create: counts[0], serialize_before_create: counts[1],
                    create_before_serialize: counts[2], serialize_before_serialize: counts[3],
                });
            }
            if expected_first_entry != entry_count {
                return Err(invalid("dependency bundle entries contain unreferenced trailing records"));
            }
            let raw = bytes[entries_start..names_start].chunks_exact(4).map(|b| i32::from_le_bytes(b.try_into().expect("fixed-width chunk"))).collect::<Vec<_>>();
            (header_count, headers, entry_count, raw)
        } else { (0, Vec::new(), 0, Vec::new()) };

    let dependency_edges = if container_header_version >= 3 {
        build_dependency_edges(
            &dependency_bundle_headers, &dependency_entries_raw,
            export_count, cell_exports.len() as u32, &imports_raw, &cell_imports_raw,
        )?
    } else {
        Vec::new()
    };

    let dependency_load_order = build_dependency_load_order(
        &dependency_edges, export_count, cell_exports.len() as u32,
    );

    let imported_package_names = if let Some(offset) = imported_package_names_offset {
        decode_imported_package_names(&bytes, offset as usize, header_size as usize)?
    } else {
        Vec::new()
    };

    // UE4.27 legacy package-import payloads are path hashes, not this UE5 pair.
    let package_import_references = if container_header_version >= 3 {
        decode_package_import_references(
            &imports_raw, &cell_imports_raw, &imported_package_names,
            &imported_public_export_hashes,
        )?
    } else { Vec::new() };

    let mut warnings = Vec::new();
    if name_map.is_empty() { warnings.push("Package name map is empty or not available for this legacy format".into()); }
    if package_name.is_none() && !name_map.is_empty() { warnings.push("Package summary name could not be resolved in the package name map".into()); }
    if versioning_info.as_ref().is_some_and(|info| info.zen_version > 3) { warnings.push("Zen package version is newer than the currently known enum values; raw value was preserved".into()); }
    if container_header_version < 3 { warnings.push("Legacy graph-data records are not decoded; only the summary and package maps are inspected".into()); }

    Ok(ZenPackageSummaryReport {
        container_header_version, has_versioning_info, versioning_info, imported_public_export_hashes,
        name_map, name_map_hash_version, package_name,
        cell_import_map_offset: cell_import_map_offset_raw.map(|v| v as u32),
        cell_export_map_offset: cell_export_map_offset_raw.map(|v| v as u32),
        cell_imports_raw, cell_exports, header_size, name_raw, source_name_raw,
        package_flags, cooked_header_size,
        imported_public_export_hashes_offset: imported_hashes_offset.map(|v| u32::try_from(v).unwrap_or(u32::MAX)),
        name_map_names_offset: name_map_names_offset.map(|v| u32::try_from(v).unwrap_or(u32::MAX)),
        name_map_names_size: name_map_names_size.map(|v| u32::try_from(v).unwrap_or(u32::MAX)),
        name_map_hashes_offset: name_map_hashes_offset.map(|v| u32::try_from(v).unwrap_or(u32::MAX)),
        name_map_hashes_size: name_map_hashes_size.map(|v| u32::try_from(v).unwrap_or(u32::MAX)),
        import_map_offset: import_map_offset as u32, export_map_offset: export_map_offset as u32,
        export_bundle_entries_offset: export_bundle_entries_offset as u32, graph_data_offset,
        graph_data_size, dependency_bundle_headers_offset, dependency_bundle_entries_offset,
        imported_package_names_offset, summary_size: summary_size as u32, import_count, imports_raw,
        package_import_references,
        export_count, exports, export_bundle_entry_count, export_bundle_entries,
        dependency_bundle_header_count, dependency_bundle_headers, dependency_entry_count,
        dependency_entries_raw, dependency_edges, dependency_load_order, imported_package_names, warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, time::{SystemTime, UNIX_EPOCH}};
    fn temp_file(bytes: &[u8]) -> std::path::PathBuf {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("reconstruction-zen-{nonce}.bin"));
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(bytes).unwrap();
        path
    }
    fn put_u32(b: &mut Vec<u8>, v: u32) { b.extend_from_slice(&v.to_le_bytes()); }
    fn put_i32(b: &mut Vec<u8>, v: i32) { b.extend_from_slice(&v.to_le_bytes()); }
    fn put_u64(b: &mut Vec<u8>, v: u64) { b.extend_from_slice(&v.to_le_bytes()); }


    #[test]
    fn decodes_unversioned_property_fragments_and_zero_mask() {
        let first = 2_u16 | 0x0080 | (3_u16 << 9);
        let last = 0x0100 | (2_u16 << 9);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&first.to_le_bytes());
        bytes.extend_from_slice(&last.to_le_bytes());
        bytes.push(0b0000_0101);
        let report = inspect_unreal_unversioned_property_header(&bytes).unwrap();
        assert_eq!(report.bytes_consumed, 5);
        assert_eq!(report.zero_mask_bit_count, 3);
        assert_eq!(report.fragments.len(), 2);
        assert_eq!(report.fragments[0].first_property_index, 2);
        assert_eq!(report.fragments[1].first_property_index, 6);
        assert_eq!(report.property_slots.iter().map(|slot| (slot.property_index, slot.is_zero)).collect::<Vec<_>>(), vec![
            (2, true), (3, false), (4, true), (6, false), (7, false),
        ]);
        assert!(report.has_non_zero_values);
    }

    #[test]
    fn decodes_unversioned_zero_mask_word_boundaries() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(0x0100_u16 | (17_u16 << 9)).to_le_bytes());
        bytes.extend_from_slice(&[0; 8]);
        let report = inspect_unreal_unversioned_property_header(&bytes).unwrap();
        assert_eq!(report.zero_mask_bit_count, 0);
        assert_eq!(report.property_slots.len(), 17);
        assert!(report.property_slots.iter().all(|slot| !slot.is_zero));
        assert_eq!(report.bytes_consumed, 2);

        let mut masked = Vec::new();
        masked.extend_from_slice(&(0x0100_u16 | 0x0080 | (17_u16 << 9)).to_le_bytes());
        masked.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0, 0, 0]);
        let report = inspect_unreal_unversioned_property_header(&masked).unwrap();
        assert_eq!(report.zero_mask_bit_count, 17);
        assert_eq!(report.bytes_consumed, 10);
        assert!(report.property_slots[..16].iter().all(|slot| slot.is_zero));
        assert!(!report.property_slots[16].is_zero);
        assert!(!report.has_non_zero_values);
    }

    #[test]
    fn rejects_truncated_and_unterminated_unversioned_headers() {
        assert!(inspect_unreal_unversioned_property_header(&[]).is_err());
        assert!(inspect_unreal_unversioned_property_header(&[0, 0]).is_err());
        let mut truncated_mask = Vec::new();
        truncated_mask.extend_from_slice(&(0x0100_u16 | 0x0080 | (9_u16 << 9)).to_le_bytes());
        truncated_mask.push(0);
        assert!(inspect_unreal_unversioned_property_header(&truncated_mask).is_err());
    }

    #[test]
    fn rejects_unversioned_property_index_overflow() {
        let mut bytes = Vec::new();
        for _ in 0..=4_000 {
            bytes.extend_from_slice(&(127_u16 | (127_u16 << 9)).to_le_bytes());
        }
        bytes.extend_from_slice(&(0x0100_u16 | 127_u16 | (127_u16 << 9)).to_le_bytes());
        assert!(inspect_unreal_unversioned_property_header(&bytes).is_err());
    }

    #[test]
    fn resolves_ue5_package_import_indices_to_names_and_export_hashes() {
        let names = vec!["/Game/Materials/Base".to_owned(), "/Game/Textures/Albedo".to_owned()];
        let hashes = vec![0x1122_u64, 0x3344_u64];
        let package_import = (2_u64 << 62) | (1_u64 << 32);
        let script_import = (1_u64 << 62) | 0x55;
        let refs = decode_package_import_references(&[package_import, script_import], &[], &names, &hashes).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].map_kind, "import");
        assert_eq!(refs[0].map_index, 0);
        assert_eq!(refs[0].imported_package_index, 1);
        assert_eq!(refs[0].imported_public_export_hash_index, 0);
        assert_eq!(refs[0].package_name, "/Game/Textures/Albedo");
        assert_eq!(refs[0].public_export_hash, 0x1122);
    }

    #[test]
    fn resolves_cell_package_imports_and_rejects_out_of_range_indices() {
        let names = vec!["/Game/World".to_owned()];
        let hashes = vec![0xAABB_u64];
        let package_import = (2_u64 << 62);
        let refs = decode_package_import_references(&[], &[package_import], &names, &hashes).unwrap();
        assert_eq!(refs[0].map_kind, "cell_import");
        assert_eq!(refs[0].package_name, "/Game/World");
        let bad_package = (2_u64 << 62) | (1_u64 << 32);
        assert!(decode_package_import_references(&[bad_package], &[], &names, &hashes).is_err());
        let bad_hash = (2_u64 << 62) | 1_u64;
        assert!(decode_package_import_references(&[bad_hash], &[], &names, &hashes).is_err());
    }

    #[test]
    fn reads_bounded_zen_export_serial_ranges() {
        assert_eq!(read_zen_serial_range(b"0123456789", 2, 4, "test").unwrap(), b"2345");
        assert!(read_zen_serial_range(b"0123456789", 8, 4, "test").is_err());
        assert!(read_zen_serial_range(b"0123456789", u64::MAX, 1, "test").is_err());
        assert!(read_zen_serial_range(b"0123456789", 0, MAX_ZEN_EXPORT_PAYLOAD_BYTES + 1, "test").is_err());
    }

    #[test]
    fn parses_imported_package_name_batch_and_number_suffixes() {
        let mut b = Vec::new();
        put_u32(&mut b, 0); put_u32(&mut b, 116); put_u64(&mut b, 0);
        put_u32(&mut b, 0); put_u32(&mut b, 0);
        put_i32(&mut b, 56); put_i32(&mut b, 64); put_i32(&mut b, 64);
        put_i32(&mut b, 64); put_i32(&mut b, 64); put_i32(&mut b, 64); put_i32(&mut b, 64);
        put_u32(&mut b, 0);
        b.resize(56, 0);
        put_u64(&mut b, 0xAABBCCDD);
        assert_eq!(b.len(), 64);
        put_u32(&mut b, 2); put_u32(&mut b, 8); put_u64(&mut b, 0xC1640000);
        b.extend_from_slice(&[0; 16]);
        b.extend_from_slice(&4_i16.to_be_bytes());
        b.extend_from_slice(&4_i16.to_be_bytes());
        b.extend_from_slice(b"CoreGame");
        put_i32(&mut b, 0); put_i32(&mut b, 2);
        assert_eq!(b.len(), 116);
        let path = temp_file(&b);
        let report = inspect_unreal_zen_package_summary(&path, 3).unwrap();
        assert_eq!(report.imported_package_names, vec!["Core", "Game_1"]);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_negative_imported_package_name_number() {
        let mut b = Vec::new();
        put_u32(&mut b, 0); put_u32(&mut b, 95); put_u64(&mut b, 0);
        put_u32(&mut b, 0); put_u32(&mut b, 0);
        put_i32(&mut b, 56); put_i32(&mut b, 64); put_i32(&mut b, 64);
        put_i32(&mut b, 64); put_i32(&mut b, 64); put_i32(&mut b, 64); put_i32(&mut b, 64);
        put_u32(&mut b, 0);
        b.resize(56, 0); put_u64(&mut b, 0);
        put_u32(&mut b, 1); put_u32(&mut b, 1); put_u64(&mut b, 0);
        b.extend_from_slice(&[0; 8]); b.extend_from_slice(&1_i16.to_be_bytes());
        b.extend_from_slice(b"X"); put_i32(&mut b, -1);
        assert_eq!(b.len(), 95);
        let path = temp_file(&b);
        assert!(inspect_unreal_zen_package_summary(&path, 3).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn parses_ue5_zen_summary_and_relationship_tables() {
        let mut b = Vec::new();
        put_u32(&mut b, 0); put_u32(&mut b, 176); put_u64(&mut b, 0x1122);
        put_u32(&mut b, 1); put_u32(&mut b, 64); put_i32(&mut b, 56);
        put_i32(&mut b, 64); put_i32(&mut b, 72); put_i32(&mut b, 144);
        put_i32(&mut b, 152); put_i32(&mut b, 172); put_i32(&mut b, 176);
        b.resize(64, 0);
        put_u64(&mut b, 0xAABBCCDD);
        put_u64(&mut b, 0); put_u64(&mut b, 8); put_u64(&mut b, 0x22);
        put_u64(&mut b, 0); put_u64(&mut b, 1); put_u64(&mut b, 0); put_u64(&mut b, 0);
        put_u64(&mut b, 0x33); put_u32(&mut b, 1); b.extend_from_slice(&[0,0,0,0]);
        put_u32(&mut b, 0); put_u32(&mut b, 0);
        put_i32(&mut b, 0); put_u32(&mut b, 1); for _ in 0..3 { put_u32(&mut b, 0); }
        put_i32(&mut b, 0);
        b.resize(192, 0);
        let path = temp_file(&b);
        let report = inspect_unreal_zen_package_summary(&path, 3).unwrap();
        assert_eq!(report.name_raw, 0x1122);
        assert_eq!(report.import_count, 1);
        assert_eq!(report.imports_raw[0], 0xAABBCCDD);
        assert_eq!(report.export_count, 1);
        assert_eq!(report.exports[0].object_name_raw, 0x22);
        assert_eq!(report.export_bundle_entry_count, 1);
        assert_eq!(report.dependency_bundle_header_count, 1);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn parses_zen_versioning_info_and_imported_public_export_hashes() {
        let mut b = Vec::new();
        // UE5 ContainerHeader v3 summary (52 bytes).
        put_u32(&mut b, 1); put_u32(&mut b, 136); put_u64(&mut b, 0x1122);
        put_u32(&mut b, 0); put_u32(&mut b, 64); put_i32(&mut b, 112);
        put_i32(&mut b, 128); put_i32(&mut b, 136); put_i32(&mut b, 136);
        put_i32(&mut b, 136); put_i32(&mut b, 136); put_i32(&mut b, 136);
        assert_eq!(b.len(), 52);
        put_u32(&mut b, 3); put_i32(&mut b, 522); put_i32(&mut b, 1008);
        put_i32(&mut b, 7); put_i32(&mut b, 1);
        b.extend_from_slice(&[0x11; 16]); put_i32(&mut b, 42);
        b.resize(112, 0);
        put_u64(&mut b, 0x0102_0304_0506_0708);
        put_u64(&mut b, 0x1112_1314_1516_1718);
        put_u64(&mut b, 0xAABBCCDD);
        assert_eq!(b.len(), 136);
        b.resize(176, 0);
        let path = temp_file(&b);
        let report = inspect_unreal_zen_package_summary(&path, 3).unwrap();
        let versioning = report.versioning_info.unwrap();
        assert_eq!(versioning.zen_version, 3);
        assert_eq!(versioning.package_file_version_ue4, 522);
        assert_eq!(versioning.package_file_version_ue5, 1008);
        assert_eq!(versioning.licensee_version, 7);
        assert_eq!(versioning.custom_versions.len(), 1);
        assert_eq!(versioning.custom_versions[0].guid, [0x11; 16]);
        assert_eq!(versioning.custom_versions[0].version, 42);
        assert_eq!(report.imported_public_export_hashes, vec![
            0x0102_0304_0506_0708, 0x1112_1314_1516_1718
        ]);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_truncated_zen_custom_version_records() {
        let mut b = Vec::new();
        put_u32(&mut b, 1); put_u32(&mut b, 128); put_u64(&mut b, 0);
        put_u32(&mut b, 0); put_u32(&mut b, 64); put_i32(&mut b, 0);
        put_i32(&mut b, 64); put_i32(&mut b, 64); put_i32(&mut b, 64);
        put_i32(&mut b, 64); put_i32(&mut b, 64); put_i32(&mut b, 64);
        put_u32(&mut b, 3); put_i32(&mut b, 522); put_i32(&mut b, 1008);
        put_i32(&mut b, 0); put_i32(&mut b, 1);
        b.extend_from_slice(&[0xAA; 8]);
        b.resize(80, 0);
        let path = temp_file(&b);
        assert!(inspect_unreal_zen_package_summary(&path, 3).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn parses_ue56_cell_maps_and_resolves_package_and_export_names() {
        let mut b = Vec::new();
        // ContainerHeader v5 summary.
        put_u32(&mut b, 1); put_u32(&mut b, 304); put_u64(&mut b, 0);
        put_u32(&mut b, 0); put_u32(&mut b, 64); put_i32(&mut b, 112);
        put_i32(&mut b, 128); put_i32(&mut b, 136); put_i32(&mut b, 256);
        put_i32(&mut b, 264); put_i32(&mut b, 304); put_i32(&mut b, 304);
        assert_eq!(b.len(), 52);
        // Versioning: Zen v3, UE 5.6, no custom versions; then UE5.6 cell map offsets.
        put_u32(&mut b, 3); put_i32(&mut b, 522); put_i32(&mut b, 1015);
        put_i32(&mut b, 0); put_i32(&mut b, 0);
        put_i32(&mut b, 208); put_i32(&mut b, 216);
        // One-entry package name map ("Test").
        put_u32(&mut b, 1); put_u32(&mut b, 4); put_u64(&mut b, 0xC164_0000);
        put_u64(&mut b, 0); b.extend_from_slice(&4_i16.to_be_bytes()); b.extend_from_slice(b"Test");
        b.resize(112, 0);
        put_u64(&mut b, 0x1111_2222_3333_4444);
        put_u64(&mut b, 0x5555_6666_7777_8888);
        put_u64(&mut b, 0xAABBCCDD); // one import
        // One regular export, named by package-name-map index zero.
        put_u64(&mut b, 0); put_u64(&mut b, 8); put_u64(&mut b, 0);
        for _ in 0..5 { put_u64(&mut b, 0); }
        put_u32(&mut b, 1); b.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(b.len(), 208);
        put_u64(&mut b, 0xDEADBEEF); // cell import
        put_u64(&mut b, 8); put_u64(&mut b, 8); put_u64(&mut b, 8);
        put_u64(&mut b, 0); put_u64(&mut b, 0x1234); // cell export
        put_u32(&mut b, 0); put_u32(&mut b, 0); // export bundle entry
        put_i32(&mut b, 0); for _ in 0..4 { put_u32(&mut b, 0); } // regular export dependency header
        put_i32(&mut b, 0); for _ in 0..4 { put_u32(&mut b, 0); } // cell export dependency header
        assert_eq!(b.len(), 304);
        b.resize(320, 0);
        let path = temp_file(&b);
        let report = inspect_unreal_zen_package_summary(&path, 5).unwrap();
        assert_eq!(report.package_name.as_deref(), Some("Test"));
        assert_eq!(report.name_map, vec!["Test"]);
        assert_eq!(report.exports.len(), 1);
        assert_eq!(report.exports[0].object_name.as_deref(), Some("Test"));
        assert_eq!(report.cell_imports_raw, vec![0xDEADBEEF]);
        assert_eq!(report.cell_exports.len(), 1);
        assert_eq!(report.cell_exports[0].cooked_serial_layout_size, 8);
        assert_eq!(report.cell_exports[0].public_export_hash, 0x1234);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn builds_typed_dependency_edges_for_export_import_and_cell_indices() {
        let headers = vec![
            ZenDependencyBundleHeader { first_entry_index: 0, create_before_create: 1, serialize_before_create: 1, create_before_serialize: 1, serialize_before_serialize: 1 },
            ZenDependencyBundleHeader { first_entry_index: 4, create_before_create: 0, serialize_before_create: 0, create_before_serialize: 0, serialize_before_serialize: 0 },
        ];
        let package_import_raw = (2_u64 << 62) | 7;
        let edges = build_dependency_edges(&headers, &[1, -1, 2, -2], 1, 1, &[package_import_raw], &[package_import_raw]).unwrap();
        assert_eq!(edges.len(), 4);
        assert_eq!((edges[0].source_command_type.as_str(), edges[0].dependency_command_type.as_str()), ("create", "create"));
        assert_eq!(edges[0].target_kind, "export");
        assert_eq!(edges[0].target_index, Some(0));
        assert_eq!((edges[1].source_command_type.as_str(), edges[1].dependency_command_type.as_str()), ("create", "serialize"));
        assert_eq!(edges[1].target_kind, "import");
        assert_eq!(edges[1].target_package_object_kind.as_deref(), Some("package_import"));
        assert_eq!((edges[2].source_command_type.as_str(), edges[2].dependency_command_type.as_str()), ("serialize", "create"));
        assert_eq!(edges[2].target_kind, "cell_export");
        assert_eq!(edges[2].target_index, Some(0));
        assert_eq!((edges[3].source_command_type.as_str(), edges[3].dependency_command_type.as_str()), ("serialize", "serialize"));
        assert_eq!(edges[3].target_kind, "cell_import");
        assert_eq!(edges[3].target_package_object_kind.as_deref(), Some("package_import"));
    }

    #[test]
    fn computes_deterministic_create_serialize_load_order() {
        let edges = vec![ZenDependencyEdge {
            source_export_index: 0,
            source_export_kind: "export".into(),
            source_command_type: "create".into(),
            dependency_command_type: "create".into(),
            target_kind: "export".into(),
            target_index: Some(1),
            target_raw_index: 2,
            target_package_object_kind: None,
            target_package_object_raw: None,
        }, ZenDependencyEdge {
            source_export_index: 0,
            source_export_kind: "export".into(),
            source_command_type: "serialize".into(),
            dependency_command_type: "create".into(),
            target_kind: "import".into(),
            target_index: Some(0),
            target_raw_index: -1,
            target_package_object_kind: Some("package_import".into()),
            target_package_object_raw: Some((2_u64 << 62) | 9),
        }];
        let order = build_dependency_load_order(&edges, 2, 0);
        assert_eq!(order.status, "complete");
        assert_eq!(order.ordered_node_ids, vec![2, 0, 1, 3]);
        assert_eq!(order.external_package_dependency_count, 1);
    }

    #[test]
    fn reports_dependency_cycles_and_nodes_blocked_behind_them() {
        let edges = vec![
            ZenDependencyEdge {
                source_export_index: 0, source_export_kind: "export".into(),
                source_command_type: "create".into(), dependency_command_type: "create".into(),
                target_kind: "export".into(), target_index: Some(1), target_raw_index: 2,
                target_package_object_kind: None, target_package_object_raw: None,
            },
            ZenDependencyEdge {
                source_export_index: 1, source_export_kind: "export".into(),
                source_command_type: "create".into(), dependency_command_type: "create".into(),
                target_kind: "export".into(), target_index: Some(0), target_raw_index: 1,
                target_package_object_kind: None, target_package_object_raw: None,
            },
        ];
        let order = build_dependency_load_order(&edges, 2, 0);
        assert_eq!(order.status, "cycle_detected");
        assert!(order.ordered_node_ids.is_empty());
        assert_eq!(order.blocked_node_ids, vec![0, 1, 2, 3]);
    }

    #[test]
    fn skips_topological_order_above_bounded_node_budget() {
        let order = build_dependency_load_order(&[], 500_001, 0);
        assert_eq!(order.status, "skipped_node_limit");
        assert_eq!(order.total_node_count, 1_000_002);
        assert!(order.ordered_node_ids.is_empty());
    }

    #[test]
    fn rejects_dependency_headers_with_gaps_or_wrong_extended_export_count() {
        let gap = vec![
            ZenDependencyBundleHeader { first_entry_index: 0, create_before_create: 1, serialize_before_create: 0, create_before_serialize: 0, serialize_before_serialize: 0 },
            ZenDependencyBundleHeader { first_entry_index: 2, create_before_create: 0, serialize_before_create: 0, create_before_serialize: 0, serialize_before_serialize: 0 },
        ];
        assert!(build_dependency_edges(&gap, &[1], 1, 1, &[], &[]).is_err());
        let missing_cell_header = vec![
            ZenDependencyBundleHeader { first_entry_index: 0, create_before_create: 0, serialize_before_create: 0, create_before_serialize: 0, serialize_before_serialize: 0 },
        ];
        assert!(build_dependency_edges(&missing_cell_header, &[], 1, 1, &[], &[]).is_err());
    }

    #[test]
    fn rejects_dependency_indices_outside_combined_export_and_import_maps() {
        let headers = vec![ZenDependencyBundleHeader {
            first_entry_index: 0, create_before_create: 1, serialize_before_create: 0,
            create_before_serialize: 0, serialize_before_serialize: 0,
        }];
        assert!(build_dependency_edges(&headers, &[3], 1, 1, &[], &[]).is_err());
        assert!(build_dependency_edges(&headers, &[-2], 1, 0, &[2], &[]).is_err());
    }

    #[test]
    fn rejects_invalid_zen_offsets_and_container_versions() {
        let mut b = vec![0_u8; 80];
        b[4..8].copy_from_slice(&64_u32.to_le_bytes());
        let path = temp_file(&b);
        assert!(inspect_unreal_zen_package_summary(&path, 6).is_err());
        assert!(inspect_unreal_zen_package_summary(&path, 3).is_err());
        fs::remove_file(path).unwrap();
    }
}
