//! Bounded semantic inspection of Unity object payloads using their TypeTrees.
//!
//! This module extracts object-to-object PPtr edges without instantiating Unity
//! classes, executing scripts, or attempting to resolve encrypted content.

use crate::{
    read_unity_serialized_objects, MetadataEndianness, UnitySerializedFileError,
    UnitySerializedType, UnityTypeTreeNode,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use thiserror::Error;

const MAX_OBJECT_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;
const MAX_TOTAL_PAYLOAD_BYTES: usize = 512 * 1024 * 1024;
const MAX_STRING_OR_BLOB_BYTES: usize = 16 * 1024 * 1024;
const MAX_ARRAY_ELEMENTS: usize = 1_000_000;
const MAX_TREE_DEPTH: usize = 256;
const MAX_REFERENCES_PER_OBJECT: usize = 1_000_000;
const MAX_REFERENCES_PER_FILE: usize = 2_000_000;
const MAX_PROPERTIES_PER_OBJECT: usize = 100_000;
const MAX_PROPERTIES_PER_FILE: usize = 2_000_000;
const ALIGN_BYTES: i32 = 0x4000;
const ANY_CHILD_USES_ALIGN_BYTES: i32 = 0x8000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnityObjectReference {
    /// External file index (0 = this SerializedFile, positive = 1-based external reference).
    pub file_id: i32,
    /// Local object identifier in the selected SerializedFile.
    pub path_id: i64,
    /// TypeTree property path, including array indices where applicable.
    pub property_path: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum UnityScalarValue {
    Bool(bool),
    Signed(i64),
    Unsigned(u64),
    Float(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnityObjectProperty {
    pub property_path: String,
    pub value: UnityScalarValue,
}

/// Opaque byte payloads preserved from TypeTree TypelessData fields.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnityObjectBinaryProperty {
    pub property_path: String,
    pub bytes: Vec<u8>,
}

/// Scalar and opaque binary fields decoded from one serialized object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnityObjectDecodedData {
    pub properties: Vec<UnityObjectProperty>,
    pub binary_properties: Vec<UnityObjectBinaryProperty>,
    pub endianness: MetadataEndianness,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnityObjectReferenceScan {
    pub source_path_id: i64,
    pub references: Vec<UnityObjectReference>,
    pub properties: Vec<UnityObjectProperty>,
    /// A per-object warning does not invalidate references found in other objects.
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnityReferenceScan {
    pub unity_version: String,
    pub objects: Vec<UnityObjectReferenceScan>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Error)]
pub enum UnityPayloadError {
    #[error(transparent)]
    SerializedFile(#[from] UnitySerializedFileError),
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

struct PayloadReader<'a> {
    bytes: &'a [u8],
    position: usize,
    endianness: MetadataEndianness,
}

impl<'a> PayloadReader<'a> {
    fn new(bytes: &'a [u8], endianness: MetadataEndianness) -> Self {
        Self { bytes, position: 0, endianness }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self.position.checked_add(length)
            .ok_or_else(|| "payload cursor overflow".to_string())?;
        let value = self.bytes.get(self.position..end)
            .ok_or_else(|| "TypeTree read exceeds the object's payload".to_string())?;
        self.position = end;
        Ok(value)
    }

    fn skip(&mut self, length: usize) -> Result<(), String> {
        self.take(length).map(|_| ())
    }

    fn read_i32(&mut self) -> Result<i32, String> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("fixed four-byte slice");
        Ok(match self.endianness {
            MetadataEndianness::Little => i32::from_le_bytes(bytes),
            MetadataEndianness::Big => i32::from_be_bytes(bytes),
        })
    }

    fn read_i64(&mut self) -> Result<i64, String> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("fixed eight-byte slice");
        Ok(match self.endianness {
            MetadataEndianness::Little => i64::from_le_bytes(bytes),
            MetadataEndianness::Big => i64::from_be_bytes(bytes),
        })
    }

    fn align_to_4(&mut self) -> Result<(), String> {
        let padding = (4 - (self.position & 3)) & 3;
        self.skip(padding)
    }
}

fn subtree_end(nodes: &[UnityTypeTreeNode], index: usize) -> usize {
    let level = nodes[index].level;
    let mut end = index + 1;
    while end < nodes.len() && nodes[end].level > level {
        end += 1;
    }
    end
}

fn direct_children(nodes: &[UnityTypeTreeNode], index: usize) -> Vec<usize> {
    let child_level = nodes[index].level.saturating_add(1);
    let mut children = Vec::new();
    let mut cursor = index + 1;
    let end = subtree_end(nodes, index);
    while cursor < end {
        if nodes[cursor].level == child_level {
            children.push(cursor);
            cursor = subtree_end(nodes, cursor);
        } else {
            cursor += 1;
        }
    }
    children
}

fn append_path(parent: &str, field: Option<&str>) -> String {
    match (parent.is_empty(), field.filter(|value| !value.is_empty())) {
        (true, Some(field)) => field.to_owned(),
        (false, Some(field)) => format!("{parent}.{field}"),
        (_, None) => parent.to_owned(),
    }
}

fn primitive_size(type_name: &str) -> Option<usize> {
    match type_name {
        "bool" | "char" | "SInt8" | "UInt8" => Some(1),
        "short" | "SInt16" | "UInt16" | "unsigned short" => Some(2),
        "int" | "SInt32" | "UInt32" | "unsigned int" | "float" => Some(4),
        "long long" | "SInt64" | "UInt64" | "unsigned long long" | "double" | "FileSize" => Some(8),
        "Hash128" => Some(16),
        _ => None,
    }
}

fn apply_node_alignment(node: &UnityTypeTreeNode, reader: &mut PayloadReader<'_>) -> Result<(), String> {
    if node.meta_flags & (ALIGN_BYTES | ANY_CHILD_USES_ALIGN_BYTES) != 0 {
        reader.align_to_4()?;
    }
    Ok(())
}

fn push_property(
    properties: &mut Vec<UnityObjectProperty>,
    property_path: String,
    value: UnityScalarValue,
) -> Result<(), String> {
    if properties.len() >= MAX_PROPERTIES_PER_OBJECT {
        return Err(format!(
            "object property count exceeds the {MAX_PROPERTIES_PER_OBJECT} safety limit"
        ));
    }
    properties.push(UnityObjectProperty { property_path, value });
    Ok(())
}

fn parse_node(
    nodes: &[UnityTypeTreeNode],
    index: usize,
    reader: &mut PayloadReader<'_>,
    references: &mut Vec<UnityObjectReference>,
    parent_path: &str,
    depth: usize,
    is_array_data_element: bool,
    properties: &mut Vec<UnityObjectProperty>,
    binary_properties: &mut Vec<UnityObjectBinaryProperty>,
    capture_binary: bool,
) -> Result<usize, String> {
    if depth > MAX_TREE_DEPTH {
        return Err("TypeTree nesting exceeds the 256-level safety limit".into());
    }
    let node = nodes.get(index).ok_or_else(|| "TypeTree node index is invalid".to_string())?;
    let end = subtree_end(nodes, index);
    let children = direct_children(nodes, index);
    let type_name = node.type_name.as_deref().unwrap_or("");
    // "Array" and its "data" child are serialization scaffolding, not
    // user-visible property names. Keep paths as field[index].subfield.
    let path = if index == 0
        || is_array_data_element
        || (type_name == "Array" && node.field_name.as_deref() == Some("Array"))
    {
        parent_path.to_owned()
    } else {
        append_path(parent_path, node.field_name.as_deref())
    };

    if type_name.starts_with("PPtr<") {
        if children.len() < 2
            || nodes[children[0]].field_name.as_deref() != Some("m_FileID")
            || nodes[children[1]].field_name.as_deref() != Some("m_PathID")
        {
            return Err(format!("{} has an unsupported PPtr TypeTree layout", if path.is_empty() { type_name } else { &path }));
        }
        let file_id = reader.read_i32()?;
        apply_node_alignment(&nodes[children[0]], reader)?;
        let path_id = reader.read_i64()?;
        apply_node_alignment(&nodes[children[1]], reader)?;
        if path_id != 0 {
            if references.len() >= MAX_REFERENCES_PER_OBJECT {
                return Err("object reference count exceeds the safety limit".into());
            }
            references.push(UnityObjectReference {
                file_id,
                path_id,
                property_path: path,
            });
        }
        apply_node_alignment(node, reader)?;
        return Ok(end);
    }

    if type_name == "Array" {
        if children.len() < 2 || nodes[children[0]].field_name.as_deref() != Some("size") {
            return Err("Array TypeTree node does not contain size and data children".into());
        }
        let count = reader.read_i32()?;
        apply_node_alignment(&nodes[children[0]], reader)?;
        if count < 0 || count as usize > MAX_ARRAY_ELEMENTS {
            return Err(format!("array length {count} is outside the supported range"));
        }
        let data_index = children[1];
        for element in 0..count as usize {
            let element_path = if path.is_empty() {
                format!("[{element}]")
            } else {
                format!("{path}[{element}]")
            };
            parse_node(nodes, data_index, reader, references, &element_path, depth + 1, true, properties, binary_properties, capture_binary)?;
        }
        apply_node_alignment(node, reader)?;
        return Ok(end);
    }

    if type_name == "string" {
        let length = reader.read_i32()?;
        if length < 0 || length as usize > MAX_STRING_OR_BLOB_BYTES {
            return Err(format!("string length {length} is outside the supported range"));
        }
        let bytes = reader.take(length as usize)?;
        let value = std::str::from_utf8(bytes)
            .map_err(|_| format!("string at '{}' is not valid UTF-8", path))?
            .to_owned();
        push_property(properties, path, UnityScalarValue::String(value))?;
        // Unity strings use aligned-string serialization independently of
        // whether a particular TypeTree revision sets the alignment flag.
        reader.align_to_4()?;
        return Ok(end);
    }

    if type_name == "TypelessData" {
        let length = reader.read_i32()?;
        if length < 0 || length as usize > MAX_OBJECT_PAYLOAD_BYTES {
            return Err(format!("TypelessData length {length} is outside the supported range"));
        }
        if capture_binary {
            if binary_properties.len() >= 64 {
                return Err("object binary property count exceeds the 64-field safety limit".into());
            }
            let bytes = reader.take(length as usize)?.to_vec();
            binary_properties.push(UnityObjectBinaryProperty { property_path: path, bytes });
        } else {
            reader.skip(length as usize)?;
        }
        apply_node_alignment(node, reader)?;
        return Ok(end);
    }

    if let Some(size) = primitive_size(type_name) {
        let bytes = reader.take(size)?;
        let value = match type_name {
            "bool" => Some(UnityScalarValue::Bool(bytes[0] != 0)),
            "char" | "UInt8" => Some(UnityScalarValue::Unsigned(u64::from(bytes[0]))),
            "SInt8" => Some(UnityScalarValue::Signed(i64::from(bytes[0] as i8))),
            "short" | "SInt16" => {
                let raw: [u8; 2] = bytes.try_into().expect("validated two-byte primitive");
                Some(UnityScalarValue::Signed(i64::from(match reader.endianness {
                    MetadataEndianness::Little => i16::from_le_bytes(raw),
                    MetadataEndianness::Big => i16::from_be_bytes(raw),
                })))
            }
            "UInt16" | "unsigned short" => {
                let raw: [u8; 2] = bytes.try_into().expect("validated two-byte primitive");
                Some(UnityScalarValue::Unsigned(u64::from(match reader.endianness {
                    MetadataEndianness::Little => u16::from_le_bytes(raw),
                    MetadataEndianness::Big => u16::from_be_bytes(raw),
                })))
            }
            "int" | "SInt32" => {
                let raw: [u8; 4] = bytes.try_into().expect("validated four-byte primitive");
                Some(UnityScalarValue::Signed(i64::from(match reader.endianness {
                    MetadataEndianness::Little => i32::from_le_bytes(raw),
                    MetadataEndianness::Big => i32::from_be_bytes(raw),
                })))
            }
            "UInt32" | "unsigned int" => {
                let raw: [u8; 4] = bytes.try_into().expect("validated four-byte primitive");
                Some(UnityScalarValue::Unsigned(u64::from(match reader.endianness {
                    MetadataEndianness::Little => u32::from_le_bytes(raw),
                    MetadataEndianness::Big => u32::from_be_bytes(raw),
                })))
            }
            "float" => {
                let raw: [u8; 4] = bytes.try_into().expect("validated four-byte primitive");
                Some(UnityScalarValue::Float(f64::from(match reader.endianness {
                    MetadataEndianness::Little => f32::from_le_bytes(raw),
                    MetadataEndianness::Big => f32::from_be_bytes(raw),
                })))
            }
            "long long" | "SInt64" => {
                let raw: [u8; 8] = bytes.try_into().expect("validated eight-byte primitive");
                Some(UnityScalarValue::Signed(match reader.endianness {
                    MetadataEndianness::Little => i64::from_le_bytes(raw),
                    MetadataEndianness::Big => i64::from_be_bytes(raw),
                }))
            }
            "UInt64" | "unsigned long long" | "FileSize" => {
                let raw: [u8; 8] = bytes.try_into().expect("validated eight-byte primitive");
                Some(UnityScalarValue::Unsigned(match reader.endianness {
                    MetadataEndianness::Little => u64::from_le_bytes(raw),
                    MetadataEndianness::Big => u64::from_be_bytes(raw),
                }))
            }
            "double" => {
                let raw: [u8; 8] = bytes.try_into().expect("validated eight-byte primitive");
                Some(UnityScalarValue::Float(match reader.endianness {
                    MetadataEndianness::Little => f64::from_le_bytes(raw),
                    MetadataEndianness::Big => f64::from_be_bytes(raw),
                }))
            }
            // Hash128 is opaque metadata, not a scalar property used by scene reconstruction.
            "Hash128" => None,
            _ => None,
        };
        if let Some(value) = value {
            push_property(properties, path, value)?;
        }
        apply_node_alignment(node, reader)?;
        return Ok(end);
    }

    if !children.is_empty() {
        for child in children {
            parse_node(nodes, child, reader, references, &path, depth + 1, false, properties, binary_properties, capture_binary)?;
        }
        apply_node_alignment(node, reader)?;
        return Ok(end);
    }

    if node.byte_size >= 0 {
        reader.skip(node.byte_size as usize)?;
        apply_node_alignment(node, reader)?;
        return Ok(end);
    }

    Err(format!(
        "cannot safely decode leaf TypeTree node type '{}' at '{}'",
        type_name,
        if path.is_empty() { "<root>" } else { &path }
    ))
}

fn decode_object_references_with_binary(
    payload: &[u8],
    serialized_type: &UnitySerializedType,
    endianness: MetadataEndianness,
    binary_properties: &mut Vec<UnityObjectBinaryProperty>,
    capture_binary: bool,
) -> Result<(Vec<UnityObjectReference>, Vec<UnityObjectProperty>, Vec<UnityObjectBinaryProperty>), String> {
    if payload.len() > MAX_OBJECT_PAYLOAD_BYTES {
        return Err("object payload exceeds the 256 MiB decoding limit".into());
    }
    if serialized_type.type_tree_nodes.is_empty() {
        return Err("object has no inline TypeTree; semantic reference decoding is unavailable".into());
    }
    if serialized_type.class_id == 114
        && serialized_type.type_tree_format_version.is_some_and(|version| version >= 32)
    {
        return Err(
            "Unity 6.7+ MonoBehaviour payload may contain the out-of-tree SerializeReference registry; decoding is intentionally skipped"
                .into(),
        );
    }
    let mut reader = PayloadReader::new(payload, endianness);
    let mut references = Vec::new();
    let mut properties = Vec::new();
    parse_node(
        &serialized_type.type_tree_nodes,
        0,
        &mut reader,
        &mut references,
        "",
        0,
        false,
        &mut properties,
        binary_properties,
        capture_binary,
    )?;
    if reader.position > payload.len() {
        return Err("TypeTree parser advanced beyond the object payload".into());
    }
    Ok((references, properties, std::mem::take(binary_properties)))
}

/// Extracts PPtr references from each object using its inline TypeTree.
/// Unsupported or stripped object types are reported per object and do not
/// prevent other objects in the same file from being scanned.

/// Backwards-compatible scalar/reference decoder used by focused parser tests.
#[cfg(test)]
fn decode_object_references(
    payload: &[u8],
    serialized_type: &UnitySerializedType,
    endianness: MetadataEndianness,
) -> Result<(Vec<UnityObjectReference>, Vec<UnityObjectProperty>), String> {
    let mut binary_properties = Vec::new();
    let (references, properties, _) =
        decode_object_references_with_binary(payload, serialized_type, endianness, &mut binary_properties, false)?;
    Ok((references, properties))
}

/// Decode scalar properties and raw TypelessData fields for one selected object.
/// This is intended for bounded format conversion (for example Mesh vertex/index buffers),
/// not for executing or interpreting arbitrary game code.
pub fn read_unity_object_decoded_data(
    path: impl AsRef<Path>,
    path_id: i64,
) -> Result<UnityObjectDecodedData, UnityPayloadError> {
    let path = path.as_ref();
    let metadata = read_unity_serialized_objects(path)?;
    let object = metadata.objects.iter().find(|object| object.path_id == path_id)
        .ok_or_else(|| UnitySerializedFileError::InvalidFile(format!("object PathID {path_id} was not found")))?;
    let serialized_type = usize::try_from(object.type_index).ok()
        .and_then(|index| metadata.types.get(index))
        .ok_or_else(|| UnitySerializedFileError::InvalidFile(format!("PathID {path_id} has an invalid TypeTree index")))?;
    if serialized_type.type_tree_nodes.is_empty() {
        return Err(UnitySerializedFileError::InvalidFile(format!("PathID {path_id} has no inline TypeTree")).into());
    }
    let size = usize::try_from(object.size)
        .map_err(|_| UnitySerializedFileError::InvalidFile("object payload size does not fit this platform".into()))?;
    if size > MAX_OBJECT_PAYLOAD_BYTES {
        return Err(UnitySerializedFileError::InvalidFile("object payload exceeds the 256 MiB decoding limit".into()).into());
    }
    let end = object.data_offset.checked_add(u64::from(object.size))
        .ok_or_else(|| UnitySerializedFileError::InvalidFile("object payload range overflow".into()))?;
    let mut file = File::open(path).map_err(|source| UnityPayloadError::Io { path: path.to_path_buf(), source })?;
    let actual_size = file.metadata().map_err(|source| UnityPayloadError::Io { path: path.to_path_buf(), source })?.len();
    if end > actual_size {
        return Err(UnitySerializedFileError::InvalidFile("object payload range exceeds the current file size".into()).into());
    }
    file.seek(SeekFrom::Start(object.data_offset))
        .map_err(|source| UnityPayloadError::Io { path: path.to_path_buf(), source })?;
    let mut payload = vec![0_u8; size];
    file.read_exact(&mut payload)
        .map_err(|source| UnityPayloadError::Io { path: path.to_path_buf(), source })?;
    let mut binary_properties = Vec::new();
    let (_references, properties, binary_properties) =
        decode_object_references_with_binary(&payload, serialized_type, metadata.endianness, &mut binary_properties, true)
            .map_err(UnitySerializedFileError::InvalidFile)?;
    Ok(UnityObjectDecodedData { properties, binary_properties, endianness: metadata.endianness })
}

pub fn scan_unity_object_references(
    path: impl AsRef<Path>,
) -> Result<UnityReferenceScan, UnityPayloadError> {
    let path = path.as_ref();
    let metadata = read_unity_serialized_objects(path)?;
    let mut file = File::open(path).map_err(|source| UnityPayloadError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let endianness = metadata.endianness;
    let mut objects = Vec::with_capacity(metadata.objects.len());
    let mut warnings = Vec::new();
    let mut total_payload_bytes = 0_usize;
    let mut total_references = 0_usize;
    let mut total_properties = 0_usize;

    for object in &metadata.objects {
        let Some(serialized_type) = usize::try_from(object.type_index)
            .ok()
            .and_then(|index| metadata.types.get(index))
        else {
            let warning = format!("PathID {} has an invalid TypeTree index", object.path_id);
            warnings.push(warning.clone());
            objects.push(UnityObjectReferenceScan {
                source_path_id: object.path_id,
                references: Vec::new(),
                properties: Vec::new(),
                warning: Some(warning),
            });
            continue;
        };

        if serialized_type.type_tree_nodes.is_empty() {
            let warning = format!("PathID {} has no inline TypeTree", object.path_id);
            warnings.push(warning.clone());
            objects.push(UnityObjectReferenceScan {
                source_path_id: object.path_id,
                references: Vec::new(),
                properties: Vec::new(),
                warning: Some(warning),
            });
            continue;
        }

        let payload_size = object.size as usize;
        if payload_size > MAX_OBJECT_PAYLOAD_BYTES {
            let warning = format!("PathID {} exceeds the 256 MiB payload decoding limit", object.path_id);
            warnings.push(warning.clone());
            objects.push(UnityObjectReferenceScan {
                source_path_id: object.path_id,
                references: Vec::new(),
                properties: Vec::new(),
                warning: Some(warning),
            });
            continue;
        }
        let Some(next_total) = total_payload_bytes.checked_add(payload_size) else {
            let warning = "aggregate object payload byte count overflowed".to_string();
            warnings.push(warning.clone());
            objects.push(UnityObjectReferenceScan {
                source_path_id: object.path_id,
                references: Vec::new(),
                properties: Vec::new(),
                warning: Some(warning),
            });
            continue;
        };
        if next_total > MAX_TOTAL_PAYLOAD_BYTES {
            let warning = format!(
                "aggregate TypeTree decoding budget reached {} MiB; remaining object payloads were skipped",
                MAX_TOTAL_PAYLOAD_BYTES / (1024 * 1024)
            );
            warnings.push(warning.clone());
            objects.push(UnityObjectReferenceScan {
                source_path_id: object.path_id,
                references: Vec::new(),
                properties: Vec::new(),
                warning: Some(warning),
            });
            continue;
        }
        total_payload_bytes = next_total;

        let mut payload = vec![0_u8; payload_size];
        file.seek(SeekFrom::Start(object.data_offset)).map_err(|source| {
            UnityPayloadError::Io { path: path.to_path_buf(), source }
        })?;
        file.read_exact(&mut payload).map_err(|source| UnityPayloadError::Io {
            path: path.to_path_buf(),
            source,
        })?;

        let mut binary_properties = Vec::new();
        match decode_object_references_with_binary(&payload, serialized_type, endianness, &mut binary_properties, false) {
            Ok((mut references, mut properties, _binary_properties)) => {
                let remaining_references = MAX_REFERENCES_PER_FILE.saturating_sub(total_references);
                let references_truncated = references.len() > remaining_references;
                if references_truncated {
                    references.truncate(remaining_references);
                }
                total_references = total_references.saturating_add(references.len());

                let remaining_properties = MAX_PROPERTIES_PER_FILE.saturating_sub(total_properties);
                let properties_truncated = properties.len() > remaining_properties;
                if properties_truncated {
                    properties.truncate(remaining_properties);
                }
                total_properties = total_properties.saturating_add(properties.len());

                let mut object_warnings = Vec::new();
                if references_truncated {
                    object_warnings.push(format!(
                        "per-file PPtr reference limit of {} was reached; later references were omitted",
                        MAX_REFERENCES_PER_FILE
                    ));
                }
                if properties_truncated {
                    object_warnings.push(format!(
                        "per-file decoded property limit of {} was reached; later properties were omitted",
                        MAX_PROPERTIES_PER_FILE
                    ));
                }
                let warning = (!object_warnings.is_empty()).then(|| object_warnings.join("; "));
                if let Some(message) = &warning {
                    warnings.push(format!("PathID {}: {message}", object.path_id));
                }
                objects.push(UnityObjectReferenceScan {
                    source_path_id: object.path_id,
                    references,
                    properties,
                    warning,
                });
            },
            Err(error) => {
                let warning = format!("PathID {}: {error}", object.path_id);
                warnings.push(warning.clone());
                objects.push(UnityObjectReferenceScan {
                    source_path_id: object.path_id,
                    references: Vec::new(),
                    properties: Vec::new(),
                    warning: Some(warning),
                });
            }
        }
    }

    Ok(UnityReferenceScan {
        unity_version: metadata.unity_version,
        objects,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(level: u8, type_name: &str, field_name: &str, byte_size: i32, meta_flags: i32) -> UnityTypeTreeNode {
        UnityTypeTreeNode {
            version: 1,
            level,
            type_flags: 0,
            type_name_offset: 0,
            field_name_offset: 0,
            byte_size,
            index: -1,
            meta_flags,
            ref_type_hash: 0,
            type_name: Some(type_name.into()),
            field_name: Some(field_name.into()),
        }
    }

    #[test]
    fn extracts_nested_array_pptr_references_and_property_paths() {
        let nodes = vec![
            node(0, "GameObject", "Base", -1, 0),
            node(1, "vector", "m_Components", -1, 0),
            node(2, "Array", "Array", -1, 0),
            node(3, "int", "size", 4, 0),
            node(3, "ComponentPair", "data", -1, 0),
            node(4, "PPtr<Component>", "component", -1, 0),
            node(5, "int", "m_FileID", 4, 0),
            node(5, "SInt64", "m_PathID", 8, 0),
            node(1, "int", "m_Layer", 4, 0),
        ];
        let mut payload = Vec::new();
        payload.extend_from_slice(&2_i32.to_le_bytes());
        payload.extend_from_slice(&0_i32.to_le_bytes());
        payload.extend_from_slice(&123_i64.to_le_bytes());
        payload.extend_from_slice(&1_i32.to_le_bytes());
        payload.extend_from_slice(&456_i64.to_le_bytes());
        payload.extend_from_slice(&7_i32.to_le_bytes());
        let serialized_type = UnitySerializedType {
            class_id: 1,
            is_stripped: false,
            script_type_index: -1,
            script_id: None,
            old_type_hash: String::new(),
            type_tree_content_hash: None,
            type_tree_format_version: None,
            inline_type_tree: true,
            type_tree_nodes: nodes,
            type_tree_strings: Vec::new(),
            type_dependencies: Vec::new(),
            class_name: None,
            namespace: None,
            assembly_name: None,
        };

        let (refs, properties) = decode_object_references(&payload, &serialized_type, MetadataEndianness::Little).unwrap();
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].file_id, 0);
        assert_eq!(refs[0].path_id, 123);
        assert_eq!(refs[0].property_path, "m_Components[0].component");
        assert_eq!(refs[1].file_id, 1);
        assert_eq!(refs[1].path_id, 456);
        assert_eq!(refs[1].property_path, "m_Components[1].component");
        assert_eq!(properties, vec![
            UnityObjectProperty {
                property_path: "m_Layer".into(),
                value: UnityScalarValue::Signed(7),
            },
        ]);
    }

    #[test]
    fn respects_big_endian_pptr_fields() {
        let nodes = vec![
            node(0, "Component", "Base", -1, 0),
            node(1, "PPtr<GameObject>", "m_GameObject", -1, 0),
            node(2, "int", "m_FileID", 4, 0),
            node(2, "SInt64", "m_PathID", 8, 0),
        ];
        let mut payload = Vec::new();
        payload.extend_from_slice(&1_i32.to_be_bytes());
        payload.extend_from_slice(&99_i64.to_be_bytes());
        let serialized_type = UnitySerializedType {
            class_id: 2,
            is_stripped: false,
            script_type_index: -1,
            script_id: None,
            old_type_hash: String::new(),
            type_tree_content_hash: None,
            type_tree_format_version: None,
            inline_type_tree: true,
            type_tree_nodes: nodes,
            type_tree_strings: Vec::new(),
            type_dependencies: Vec::new(),
            class_name: None,
            namespace: None,
            assembly_name: None,
        };

        let (refs, _) = decode_object_references(&payload, &serialized_type, MetadataEndianness::Big).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].path_id, 99);
    }

    #[test]
    fn decodes_gameobject_name_flags_and_transform_scalars() {
        let nodes = vec![
            node(0, "GameObject", "Base", -1, 0),
            node(1, "string", "m_Name", -1, 0),
            node(1, "int", "m_Layer", 4, 0),
            node(1, "string", "m_TagString", -1, 0),
            node(1, "bool", "m_IsActive", 1, 0),
            node(1, "Vector3f", "m_LocalPosition", -1, 0),
            node(2, "float", "x", 4, 0),
            node(2, "float", "y", 4, 0),
            node(2, "float", "z", 4, 0),
        ];
        let mut payload = Vec::new();
        payload.extend_from_slice(&4_i32.to_le_bytes());
        payload.extend_from_slice(b"Hero");
        payload.extend_from_slice(&3_i32.to_le_bytes());
        payload.extend_from_slice(&6_i32.to_le_bytes());
        payload.extend_from_slice(b"Player");
        payload.extend_from_slice(&[0, 0]);
        payload.push(1);
        for value in [1.25_f32, -2.5, 3.75] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        let serialized_type = UnitySerializedType {
            class_id: 1,
            is_stripped: false,
            script_type_index: -1,
            script_id: None,
            old_type_hash: String::new(),
            type_tree_content_hash: None,
            type_tree_format_version: None,
            inline_type_tree: true,
            type_tree_nodes: nodes,
            type_tree_strings: Vec::new(),
            type_dependencies: Vec::new(),
            class_name: None,
            namespace: None,
            assembly_name: None,
        };
        let (_, properties) =
            decode_object_references(&payload, &serialized_type, MetadataEndianness::Little).unwrap();
        assert_eq!(properties[0].property_path, "m_Name");
        assert_eq!(properties[0].value, UnityScalarValue::String("Hero".into()));
        assert_eq!(properties[1].value, UnityScalarValue::Signed(3));
        assert_eq!(properties[2].value, UnityScalarValue::String("Player".into()));
        assert_eq!(properties[3].value, UnityScalarValue::Bool(true));
        assert_eq!(properties[4].value, UnityScalarValue::Float(1.25));
        assert_eq!(properties[5].value, UnityScalarValue::Float(-2.5));
        assert_eq!(properties[6].value, UnityScalarValue::Float(3.75));
    }

    #[test]
    fn refuses_unmodelled_unity_6_7_monobehaviour_registry_layout() {
        let serialized_type = UnitySerializedType {
            class_id: 114,
            is_stripped: false,
            script_type_index: -1,
            script_id: None,
            old_type_hash: String::new(),
            type_tree_content_hash: None,
            type_tree_format_version: Some(32),
            inline_type_tree: true,
            type_tree_nodes: vec![node(0, "MonoBehaviour", "Base", -1, 0)],
            type_tree_strings: Vec::new(),
            type_dependencies: Vec::new(),
            class_name: None,
            namespace: None,
            assembly_name: None,
        };
        let error = decode_object_references(&[], &serialized_type, MetadataEndianness::Little).unwrap_err();
        assert!(error.contains("SerializeReference registry"));
    }

    #[test]
    fn ignores_null_pptr_references() {
        let nodes = vec![
            node(0, "Component", "Base", -1, 0),
            node(1, "PPtr<GameObject>", "m_GameObject", -1, 0),
            node(2, "int", "m_FileID", 4, 0),
            node(2, "SInt64", "m_PathID", 8, 0),
        ];
        let payload = [0_u8; 12];
        let serialized_type = UnitySerializedType {
            class_id: 2,
            is_stripped: false,
            script_type_index: -1,
            script_id: None,
            old_type_hash: String::new(),
            type_tree_content_hash: None,
            type_tree_format_version: None,
            inline_type_tree: true,
            type_tree_nodes: nodes,
            type_tree_strings: Vec::new(),
            type_dependencies: Vec::new(),
            class_name: None,
            namespace: None,
            assembly_name: None,
        };
        assert!(decode_object_references(&payload, &serialized_type, MetadataEndianness::Little).unwrap().0.is_empty());
    }

    #[test]
    fn preserves_typeless_data_binary_properties(){
        let nodes = vec![
            node(0, "Mesh", "Base", -1, 0),
            node(1, "TypelessData", "m_VertexData", -1, 0),
            node(1, "TypelessData", "m_IndexBuffer", -1, 0),
        ];
        let mut payload = Vec::new();
        payload.extend_from_slice(&4_i32.to_le_bytes());
        payload.extend_from_slice(&[1, 2, 3, 4]);
        payload.extend_from_slice(&3_i32.to_le_bytes());
        payload.extend_from_slice(&[5, 6, 7]);
        let serialized_type = UnitySerializedType {
            class_id: 43,
            is_stripped: false,
            script_type_index: -1,
            script_id: None,
            old_type_hash: String::new(),
            type_tree_content_hash: None,
            type_tree_format_version: None,
            inline_type_tree: true,
            type_tree_nodes: nodes,
            type_tree_strings: Vec::new(),
            type_dependencies: Vec::new(),
            class_name: None,
            namespace: None,
            assembly_name: None,
        };
        let mut binaries = Vec::new();
        let (_, properties, binaries) = decode_object_references_with_binary(
            &payload, &serialized_type, MetadataEndianness::Little, &mut binaries, true
        ).unwrap();
        assert!(properties.is_empty());
        assert_eq!(binaries.len(), 2);
        assert_eq!(binaries[0].property_path, "m_VertexData");
        assert_eq!(binaries[0].bytes, vec![1, 2, 3, 4]);
        assert_eq!(binaries[1].property_path, "m_IndexBuffer");
        assert_eq!(binaries[1].bytes, vec![5, 6, 7]);
    }


}
