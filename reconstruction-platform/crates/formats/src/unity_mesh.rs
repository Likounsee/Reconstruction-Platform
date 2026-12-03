//! Bounded decoding of Unity Mesh vertex/index buffers and glTF 2.0 serialization.
//!
//! The decoder consumes the vertex/index buffers and channel/stream/submesh
//! tables decoded from a Unity TypeTree. Compressed mesh layouts are rejected.
use crate::{read_unity_object_decoded_data, MetadataEndianness, UnityObjectDecodedData, UnityScalarValue};
use serde_json::{json, Value};
use std::path::Path;
use thiserror::Error;

const MAX_VERTICES: u32 = 4_000_000;
const MAX_INDICES: u64 = 12_000_000;
const MAX_BUFFER_BYTES: usize = 512 * 1024 * 1024;
const MAX_SUBMESHES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnityVertexFormat { Float32, Float16, UNorm8, SNorm8, UNorm16, SNorm16, UInt8, SInt8, UInt16, SInt16, UInt32 }

impl UnityVertexFormat {
    pub fn from_unity(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::Float32, 1 => Self::Float16, 2 => Self::UNorm8, 3 => Self::SNorm8,
            4 => Self::UNorm16, 5 => Self::SNorm16, 6 => Self::UInt8, 7 => Self::SInt8,
            8 => Self::UInt16, 9 => Self::SInt16, 10 => Self::UInt32, _ => return None,
        })
    }
    fn component_size(self) -> usize {
        match self {
            Self::Float32 | Self::UInt32 => 4,
            Self::Float16 | Self::UNorm16 | Self::SNorm16 | Self::UInt16 | Self::SInt16 => 2,
            _ => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnityMeshVertexChannel {
    /// Unity channel: 0 position, 1 normal, 2 tangent, 3 color, 4.. UV0..UV7.
    pub channel: u8,
    pub offset: u32,
    pub format: UnityVertexFormat,
    pub dimension: u8,
    pub stream: u8,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnityMeshVertexStream { pub offset: u32, pub stride: u32 }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnityMeshSubMesh {
    pub first_byte: u32,
    pub index_count: u32,
    /// Unity MeshTopology: 0 triangles, 1 quads, 2 lines, 3 line strip, 4 points.
    pub topology: u32,
    pub base_vertex: i32,
    pub first_vertex: u32,
    pub vertex_count: u32,
}
#[derive(Debug, Clone)]
pub struct UnityMeshDecodeInput<'a> {
    pub vertex_data: &'a [u8],
    pub index_buffer: &'a [u8],
    pub vertex_count: u32,
    /// Unity m_IndexFormat: 0 = UInt16, 1 = UInt32.
    pub index_format: u32,
    pub channels: &'a [UnityMeshVertexChannel],
    pub streams: &'a [UnityMeshVertexStream],
    pub submeshes: &'a [UnityMeshSubMesh],
}
#[derive(Debug, Clone, PartialEq)]
pub struct UnityDecodedMesh {
    pub positions: Vec<[f32; 3]>,
    pub normals: Option<Vec<[f32; 3]>>,
    pub tangents: Option<Vec<[f32; 4]>>,
    pub texcoord0: Option<Vec<[f32; 2]>>,
    pub texcoord1: Option<Vec<[f32; 2]>>,
    pub texcoord2: Option<Vec<[f32; 2]>>,
    pub texcoord3: Option<Vec<[f32; 2]>>,
    pub texcoord4: Option<Vec<[f32; 2]>>,
    pub texcoord5: Option<Vec<[f32; 2]>>,
    pub texcoord6: Option<Vec<[f32; 2]>>,
    pub texcoord7: Option<Vec<[f32; 2]>>,
    pub colors0: Option<Vec<[f32; 4]>>,
    /// First four skin influences, exported as glTF JOINTS_0 / WEIGHTS_0.
    /// Full skeleton nodes and inverse bind matrices are handled separately.
    pub joints0: Option<Vec<[u16; 4]>>,
    pub weights0: Option<Vec<[f32; 4]>>,
    /// Unity inverse bind matrices retained in serialized e00..e33 field order.
    /// They remain metadata until the scene exporter resolves actual bone nodes.
    pub bind_poses: Vec<[f32; 16]>,
    pub primitives: Vec<UnityMeshPrimitive>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnityMeshPrimitive { pub indices: Vec<u32>, pub mode: u32 }
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UnityMeshError {
    #[error("invalid or unsupported Unity Mesh layout: {0}")] InvalidLayout(String),
    #[error("unsupported Unity vertex format {0}")] UnsupportedVertexFormat(u32),
    #[error("unsupported Unity index format {0}")] UnsupportedIndexFormat(u32),
    #[error("truncated Unity Mesh buffer: {0}")] Truncated(String),
    #[error("Unity Mesh safety limit exceeded: {0}")] LimitExceeded(String),
    #[error("glTF serialization failed: {0}")] Gltf(String),
}

fn half_to_f32(value: u16) -> f32 {
    let sign = u32::from(value & 0x8000) << 16;
    let exponent = (value >> 10) & 0x1f;
    let fraction = u32::from(value & 0x03ff);
    let bits = match exponent {
        0 if fraction == 0 => sign,
        0 => {
            let mut mantissa = fraction;
            let mut shift = 0_u32;
            while mantissa & 0x0400 == 0 { mantissa <<= 1; shift += 1; }
            mantissa &= 0x03ff;
            sign | ((127 - 15 - shift + 1) << 23) | (mantissa << 13)
        }
        0x1f => sign | 0x7f80_0000 | (fraction << 13),
        _ => sign | ((u32::from(exponent) + 112) << 23) | (fraction << 13),
    };
    f32::from_bits(bits)
}

fn read_component(bytes: &[u8], format: UnityVertexFormat) -> Result<f32, UnityMeshError> {
    let value = match format {
        UnityVertexFormat::Float32 => f32::from_le_bytes(bytes.get(..4).ok_or_else(|| UnityMeshError::Truncated("Float32 component".into()))?.try_into().expect("four bytes")),
        UnityVertexFormat::Float16 => half_to_f32(u16::from_le_bytes(bytes.get(..2).ok_or_else(|| UnityMeshError::Truncated("Float16 component".into()))?.try_into().expect("two bytes"))),
        UnityVertexFormat::UNorm8 => f32::from(*bytes.first().ok_or_else(|| UnityMeshError::Truncated("UNorm8 component".into()))?) / 255.0,
        UnityVertexFormat::SNorm8 => (f32::from(*bytes.first().ok_or_else(|| UnityMeshError::Truncated("SNorm8 component".into()))? as i8) / 127.0).max(-1.0),
        UnityVertexFormat::UNorm16 => f32::from(u16::from_le_bytes(bytes.get(..2).ok_or_else(|| UnityMeshError::Truncated("UNorm16 component".into()))?.try_into().expect("two bytes"))) / 65535.0,
        UnityVertexFormat::SNorm16 => (f32::from(i16::from_le_bytes(bytes.get(..2).ok_or_else(|| UnityMeshError::Truncated("SNorm16 component".into()))?.try_into().expect("two bytes"))) / 32767.0).max(-1.0),
        UnityVertexFormat::UInt8 => f32::from(*bytes.first().ok_or_else(|| UnityMeshError::Truncated("UInt8 component".into()))?),
        UnityVertexFormat::SInt8 => f32::from(*bytes.first().ok_or_else(|| UnityMeshError::Truncated("SInt8 component".into()))? as i8),
        UnityVertexFormat::UInt16 => f32::from(u16::from_le_bytes(bytes.get(..2).ok_or_else(|| UnityMeshError::Truncated("UInt16 component".into()))?.try_into().expect("two bytes"))),
        UnityVertexFormat::SInt16 => f32::from(i16::from_le_bytes(bytes.get(..2).ok_or_else(|| UnityMeshError::Truncated("SInt16 component".into()))?.try_into().expect("two bytes"))),
        UnityVertexFormat::UInt32 => u32::from_le_bytes(bytes.get(..4).ok_or_else(|| UnityMeshError::Truncated("UInt32 component".into()))?.try_into().expect("four bytes")) as f32,
    };
    if !value.is_finite() { return Err(UnityMeshError::InvalidLayout("attribute contains NaN or infinity".into())); }
    Ok(value)
}

fn channel_values(input: &UnityMeshDecodeInput<'_>, channel_index: u8, min_dim: u8, max_dim: u8) -> Result<Option<(u8, Vec<f32>)>, UnityMeshError> {
    let Some(channel) = input.channels.iter().find(|c| c.channel == channel_index && c.dimension > 0) else { return Ok(None) };
    if channel.dimension < min_dim || channel.dimension > max_dim {
        return Err(UnityMeshError::InvalidLayout(format!("channel {channel_index} dimension {} is invalid", channel.dimension)));
    }
    let stream = input.streams.get(usize::from(channel.stream))
        .ok_or_else(|| UnityMeshError::InvalidLayout(format!("channel {channel_index} references missing stream {}", channel.stream)))?;
    if stream.stride == 0 { return Err(UnityMeshError::InvalidLayout(format!("stream {} has zero stride", channel.stream))); }
    let component_size = channel.format.component_size();
    let attribute_size = component_size.checked_mul(usize::from(channel.dimension))
        .ok_or_else(|| UnityMeshError::LimitExceeded("attribute size overflow".into()))?;
    let end_in_stride = (channel.offset as usize).checked_add(attribute_size)
        .ok_or_else(|| UnityMeshError::LimitExceeded("channel offset overflow".into()))?;
    if end_in_stride > stream.stride as usize {
        return Err(UnityMeshError::InvalidLayout(format!("channel {channel_index} exceeds stream stride")));
    }
    let capacity = (input.vertex_count as usize).checked_mul(usize::from(channel.dimension))
        .ok_or_else(|| UnityMeshError::LimitExceeded("attribute component count overflow".into()))?;
    let mut values = Vec::new();
    values.try_reserve_exact(capacity)
        .map_err(|_| UnityMeshError::LimitExceeded("vertex attribute allocation failed".into()))?;
    for vertex in 0..input.vertex_count as usize {
        let start = (stream.offset as usize).checked_add(vertex.checked_mul(stream.stride as usize)
            .ok_or_else(|| UnityMeshError::LimitExceeded("vertex stride overflow".into()))?)
            .and_then(|v| v.checked_add(channel.offset as usize))
            .ok_or_else(|| UnityMeshError::LimitExceeded("vertex address overflow".into()))?;
        let end = start.checked_add(attribute_size)
            .ok_or_else(|| UnityMeshError::LimitExceeded("vertex range overflow".into()))?;
        let bytes = input.vertex_data.get(start..end)
            .ok_or_else(|| UnityMeshError::Truncated(format!("channel {channel_index}, vertex {vertex}")))?;
        for component in 0..usize::from(channel.dimension) {
            values.push(read_component(&bytes[component * component_size..], channel.format)?);
        }
    }
    Ok(Some((channel.dimension, values)))
}

fn decode_indices(input: &UnityMeshDecodeInput<'_>) -> Result<Vec<UnityMeshPrimitive>, UnityMeshError> {
    let index_size = match input.index_format {
        0 => 2_usize, 1 => 4_usize,
        other => return Err(UnityMeshError::UnsupportedIndexFormat(other)),
    };
    let requested_indices = input.submeshes.iter().try_fold(0_u64, |sum, submesh| {
        sum.checked_add(u64::from(submesh.index_count))
    }).ok_or_else(|| UnityMeshError::LimitExceeded("total index count overflow".into()))?;
    if requested_indices > MAX_INDICES {
        return Err(UnityMeshError::LimitExceeded("index count exceeds safety limit".into()));
    }
    let mut primitives = Vec::new();
    let mut total_indices = 0_u64;
    for (submesh_index, submesh) in input.submeshes.iter().enumerate() {
        if submesh.index_count == 0 { continue; }
        let start = submesh.first_byte as usize;
        let byte_count = (submesh.index_count as usize).checked_mul(index_size)
            .ok_or_else(|| UnityMeshError::LimitExceeded("index byte count overflow".into()))?;
        let end = start.checked_add(byte_count)
            .ok_or_else(|| UnityMeshError::LimitExceeded("index range overflow".into()))?;
        let bytes = input.index_buffer.get(start..end)
            .ok_or_else(|| UnityMeshError::Truncated(format!("submesh {submesh_index} indices")))?;
        let mut indices = Vec::new();
        indices.try_reserve_exact(submesh.index_count as usize)
            .map_err(|_| UnityMeshError::LimitExceeded("index allocation failed".into()))?;
        for chunk in bytes.chunks_exact(index_size) {
            let raw = if index_size == 2 {
                u32::from(u16::from_le_bytes(chunk.try_into().expect("two-byte index")))
            } else { u32::from_le_bytes(chunk.try_into().expect("four-byte index")) };
            let adjusted = i64::from(raw) + i64::from(submesh.base_vertex);
            if adjusted < 0 || adjusted >= i64::from(input.vertex_count) {
                return Err(UnityMeshError::InvalidLayout(format!("submesh {submesh_index} index out of vertex range")));
            }
            indices.push(adjusted as u32);
        }
        let (mode, expanded_count) = match submesh.topology {
            0 if indices.len() % 3 == 0 => (4, indices.len()),
            1 if indices.len() % 4 == 0 => (
                4,
                indices.len().checked_div(4).and_then(|quads| quads.checked_mul(6))
                    .ok_or_else(|| UnityMeshError::LimitExceeded("quad expansion overflow".into()))?,
            ),
            2 if indices.len() % 2 == 0 => (1, indices.len()),
            3 if indices.len() >= 2 => (
                1,
                indices.len().checked_sub(1).and_then(|segments| segments.checked_mul(2))
                    .ok_or_else(|| UnityMeshError::LimitExceeded("line strip expansion overflow".into()))?,
            ),
            4 => (0, indices.len()),
            0 => return Err(UnityMeshError::InvalidLayout(format!("triangle submesh {submesh_index} index count is not divisible by three"))),
            1 => return Err(UnityMeshError::InvalidLayout(format!("quad submesh {submesh_index} index count is not divisible by four"))),
            2 => return Err(UnityMeshError::InvalidLayout(format!("line submesh {submesh_index} index count is not divisible by two"))),
            3 => return Err(UnityMeshError::InvalidLayout(format!("line strip submesh {submesh_index} needs at least two indices"))),
            other => return Err(UnityMeshError::InvalidLayout(format!("unknown Unity topology {other}"))),
        };
        total_indices = total_indices.checked_add(expanded_count as u64)
            .ok_or_else(|| UnityMeshError::LimitExceeded("total expanded index count overflow".into()))?;
        if total_indices > MAX_INDICES { return Err(UnityMeshError::LimitExceeded("expanded index count exceeds safety limit".into())); }
        let indices = match submesh.topology {
            1 => {
                let mut expanded = Vec::new();
                expanded.try_reserve_exact(expanded_count)
                    .map_err(|_| UnityMeshError::LimitExceeded("quad expansion allocation failed".into()))?;
                for quad in indices.chunks_exact(4) {
                    expanded.extend_from_slice(&[quad[0], quad[1], quad[2], quad[0], quad[2], quad[3]]);
                }
                expanded
            }
            3 => {
                let mut expanded = Vec::new();
                expanded.try_reserve_exact(expanded_count)
                    .map_err(|_| UnityMeshError::LimitExceeded("line strip expansion allocation failed".into()))?;
                for segment in indices.windows(2) {
                    expanded.extend_from_slice(segment);
                }
                expanded
            }
            _ => indices,
        };
        primitives.push(UnityMeshPrimitive { indices, mode });
    }
    Ok(primitives)
}

fn property_unsigned(properties: &[crate::UnityObjectProperty], path: &str) -> Option<u64> {
    properties.iter().find(|property| property.property_path == path).and_then(|property| {
        match &property.value {
            UnityScalarValue::Unsigned(value) => Some(*value),
            UnityScalarValue::Signed(value) if *value >= 0 => Some(*value as u64),
            _ => None,
        }
    })
}

fn indexed_property(
    properties: &[crate::UnityObjectProperty],
    prefix: &str,
    field: &str,
) -> Vec<(usize, u64)> {
    let mut values = properties.iter().filter_map(|property| {
        let rest = property.property_path.strip_prefix(prefix)?;
        let (index, suffix) = rest.split_once("].")?;
        if suffix != field || index.is_empty() || !index.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let index = index.parse::<usize>().ok()?;
        let value = match &property.value {
            UnityScalarValue::Unsigned(value) => *value,
            UnityScalarValue::Signed(value) if *value >= 0 => *value as u64,
            _ => return None,
        };
        Some((index, value))
    }).collect::<Vec<_>>();
    values.sort_by_key(|(index, _)| *index);
    values
}

fn property_number(value: &UnityScalarValue) -> Option<f32> {
    let value = match value {
        UnityScalarValue::Float(value) => *value,
        UnityScalarValue::Signed(value) => *value as f64,
        UnityScalarValue::Unsigned(value) => *value as f64,
        _ => return None,
    };
    let value = value as f32;
    value.is_finite().then_some(value)
}

/// Read Unity Matrix4x4 arrays without guessing missing fields or matrix order.
/// The returned components preserve the serialized e00..e33 field order.
fn decode_unity_bind_poses(properties: &[crate::UnityObjectProperty]) -> Result<Vec<[f32; 16]>, UnityMeshError> {
    const PREFIX: &str = "m_BindPose.Array.data[";
    const MAX_BIND_POSES: usize = 65_536;
    let mut matrices = std::collections::BTreeMap::<usize, [Option<f32>; 16]>::new();
    for property in properties {
        let Some(rest) = property.property_path.strip_prefix(PREFIX) else { continue };
        let Some((index_text, field)) = rest.split_once("].") else { continue };
        if index_text.is_empty() || !index_text.bytes().all(|byte| byte.is_ascii_digit()) { continue; }
        let index = index_text.parse::<usize>()
            .map_err(|_| UnityMeshError::LimitExceeded("bind-pose index overflow".into()))?;
        if index >= MAX_BIND_POSES {
            return Err(UnityMeshError::LimitExceeded("bind-pose count exceeds 65536".into()));
        }
        let bytes = field.as_bytes();
        if bytes.len() != 3 || bytes[0] != b'e' || !bytes[1].is_ascii_digit() || !bytes[2].is_ascii_digit() { continue; }
        let row = usize::from(bytes[1] - b'0');
        let column = usize::from(bytes[2] - b'0');
        if row >= 4 || column >= 4 { continue; }
        let value = property_number(&property.value).ok_or_else(|| {
            UnityMeshError::InvalidLayout(format!("bind-pose matrix {index} field {field} is not a finite number"))
        })?;
        let matrix = matrices.entry(index).or_insert([None; 16]);
        let slot = row * 4 + column;
        if matrix[slot].replace(value).is_some() {
            return Err(UnityMeshError::InvalidLayout(format!("duplicate bind-pose matrix {index} field {field}")));
        }
    }
    if matrices.is_empty() { return Ok(Vec::new()); }
    let mut result = Vec::with_capacity(matrices.len());
    for (expected, (index, fields)) in matrices.into_iter().enumerate() {
        if index != expected {
            return Err(UnityMeshError::InvalidLayout("bind-pose matrix array contains an index gap".into()));
        }
        let mut matrix = [0.0_f32; 16];
        for (field, value) in fields.into_iter().enumerate() {
            matrix[field] = value.ok_or_else(|| {
                UnityMeshError::InvalidLayout(format!("bind-pose matrix {index} is missing component e{}{}", field / 4, field % 4))
            })?;
        }
        result.push(matrix);
    }
    Ok(result)
}

fn binary_property<'a>(data: &'a UnityObjectDecodedData, path: &str) -> Option<&'a [u8]> {
    data.binary_properties.iter()
        .find(|property| property.property_path == path)
        .map(|property| property.bytes.as_slice())
}

fn indexed_byte_array(properties: &[crate::UnityObjectProperty], prefix: &str) -> Result<Vec<u8>, UnityMeshError> {
    let mut indexed = properties.iter().filter_map(|property| {
            let index = property.property_path.strip_prefix(prefix)?
                .strip_prefix("[")?.strip_suffix("]")?.parse::<usize>().ok()?;
            let value = match &property.value {
                UnityScalarValue::Unsigned(value) => u8::try_from(*value).ok()?,
                _ => return None,
            };
            Some((index, value))
        }).collect::<Vec<_>>();
    indexed.sort_by_key(|(index, _)| *index);
    if indexed.is_empty() { return Err(UnityMeshError::InvalidLayout(format!("{prefix} byte data is missing"))); }
    if indexed.len() > MAX_BUFFER_BYTES { return Err(UnityMeshError::LimitExceeded("byte array exceeds mesh buffer limit".into())); }
    let mut bytes = Vec::with_capacity(indexed.len());
    for (expected, (index, value)) in indexed.into_iter().enumerate() {
        if index != expected { return Err(UnityMeshError::InvalidLayout(format!("{prefix} byte array contains an index gap"))); }
        bytes.push(value);
    }
    Ok(bytes)
}

/// Decode one Mesh object directly from a Unity SerializedFile using its inline TypeTree.
/// The initial direct reader supports one interleaved vertex stream and uncompressed data;
/// compressed meshes and multi-stream layouts are rejected rather than guessed.
pub fn decode_unity_mesh_serialized_object(
    path: impl AsRef<Path>,
    path_id: i64,
) -> Result<UnityDecodedMesh, UnityMeshError> {
    decode_unity_mesh_serialized_object_with_vertex_data(path, path_id, None)
}

/// Decode a Mesh whose vertex buffer may be stored in an external Unity stream.
/// The caller is responsible for resolving the stream path inside the game root;
/// this function still enforces the normal Mesh buffer and layout limits.
pub fn decode_unity_mesh_serialized_object_with_vertex_data(
    path: impl AsRef<Path>,
    path_id: i64,
    external_vertex_data: Option<&[u8]>,
) -> Result<UnityDecodedMesh, UnityMeshError> {
    let data = read_unity_object_decoded_data(path, path_id)
        .map_err(|error| UnityMeshError::InvalidLayout(format!("Unity object decode failed: {error}")))?;
    let mut mesh = decode_unity_mesh_decoded_data(&data, external_vertex_data)?;
    mesh.bind_poses = decode_unity_bind_poses(&data.properties)?;
    Ok(mesh)
}

fn decode_unity_mesh_decoded_data(
    data: &UnityObjectDecodedData,
    external_vertex_data: Option<&[u8]>,
) -> Result<UnityDecodedMesh, UnityMeshError> {
    let properties = &data.properties;
    let vertex_count = u32::try_from(property_unsigned(properties, "m_VertexData.m_VertexCount")
        .ok_or_else(|| UnityMeshError::InvalidLayout("m_VertexData.m_VertexCount is missing".into()))?)
        .map_err(|_| UnityMeshError::LimitExceeded("vertex count does not fit u32".into()))?;
    if vertex_count == 0 || vertex_count > MAX_VERTICES {
        return Err(UnityMeshError::LimitExceeded(format!("vertex count must be in 1..={MAX_VERTICES}")));
    }
    let index_format = u32::try_from(property_unsigned(properties, "m_IndexFormat").unwrap_or(0))
        .map_err(|_| UnityMeshError::UnsupportedIndexFormat(u32::MAX))?;
    let vertex_data = binary_property(data, "m_VertexData.m_Data")
        .filter(|bytes| !bytes.is_empty())
        .or(external_vertex_data)
        .ok_or_else(|| UnityMeshError::InvalidLayout(
            "m_VertexData.m_Data is empty and no external vertex stream was supplied".into()
        ))?;
    let mut index_buffer = if let Some(bytes) = binary_property(data, "m_IndexBuffer") {
        bytes.to_vec()
    } else {
        indexed_byte_array(properties, "m_IndexBuffer")?
    };
    if vertex_data.len() > MAX_BUFFER_BYTES || index_buffer.len() > MAX_BUFFER_BYTES {
        return Err(UnityMeshError::LimitExceeded("serialized Mesh buffer exceeds 512 MiB".into()));
    }

    let channel_streams = indexed_property(properties, "m_VertexData.m_Channels[", "stream");
    let channel_offsets = indexed_property(properties, "m_VertexData.m_Channels[", "offset");
    let channel_formats = indexed_property(properties, "m_VertexData.m_Channels[", "format");
    let channel_dimensions = indexed_property(properties, "m_VertexData.m_Channels[", "dimension");
    if channel_streams.is_empty() || channel_streams.len() != channel_offsets.len()
        || channel_streams.len() != channel_formats.len() || channel_streams.len() != channel_dimensions.len()
    {
        return Err(UnityMeshError::InvalidLayout("Unity Mesh channel descriptors are incomplete".into()));
    }

    let mut channels = Vec::new();
    let mut derived_stride = 0_usize;
    for (((index, stream), (offset_index, offset)), ((format_index, format), (dimension_index, dimension))) in
        channel_streams.iter().zip(&channel_offsets).zip(channel_formats.iter().zip(&channel_dimensions))
    {
        if index != offset_index || index != format_index || index != dimension_index {
            return Err(UnityMeshError::InvalidLayout("Unity Mesh channel descriptor indices do not match".into()));
        }
        if *dimension == 0 { continue; }
        let format = UnityVertexFormat::from_unity(u32::try_from(*format)
            .map_err(|_| UnityMeshError::UnsupportedVertexFormat(u32::MAX))?)
            .ok_or_else(|| UnityMeshError::UnsupportedVertexFormat(u32::try_from(*format).unwrap_or(u32::MAX)))?;
        let dimension = u8::try_from(*dimension)
            .map_err(|_| UnityMeshError::InvalidLayout("vertex channel dimension does not fit u8".into()))?;
        let offset = u32::try_from(*offset)
            .map_err(|_| UnityMeshError::InvalidLayout("vertex channel offset does not fit u32".into()))?;
        let end = (offset as usize).checked_add(format.component_size().checked_mul(usize::from(dimension))
            .ok_or_else(|| UnityMeshError::LimitExceeded("vertex channel size overflow".into()))?)
            .ok_or_else(|| UnityMeshError::LimitExceeded("vertex channel end overflow".into()))?;
        derived_stride = derived_stride.max(end);
        channels.push(UnityMeshVertexChannel {
            channel: u8::try_from(*index).map_err(|_| UnityMeshError::InvalidLayout("channel index exceeds u8".into()))?,
            offset, format, dimension,
            stream: u8::try_from(*stream).map_err(|_| UnityMeshError::InvalidLayout("vertex stream index exceeds u8".into()))?,
        });
    }
    if channels.is_empty() || derived_stride == 0 {
        return Err(UnityMeshError::InvalidLayout("Unity Mesh has no active vertex channels".into()));
    }

    let stream_offsets = indexed_property(properties, "m_VertexData.m_Streams[", "offset");
    let stream_strides = indexed_property(properties, "m_VertexData.m_Streams[", "stride");
    let streams = if stream_offsets.is_empty() && stream_strides.is_empty() {
        // Older serialized layouts may omit the stream table. Preserve support
        // for their single interleaved stream, but never guess a multi-stream layout.
        if channels.iter().any(|channel| channel.stream != 0) {
            return Err(UnityMeshError::InvalidLayout("multi-stream channel references exist but the stream table is missing".into()));
        }
        let stride = derived_stride.checked_add(3).map(|value| value & !3)
            .ok_or_else(|| UnityMeshError::LimitExceeded("vertex stride alignment overflow".into()))?;
        vec![UnityMeshVertexStream {
            offset: 0,
            stride: u32::try_from(stride)
                .map_err(|_| UnityMeshError::LimitExceeded("vertex stride does not fit u32".into()))?,
        }]
    } else {
        if stream_offsets.is_empty() || stream_offsets.len() != stream_strides.len() {
            return Err(UnityMeshError::InvalidLayout("Unity Mesh stream descriptors are incomplete".into()));
        }
        let mut streams = Vec::with_capacity(stream_offsets.len());
        for ((offset_index, offset), (stride_index, stride)) in stream_offsets.iter().zip(&stream_strides) {
            if offset_index != stride_index {
                return Err(UnityMeshError::InvalidLayout("Unity Mesh stream descriptor indices do not match".into()));
            }
            streams.push(UnityMeshVertexStream {
                offset: u32::try_from(*offset)
                    .map_err(|_| UnityMeshError::LimitExceeded("vertex stream offset does not fit u32".into()))?,
                stride: u32::try_from(*stride)
                    .map_err(|_| UnityMeshError::LimitExceeded("vertex stream stride does not fit u32".into()))?,
            });
        }
        streams
    };

    for channel in &channels {
        let stream = streams.get(usize::from(channel.stream)).ok_or_else(|| {
            UnityMeshError::InvalidLayout(format!("channel {} references missing stream {}", channel.channel, channel.stream))
        })?;
        let attribute_end = (channel.offset as usize)
            .checked_add(channel.format.component_size().checked_mul(usize::from(channel.dimension))
                .ok_or_else(|| UnityMeshError::LimitExceeded("vertex channel size overflow".into()))?)
            .ok_or_else(|| UnityMeshError::LimitExceeded("vertex channel end overflow".into()))?;
        if stream.stride == 0 || attribute_end > stream.stride as usize {
            return Err(UnityMeshError::InvalidLayout(format!(
                "channel {} exceeds stream {} stride", channel.channel, channel.stream
            )));
        }
        let last_vertex_end = (stream.offset as usize)
            .checked_add((vertex_count as usize - 1).checked_mul(stream.stride as usize)
                .ok_or_else(|| UnityMeshError::LimitExceeded("vertex stream range overflow".into()))?)
            .and_then(|value| value.checked_add(attribute_end))
            .ok_or_else(|| UnityMeshError::LimitExceeded("vertex stream range overflow".into()))?;
        if last_vertex_end > vertex_data.len() {
            return Err(UnityMeshError::Truncated(format!("vertex stream {} is shorter than its channel layout", channel.stream)));
        }
    }

    let submesh_counts = indexed_property(properties, "m_SubMeshes[", "indexCount");
    if submesh_counts.is_empty() { return Err(UnityMeshError::InvalidLayout("Unity Mesh submesh table is missing".into())); }
    let submesh_fields = [
        indexed_property(properties, "m_SubMeshes[", "firstByte"),
        indexed_property(properties, "m_SubMeshes[", "topology"),
        indexed_property(properties, "m_SubMeshes[", "baseVertex"),
        indexed_property(properties, "m_SubMeshes[", "firstVertex"),
        indexed_property(properties, "m_SubMeshes[", "vertexCount"),
    ];
    let mut submeshes = Vec::new();
    for (index, count) in &submesh_counts {
        let get = |field: usize| submesh_fields[field].iter().find(|(i, _)| i == index).map(|(_, v)| *v);
        let first_byte = get(0).ok_or_else(|| UnityMeshError::InvalidLayout(format!("submesh {index} firstByte is missing")))?;
        let topology = get(1).ok_or_else(|| UnityMeshError::InvalidLayout(format!("submesh {index} topology is missing")))?;
        let base_vertex = properties.iter().find(|property| property.property_path == format!("m_SubMeshes[{index}].baseVertex"))
            .and_then(|property| match &property.value { UnityScalarValue::Signed(v) => i32::try_from(*v).ok(), UnityScalarValue::Unsigned(v) => i32::try_from(*v).ok(), _ => None })
            .unwrap_or(0);
        let first_vertex = get(3).unwrap_or(0);
        let vertex_count = get(4).unwrap_or(u64::from(vertex_count));
        submeshes.push(UnityMeshSubMesh {
            first_byte: u32::try_from(first_byte).map_err(|_| UnityMeshError::LimitExceeded("submesh firstByte overflow".into()))?,
            index_count: u32::try_from(*count).map_err(|_| UnityMeshError::LimitExceeded("submesh indexCount overflow".into()))?,
            topology: u32::try_from(topology).map_err(|_| UnityMeshError::InvalidLayout("submesh topology overflow".into()))?,
            base_vertex,
            first_vertex: u32::try_from(first_vertex).map_err(|_| UnityMeshError::LimitExceeded("submesh firstVertex overflow".into()))?,
            vertex_count: u32::try_from(vertex_count).map_err(|_| UnityMeshError::LimitExceeded("submesh vertexCount overflow".into()))?,
        });
    }

    let mut vertex_data = vertex_data.to_vec();
    if data.endianness == MetadataEndianness::Big {
        for vertex in 0..vertex_count as usize {
            for channel in &channels {
                let stream = &streams[usize::from(channel.stream)];
                let size = channel.format.component_size();
                for component in 0..usize::from(channel.dimension) {
                    let start = stream.offset as usize
                        + vertex * stream.stride as usize
                        + channel.offset as usize
                        + component * size;
                    vertex_data[start..start + size].reverse();
                }
            }
        }
        let index_size = match index_format { 0 => 2, 1 => 4, other => return Err(UnityMeshError::UnsupportedIndexFormat(other)) };
        for index in index_buffer.chunks_exact_mut(index_size) { index.reverse(); }
    }

    decode_unity_mesh(UnityMeshDecodeInput {
        vertex_data: &vertex_data,
        index_buffer: &index_buffer,
        vertex_count,
        index_format,
        channels: &channels,
        streams: &streams,
        submeshes: &submeshes,
    })
}

/// Decode common uncompressed Unity Mesh vertex and index data.
/// Supports common scalar formats and triangle, line, and point submeshes.
/// Compressed meshes, quads, and line strips are explicitly unsupported.
pub fn decode_unity_mesh(input: UnityMeshDecodeInput<'_>) -> Result<UnityDecodedMesh, UnityMeshError> {
    if input.vertex_count == 0 || input.vertex_count > MAX_VERTICES {
        return Err(UnityMeshError::LimitExceeded(format!("vertex count must be in 1..={MAX_VERTICES}")));
    }
    if input.submeshes.len() > MAX_SUBMESHES { return Err(UnityMeshError::LimitExceeded("submesh count exceeds limit".into())); }
    let (position_dim, position_values) = channel_values(&input, 0, 3, 4)?
        .ok_or_else(|| UnityMeshError::InvalidLayout("position channel is missing".into()))?;
    let positions = position_values.chunks_exact(usize::from(position_dim))
        .map(|v| [v[0], v[1], v[2]]).collect();
    let normals = channel_values(&input, 1, 3, 3)?.map(|(_, v)| {
        v.chunks_exact(3).map(|x| [x[0], x[1], x[2]]).collect()
    });
    let tangents = channel_values(&input, 2, 4, 4)?.map(|(_, v)| {
        v.chunks_exact(4).map(|x| [x[0], x[1], x[2], x[3]]).collect()
    });
    let decode_uv = |channel: u8| -> Result<Option<Vec<[f32; 2]>>, UnityMeshError> {
        Ok(channel_values(&input, channel, 2, 4)?.map(|(dim, values)| {
            values.chunks_exact(usize::from(dim)).map(|value| [value[0], value[1]]).collect()
        }))
    };
    let texcoord0 = decode_uv(4)?;
    let texcoord1 = decode_uv(5)?;
    let texcoord2 = decode_uv(6)?;
    let texcoord3 = decode_uv(7)?;
    let texcoord4 = decode_uv(8)?;
    let texcoord5 = decode_uv(9)?;
    let texcoord6 = decode_uv(10)?;
    let texcoord7 = decode_uv(11)?;
    let colors0 = channel_values(&input, 3, 3, 4)?.map(|(dim, v)| {
        v.chunks_exact(usize::from(dim)).map(|x| {
            if dim == 3 { [x[0], x[1], x[2], 1.0] } else { [x[0], x[1], x[2], x[3]] }
        }).collect()
    });
    let joint_channel = input.channels.iter().find(|channel| channel.channel == 13 && channel.dimension > 0);
    let weight_channel = input.channels.iter().find(|channel| channel.channel == 12 && channel.dimension > 0);
    if joint_channel.is_some() != weight_channel.is_some() {
        return Err(UnityMeshError::InvalidLayout("skinning requires both blend-index and blend-weight channels".into()));
    }
    let (joints0, weights0) = if let (Some(joint_channel), Some(_weight_channel)) = (joint_channel, weight_channel) {
        if !matches!(joint_channel.format, UnityVertexFormat::UInt8 | UnityVertexFormat::UInt16 | UnityVertexFormat::UInt32) {
            return Err(UnityMeshError::InvalidLayout("blend-index channel must use an unsigned integer format".into()));
        }
        let (joint_dimension, joint_values) = channel_values(&input, 13, 4, 4)?
            .ok_or_else(|| UnityMeshError::InvalidLayout("blend-index channel is missing".into()))?;
        let (weight_dimension, weight_values) = channel_values(&input, 12, 4, 4)?
            .ok_or_else(|| UnityMeshError::InvalidLayout("blend-weight channel is missing".into()))?;
        if joint_dimension != 4 || weight_dimension != 4 {
            return Err(UnityMeshError::InvalidLayout("skinning channels must contain exactly four influences".into()));
        }
        let joints = joint_values.chunks_exact(4).map(|values| {
            let mut result = [0_u16; 4];
            for (index, value) in values.iter().enumerate() {
                if *value < 0.0 || *value > f32::from(u16::MAX) || value.fract() != 0.0 {
                    return Err(UnityMeshError::InvalidLayout("blend index is not representable as u16".into()));
                }
                result[index] = *value as u16;
            }
            Ok(result)
        }).collect::<Result<Vec<_>, _>>()?;
        let weights = weight_values.chunks_exact(4).map(|values| {
            let sum = values.iter().sum::<f32>();
            if !sum.is_finite() || sum <= f32::EPSILON || values.iter().any(|value| *value < 0.0) {
                return Err(UnityMeshError::InvalidLayout("blend weights must be finite, non-negative and have a positive sum".into()));
            }
            Ok([values[0] / sum, values[1] / sum, values[2] / sum, values[3] / sum])
        }).collect::<Result<Vec<_>, _>>()?;
        (Some(joints), Some(weights))
    } else {
        (None, None)
    };
    let primitives = decode_indices(&input)?;
    if primitives.is_empty() { return Err(UnityMeshError::InvalidLayout("no supported non-empty submeshes".into())); }
    Ok(UnityDecodedMesh { positions, normals, tangents, texcoord0, texcoord1, texcoord2, texcoord3, texcoord4, texcoord5, texcoord6, texcoord7, colors0, joints0, weights0, bind_poses: Vec::new(), primitives })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnityGltfAsset { pub json: String, pub binary: Vec<u8> }
fn align4(binary: &mut Vec<u8>) { while binary.len() % 4 != 0 { binary.push(0); } }

fn append_f32(binary: &mut Vec<u8>, values: impl Iterator<Item=f32>) -> Result<(usize, usize), UnityMeshError> {
    align4(binary);
    let offset = binary.len();
    for value in values {
        if !value.is_finite() { return Err(UnityMeshError::Gltf("non-finite vertex attribute".into())); }
        binary.extend_from_slice(&value.to_le_bytes());
        if binary.len() > MAX_BUFFER_BYTES { return Err(UnityMeshError::LimitExceeded("glTF buffer exceeds 512 MiB".into())); }
    }
    Ok((offset, binary.len() - offset))
}

/// Create glTF 2.0 JSON and a companion mesh.bin buffer in little-endian form.
pub fn encode_unity_mesh_gltf(mesh: &UnityDecodedMesh) -> Result<UnityGltfAsset, UnityMeshError> {
    let count = mesh.positions.len();
    if count == 0 || count > MAX_VERTICES as usize { return Err(UnityMeshError::LimitExceeded("invalid glTF vertex count".into())); }
    if mesh.primitives.is_empty() || mesh.primitives.len() > MAX_SUBMESHES { return Err(UnityMeshError::LimitExceeded("invalid glTF primitive count".into())); }
    for len in [mesh.normals.as_ref().map(Vec::len),mesh.tangents.as_ref().map(Vec::len),mesh.texcoord0.as_ref().map(Vec::len),mesh.texcoord1.as_ref().map(Vec::len),mesh.texcoord2.as_ref().map(Vec::len),mesh.texcoord3.as_ref().map(Vec::len),mesh.texcoord4.as_ref().map(Vec::len),mesh.texcoord5.as_ref().map(Vec::len),mesh.texcoord6.as_ref().map(Vec::len),mesh.texcoord7.as_ref().map(Vec::len),mesh.colors0.as_ref().map(Vec::len),mesh.joints0.as_ref().map(Vec::len),mesh.weights0.as_ref().map(Vec::len)].into_iter().flatten() {
        if len != count { return Err(UnityMeshError::Gltf("attribute lengths differ from POSITION".into())); }
    }

    if mesh.joints0.is_some() != mesh.weights0.is_some() {
        return Err(UnityMeshError::Gltf("JOINTS_0 and WEIGHTS_0 must be provided together".into()));
    }
    let mut binary = Vec::new();
    let mut views: Vec<Value> = Vec::new();
    let mut accessors: Vec<Value> = Vec::new();
    let mut attributes = serde_json::Map::new();

    let mut add_attribute = |name: &str, values: Vec<f32>, ty: &str, bounds: Option<(Vec<f32>,Vec<f32>)>| -> Result<(),UnityMeshError> {
        let (offset,length) = append_f32(&mut binary, values.into_iter())?;
        let view = views.len();
        views.push(json!({"buffer":0,"byteOffset":offset,"byteLength":length,"target":34962}));
        let accessor = accessors.len();
        let mut item = json!({"bufferView":view,"byteOffset":0,"componentType":5126,"count":count,"type":ty});
        if let Some((min,max)) = bounds { item["min"] = json!(min); item["max"] = json!(max); }
        accessors.push(item);
        attributes.insert(name.to_owned(), json!(accessor));
        Ok(())
    };

    let mut min = [f32::INFINITY;3]; let mut max = [f32::NEG_INFINITY;3];
    for p in &mesh.positions { for axis in 0..3 { min[axis] = min[axis].min(p[axis]); max[axis] = max[axis].max(p[axis]); } }
    add_attribute("POSITION",mesh.positions.iter().flat_map(|v|v.iter().copied()).collect(),"VEC3",Some((min.to_vec(),max.to_vec())))?;
    if let Some(v)=&mesh.normals { add_attribute("NORMAL",v.iter().flat_map(|x|x.iter().copied()).collect(),"VEC3",None)?; }
    if let Some(v)=&mesh.tangents { add_attribute("TANGENT",v.iter().flat_map(|x|x.iter().copied()).collect(),"VEC4",None)?; }
    if let Some(v)=&mesh.texcoord0 { add_attribute("TEXCOORD_0",v.iter().flat_map(|x|x.iter().copied()).collect(),"VEC2",None)?; }
    if let Some(v)=&mesh.texcoord1 { add_attribute("TEXCOORD_1",v.iter().flat_map(|x|x.iter().copied()).collect(),"VEC2",None)?; }
    if let Some(v)=&mesh.texcoord2 { add_attribute("TEXCOORD_2",v.iter().flat_map(|x|x.iter().copied()).collect(),"VEC2",None)?; }
    if let Some(v)=&mesh.texcoord3 { add_attribute("TEXCOORD_3",v.iter().flat_map(|x|x.iter().copied()).collect(),"VEC2",None)?; }
    if let Some(v)=&mesh.texcoord4 { add_attribute("TEXCOORD_4",v.iter().flat_map(|x|x.iter().copied()).collect(),"VEC2",None)?; }
    if let Some(v)=&mesh.texcoord5 { add_attribute("TEXCOORD_5",v.iter().flat_map(|x|x.iter().copied()).collect(),"VEC2",None)?; }
    if let Some(v)=&mesh.texcoord6 { add_attribute("TEXCOORD_6",v.iter().flat_map(|x|x.iter().copied()).collect(),"VEC2",None)?; }
    if let Some(v)=&mesh.texcoord7 { add_attribute("TEXCOORD_7",v.iter().flat_map(|x|x.iter().copied()).collect(),"VEC2",None)?; }
    if let Some(v)=&mesh.colors0 { add_attribute("COLOR_0",v.iter().flat_map(|x|x.iter().copied()).collect(),"VEC4",None)?; }
    drop(add_attribute);
    if let Some(joints)=&mesh.joints0 {
        align4(&mut binary);
        let offset=binary.len();
        for joint in joints.iter().flat_map(|values| values.iter()) {
            binary.extend_from_slice(&joint.to_le_bytes());
        }
        if binary.len()>MAX_BUFFER_BYTES { return Err(UnityMeshError::LimitExceeded("glTF buffer exceeds 512 MiB".into())); }
        let view=views.len();
        views.push(json!({"buffer":0,"byteOffset":offset,"byteLength":binary.len()-offset,"target":34962}));
        let accessor=accessors.len();
        accessors.push(json!({"bufferView":view,"byteOffset":0,"componentType":5123,"count":count,"type":"VEC4"}));
        attributes.insert("JOINTS_0".to_owned(),json!(accessor));
    }
    if let Some(weights)=&mesh.weights0 {
        let values=weights.iter().flat_map(|values|values.iter().copied()).collect::<Vec<_>>();
        let (offset,length)=append_f32(&mut binary,values.into_iter())?;
        let view=views.len();
        views.push(json!({"buffer":0,"byteOffset":offset,"byteLength":length,"target":34962}));
        let accessor=accessors.len();
        accessors.push(json!({"bufferView":view,"byteOffset":0,"componentType":5126,"count":count,"type":"VEC4"}));
        attributes.insert("WEIGHTS_0".to_owned(),json!(accessor));
    }

    let mut primitives = Vec::with_capacity(mesh.primitives.len());
    let mut total_indices = 0_u64;
    for primitive in &mesh.primitives {
        if primitive.indices.is_empty() || !matches!(primitive.mode,0|1|4) { return Err(UnityMeshError::Gltf("empty or unsupported primitive".into())); }
        total_indices = total_indices.checked_add(primitive.indices.len() as u64).ok_or_else(||UnityMeshError::LimitExceeded("index count overflow".into()))?;
        if total_indices > MAX_INDICES { return Err(UnityMeshError::LimitExceeded("index count exceeds safety limit".into())); }
        if primitive.indices.iter().any(|i|*i as usize>=count) { return Err(UnityMeshError::Gltf("index references missing vertex".into())); }
        align4(&mut binary);
        let offset=binary.len();
        for index in &primitive.indices { binary.extend_from_slice(&index.to_le_bytes()); }
        if binary.len()>MAX_BUFFER_BYTES { return Err(UnityMeshError::LimitExceeded("glTF buffer exceeds 512 MiB".into())); }
        let view=views.len(); views.push(json!({"buffer":0,"byteOffset":offset,"byteLength":binary.len()-offset,"target":34963}));
        let accessor=accessors.len();
        accessors.push(json!({"bufferView":view,"byteOffset":0,"componentType":5125,"count":primitive.indices.len(),"type":"SCALAR","min":[primitive.indices.iter().copied().min().unwrap_or(0)],"max":[primitive.indices.iter().copied().max().unwrap_or(0)]}));
        primitives.push(json!({"attributes":attributes,"indices":accessor,"mode":primitive.mode}));
    }
    let document=json!({
        "asset":{"version":"2.0","generator":"Reconstruction Platform"},
        "scene":0,"scenes":[{"nodes":[0]}],"nodes":[{"mesh":0}],
        "meshes":[{"primitives":primitives}],
        "extras":{"unityBindPoses":&mesh.bind_poses},
        "buffers":[{"uri":"mesh.bin","byteLength":binary.len()}],
        "bufferViews":views,"accessors":accessors
    });
    let json=serde_json::to_string_pretty(&document).map_err(|e|UnityMeshError::Gltf(e.to_string()))?;
    Ok(UnityGltfAsset{json,binary})
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture()->(Vec<u8>,Vec<u8>,Vec<UnityMeshVertexChannel>,Vec<UnityMeshVertexStream>,Vec<UnityMeshSubMesh>){
        let mut vertices=Vec::new();
        for p in [[0.0_f32,0.0,0.0],[1.0,0.0,0.0],[0.0,1.0,0.0]] { for x in p {vertices.extend_from_slice(&x.to_le_bytes());} }
        let indices=[0_u16,1,2].into_iter().flat_map(u16::to_le_bytes).collect();
        let channels=vec![UnityMeshVertexChannel{channel:0,offset:0,format:UnityVertexFormat::Float32,dimension:3,stream:0}];
        let streams=vec![UnityMeshVertexStream{offset:0,stride:12}];
        let submeshes=vec![UnityMeshSubMesh{first_byte:0,index_count:3,topology:0,base_vertex:0,first_vertex:0,vertex_count:3}];
        (vertices,indices,channels,streams,submeshes)
    }
    #[test] fn decodes_positions_and_triangle_indices(){
        let(v,i,c,s,m)=fixture(); let d=decode_unity_mesh(UnityMeshDecodeInput{vertex_data:&v,index_buffer:&i,vertex_count:3,index_format:0,channels:&c,streams:&s,submeshes:&m}).unwrap();
        assert_eq!(d.positions,vec![[0.0,0.0,0.0],[1.0,0.0,0.0],[0.0,1.0,0.0]]);
        assert_eq!(d.primitives[0].indices,vec![0,1,2]); assert_eq!(d.primitives[0].mode,4);
    }
    #[test] fn decodes_u32_indices(){
        let(v,_,c,s,m)=fixture(); let i=[0_u32,1,2].into_iter().flat_map(u32::to_le_bytes).collect::<Vec<_>>();
        let d=decode_unity_mesh(UnityMeshDecodeInput{vertex_data:&v,index_buffer:&i,vertex_count:3,index_format:1,channels:&c,streams:&s,submeshes:&m}).unwrap();
        assert_eq!(d.primitives[0].indices,vec![0,1,2]);
    }
    #[test] fn rejects_truncated_vertex_stream_and_bad_index(){
        let(mut v,i,c,s,m)=fixture(); v.truncate(20);
        assert!(matches!(decode_unity_mesh(UnityMeshDecodeInput{vertex_data:&v,index_buffer:&i,vertex_count:3,index_format:0,channels:&c,streams:&s,submeshes:&m}),Err(UnityMeshError::Truncated(_))));
        let(v,_,c,s,m)=fixture(); let bad=[0_u16,1,9].into_iter().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        assert!(matches!(decode_unity_mesh(UnityMeshDecodeInput{vertex_data:&v,index_buffer:&bad,vertex_count:3,index_format:0,channels:&c,streams:&s,submeshes:&m}),Err(UnityMeshError::InvalidLayout(_))));
    }
    #[test] fn exports_gltf_2_with_companion_binary(){
        let(v,i,c,s,m)=fixture(); let d=decode_unity_mesh(UnityMeshDecodeInput{vertex_data:&v,index_buffer:&i,vertex_count:3,index_format:0,channels:&c,streams:&s,submeshes:&m}).unwrap();
        let asset=encode_unity_mesh_gltf(&d).unwrap(); let doc:Value=serde_json::from_str(&asset.json).unwrap();
        assert_eq!(doc["asset"]["version"],"2.0"); assert_eq!(doc["accessors"][0]["count"],3);
        assert_eq!(doc["meshes"][0]["primitives"][0]["mode"],4); assert_eq!(asset.binary.len(),48);
    }
    #[test]
    fn decodes_complete_bind_pose_matrices_and_rejects_partial_ones() {
        let mut properties=Vec::new();
        for row in 0..4 {
            for column in 0..4 {
                properties.push(crate::UnityObjectProperty {
                    property_path:format!("m_BindPose.Array.data[0].e{row}{column}"),
                    value:UnityScalarValue::Float(if row==column {1.0} else {0.0}),
                });
            }
        }
        let matrices=decode_unity_bind_poses(&properties).unwrap();
        assert_eq!(matrices.len(),1);
        assert_eq!(matrices[0],[1.0,0.0,0.0,0.0,0.0,1.0,0.0,0.0,0.0,0.0,1.0,0.0,0.0,0.0,0.0,1.0]);
        let (vertices,indices,channels,streams,submeshes)=fixture();
        let mut decoded=decode_unity_mesh(UnityMeshDecodeInput {
            vertex_data:&vertices,index_buffer:&indices,vertex_count:3,index_format:0,
            channels:&channels,streams:&streams,submeshes:&submeshes,
        }).unwrap();
        decoded.bind_poses=matrices;
        let asset=encode_unity_mesh_gltf(&decoded).unwrap();
        let document:Value=serde_json::from_str(&asset.json).unwrap();
        assert_eq!(document["extras"]["unityBindPoses"][0][0],1.0);
        properties.pop();
        assert!(matches!(decode_unity_bind_poses(&properties),Err(UnityMeshError::InvalidLayout(message)) if message.contains("missing component")));
    }

    #[test]
    fn rejects_incomplete_or_zero_weight_skinning_channels() {
        let (vertices,indices,position_channels,streams,submeshes)=fixture();
        let mut incomplete=position_channels.clone();
        incomplete.push(UnityMeshVertexChannel {
            channel:12,offset:12,format:UnityVertexFormat::Float32,dimension:4,stream:0,
        });
        assert!(matches!(
            decode_unity_mesh(UnityMeshDecodeInput {
                vertex_data:&vertices,index_buffer:&indices,vertex_count:3,index_format:0,
                channels:&incomplete,streams:&streams,submeshes:&submeshes,
            }),
            Err(UnityMeshError::InvalidLayout(message)) if message.contains("requires both")
        ));

        let mut data=Vec::new();
        for position in [[0.0_f32,0.0,0.0],[1.0,0.0,0.0],[0.0,1.0,0.0]] {
            for value in position { data.extend_from_slice(&value.to_le_bytes()); }
            for _ in 0..4 { data.extend_from_slice(&0.0_f32.to_le_bytes()); }
            data.extend_from_slice(&[0_u8;4]);
        }
        let channels=vec![
            UnityMeshVertexChannel{channel:0,offset:0,format:UnityVertexFormat::Float32,dimension:3,stream:0},
            UnityMeshVertexChannel{channel:12,offset:12,format:UnityVertexFormat::Float32,dimension:4,stream:0},
            UnityMeshVertexChannel{channel:13,offset:28,format:UnityVertexFormat::UInt8,dimension:4,stream:0},
        ];
        let streams=vec![UnityMeshVertexStream{offset:0,stride:32}];
        assert!(matches!(
            decode_unity_mesh(UnityMeshDecodeInput {
                vertex_data:&data,index_buffer:&indices,vertex_count:3,index_format:0,
                channels:&channels,streams:&streams,submeshes:&submeshes,
            }),
            Err(UnityMeshError::InvalidLayout(message)) if message.contains("positive sum")
        ));
    }

    #[test]
    fn decodes_four_influence_skinning_and_exports_gltf_attributes() {
        let mut vertices=Vec::new();
        for (position, weights, joints) in [
            ([0.0_f32,0.0,0.0],[0.5_f32,0.5,0.0,0.0],[0_u8,1,0,0]),
            ([1.0,0.0,0.0],[0.25,0.25,0.25,0.25],[1,2,3,4]),
            ([0.0,1.0,0.0],[1.0,0.0,0.0,0.0],[2,0,0,0]),
        ] {
            for value in position { vertices.extend_from_slice(&value.to_le_bytes()); }
            for value in weights { vertices.extend_from_slice(&value.to_le_bytes()); }
            vertices.extend_from_slice(&joints);
        }
        let indices=[0_u16,1,2].into_iter().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        let channels=vec![
            UnityMeshVertexChannel{channel:0,offset:0,format:UnityVertexFormat::Float32,dimension:3,stream:0},
            UnityMeshVertexChannel{channel:12,offset:12,format:UnityVertexFormat::Float32,dimension:4,stream:0},
            UnityMeshVertexChannel{channel:13,offset:28,format:UnityVertexFormat::UInt8,dimension:4,stream:0},
        ];
        let streams=vec![UnityMeshVertexStream{offset:0,stride:32}];
        let submeshes=vec![UnityMeshSubMesh{first_byte:0,index_count:3,topology:0,base_vertex:0,first_vertex:0,vertex_count:3}];
        let decoded=decode_unity_mesh(UnityMeshDecodeInput{
            vertex_data:&vertices,index_buffer:&indices,vertex_count:3,index_format:0,
            channels:&channels,streams:&streams,submeshes:&submeshes,
        }).unwrap();
        assert_eq!(decoded.joints0.as_ref().unwrap()[1],[1,2,3,4]);
        assert_eq!(decoded.weights0.as_ref().unwrap()[1],[0.25;4]);
        let asset=encode_unity_mesh_gltf(&decoded).unwrap();
        let document:Value=serde_json::from_str(&asset.json).unwrap();
        let attributes=&document["meshes"][0]["primitives"][0]["attributes"];
        assert!(attributes.get("JOINTS_0").is_some());
        assert!(attributes.get("WEIGHTS_0").is_some());
        let joint_accessor=document["accessors"][attributes["JOINTS_0"].as_u64().unwrap() as usize].clone();
        assert_eq!(joint_accessor["componentType"],5123);
        assert_eq!(joint_accessor["type"],"VEC4");
    }

    #[test] fn expands_quad_and_line_strip_topologies(){
        let mut vertices=Vec::new();
        for p in [[0.0_f32,0.0,0.0],[1.0,0.0,0.0],[1.0,1.0,0.0],[0.0,1.0,0.0]] {
            for x in p { vertices.extend_from_slice(&x.to_le_bytes()); }
        }
        let indices=[0_u16,1,2,3,0,1,2,3].into_iter().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        let channels=vec![UnityMeshVertexChannel{channel:0,offset:0,format:UnityVertexFormat::Float32,dimension:3,stream:0}];
        let streams=vec![UnityMeshVertexStream{offset:0,stride:12}];
        let submeshes=vec![
            UnityMeshSubMesh{first_byte:0,index_count:4,topology:1,base_vertex:0,first_vertex:0,vertex_count:4},
            UnityMeshSubMesh{first_byte:8,index_count:4,topology:3,base_vertex:0,first_vertex:0,vertex_count:4},
        ];
        let decoded=decode_unity_mesh(UnityMeshDecodeInput{vertex_data:&vertices,index_buffer:&indices,vertex_count:4,index_format:0,channels:&channels,streams:&streams,submeshes:&submeshes}).unwrap();
        assert_eq!(decoded.primitives[0].indices,vec![0,1,2,0,2,3]);
        assert_eq!(decoded.primitives[0].mode,4);
        assert_eq!(decoded.primitives[1].indices,vec![0,1,1,2,2,3]);
        assert_eq!(decoded.primitives[1].mode,1);
    }
    #[test] fn decodes_uv_channels_one_and_seven_and_exports_them(){
        let mut vertices=Vec::new();
        for i in 0..3 {
            for x in [i as f32,0.0,0.0, i as f32 + 0.25, 0.75] { vertices.extend_from_slice(&x.to_le_bytes()); }
        }
        let indices=[0_u16,1,2].into_iter().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        let channels=vec![
            UnityMeshVertexChannel{channel:0,offset:0,format:UnityVertexFormat::Float32,dimension:3,stream:0},
            UnityMeshVertexChannel{channel:5,offset:12,format:UnityVertexFormat::Float32,dimension:2,stream:0},
        ];
        let streams=vec![UnityMeshVertexStream{offset:0,stride:20}];
        let submeshes=vec![UnityMeshSubMesh{first_byte:0,index_count:3,topology:0,base_vertex:0,first_vertex:0,vertex_count:3}];
        let decoded=decode_unity_mesh(UnityMeshDecodeInput{vertex_data:&vertices,index_buffer:&indices,vertex_count:3,index_format:0,channels:&channels,streams:&streams,submeshes:&submeshes}).unwrap();
        assert_eq!(decoded.texcoord1.as_ref().unwrap()[0],[0.25,0.75]);
        let mut gltf_mesh=decoded.clone();
        gltf_mesh.texcoord7=decoded.texcoord1.clone();
        let asset=encode_unity_mesh_gltf(&gltf_mesh).unwrap();
        let doc:Value=serde_json::from_str(&asset.json).unwrap();
        assert!(doc["meshes"][0]["primitives"][0]["attributes"].get("TEXCOORD_1").is_some());
        assert!(doc["meshes"][0]["primitives"][0]["attributes"].get("TEXCOORD_7").is_some());
    }
    #[test] fn rejects_malformed_quad_index_count(){
        let(v,i,c,s,_)=fixture(); let m=vec![UnityMeshSubMesh{first_byte:0,index_count:3,topology:1,base_vertex:0,first_vertex:0,vertex_count:3}];
        assert!(matches!(decode_unity_mesh(UnityMeshDecodeInput{vertex_data:&v,index_buffer:&i,vertex_count:3,index_format:0,channels:&c,streams:&s,submeshes:&m}),Err(UnityMeshError::InvalidLayout(_))));
    }

    #[test]
    fn decodes_serialized_mesh_with_multiple_vertex_streams_and_endianness() {
        for endianness in [MetadataEndianness::Little, MetadataEndianness::Big] {
            let mut vertex_data = Vec::new();
            for position in [[0.0_f32,0.0,0.0],[1.0,0.0,0.0],[0.0,1.0,0.0]] {
                for component in position {
                    let encoded = if endianness == MetadataEndianness::Big {
                        component.to_be_bytes()
                    } else {
                        component.to_le_bytes()
                    };
                    vertex_data.extend_from_slice(&encoded);
                }
            }
            for uv in [[0.0_f32,0.0],[1.0,0.0],[0.0,1.0]] {
                for component in uv {
                    let encoded = if endianness == MetadataEndianness::Big {
                        component.to_be_bytes()
                    } else {
                        component.to_le_bytes()
                    };
                    vertex_data.extend_from_slice(&encoded);
                }
            }
            let index_data = if endianness == MetadataEndianness::Big {
                [0_u16,1,2].into_iter().flat_map(u16::to_be_bytes).collect::<Vec<_>>()
            } else {
                [0_u16,1,2].into_iter().flat_map(u16::to_le_bytes).collect::<Vec<_>>()
            };
            let mut properties = vec![
                crate::UnityObjectProperty { property_path:"m_VertexData.m_VertexCount".into(), value:UnityScalarValue::Unsigned(3) },
                crate::UnityObjectProperty { property_path:"m_VertexData.m_Channels[0].stream".into(), value:UnityScalarValue::Unsigned(0) },
                crate::UnityObjectProperty { property_path:"m_VertexData.m_Channels[0].offset".into(), value:UnityScalarValue::Unsigned(0) },
                crate::UnityObjectProperty { property_path:"m_VertexData.m_Channels[0].format".into(), value:UnityScalarValue::Unsigned(0) },
                crate::UnityObjectProperty { property_path:"m_VertexData.m_Channels[0].dimension".into(), value:UnityScalarValue::Unsigned(3) },
                crate::UnityObjectProperty { property_path:"m_VertexData.m_Channels[4].stream".into(), value:UnityScalarValue::Unsigned(1) },
                crate::UnityObjectProperty { property_path:"m_VertexData.m_Channels[4].offset".into(), value:UnityScalarValue::Unsigned(0) },
                crate::UnityObjectProperty { property_path:"m_VertexData.m_Channels[4].format".into(), value:UnityScalarValue::Unsigned(0) },
                crate::UnityObjectProperty { property_path:"m_VertexData.m_Channels[4].dimension".into(), value:UnityScalarValue::Unsigned(2) },
                crate::UnityObjectProperty { property_path:"m_VertexData.m_Streams[0].offset".into(), value:UnityScalarValue::Unsigned(0) },
                crate::UnityObjectProperty { property_path:"m_VertexData.m_Streams[0].stride".into(), value:UnityScalarValue::Unsigned(12) },
                crate::UnityObjectProperty { property_path:"m_VertexData.m_Streams[1].offset".into(), value:UnityScalarValue::Unsigned(36) },
                crate::UnityObjectProperty { property_path:"m_VertexData.m_Streams[1].stride".into(), value:UnityScalarValue::Unsigned(8) },
                crate::UnityObjectProperty { property_path:"m_IndexFormat".into(), value:UnityScalarValue::Unsigned(0) },
            ];
            for (field, value) in [("firstByte",0),("indexCount",3),("topology",0),("baseVertex",0),("firstVertex",0),("vertexCount",3)] {
                properties.push(crate::UnityObjectProperty {
                    property_path:format!("m_SubMeshes[0].{field}"),
                    value:UnityScalarValue::Unsigned(value),
                });
            }
            let data = UnityObjectDecodedData {
                properties,
                binary_properties:vec![
                    crate::UnityObjectBinaryProperty { property_path:"m_VertexData.m_Data".into(), bytes:vertex_data },
                    crate::UnityObjectBinaryProperty { property_path:"m_IndexBuffer".into(), bytes:index_data },
                ],
                endianness,
            };
            let decoded = decode_unity_mesh_decoded_data(&data, None).unwrap();
            assert_eq!(decoded.positions, vec![[0.0,0.0,0.0],[1.0,0.0,0.0],[0.0,1.0,0.0]]);
            assert_eq!(decoded.texcoord0.as_ref().unwrap(), &vec![[0.0,0.0],[1.0,0.0],[0.0,1.0]]);
            assert_eq!(decoded.primitives[0].indices, vec![0,1,2]);
        }
    }

    #[test]
    fn decodes_serialized_mesh_type_tree_vertex_and_index_blobs(){
        let mut vertex_data = Vec::new();
        for position in [[0.0_f32,0.0,0.0],[1.0,0.0,0.0],[0.0,1.0,0.0]] {
            for component in position { vertex_data.extend_from_slice(&component.to_le_bytes()); }
        }
        let index_data = [0_u16,1,2].into_iter().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
        let mut properties = vec![
            crate::UnityObjectProperty { property_path:"m_VertexData.m_VertexCount".into(), value:UnityScalarValue::Unsigned(3) },
            crate::UnityObjectProperty { property_path:"m_VertexData.m_Channels[0].stream".into(), value:UnityScalarValue::Unsigned(0) },
            crate::UnityObjectProperty { property_path:"m_VertexData.m_Channels[0].offset".into(), value:UnityScalarValue::Unsigned(0) },
            crate::UnityObjectProperty { property_path:"m_VertexData.m_Channels[0].format".into(), value:UnityScalarValue::Unsigned(0) },
            crate::UnityObjectProperty { property_path:"m_VertexData.m_Channels[0].dimension".into(), value:UnityScalarValue::Unsigned(3) },
            crate::UnityObjectProperty { property_path:"m_IndexFormat".into(), value:UnityScalarValue::Unsigned(0) },
        ];
        for (field, value) in [("firstByte",0),("indexCount",3),("topology",0),("baseVertex",0),("firstVertex",0),("vertexCount",3)] {
            properties.push(crate::UnityObjectProperty {
                property_path:format!("m_SubMeshes[0].{field}"),
                value:UnityScalarValue::Unsigned(value),
            });
        }
        let data = UnityObjectDecodedData {
            properties,
            binary_properties:vec![
                crate::UnityObjectBinaryProperty { property_path:"m_VertexData.m_Data".into(), bytes:vertex_data },
                crate::UnityObjectBinaryProperty { property_path:"m_IndexBuffer".into(), bytes:index_data },
            ],
            endianness:MetadataEndianness::Little,
        };
        let decoded=decode_unity_mesh_decoded_data(&data, None).unwrap();
        assert_eq!(decoded.positions,vec![[0.0,0.0,0.0],[1.0,0.0,0.0],[0.0,1.0,0.0]]);
        assert_eq!(decoded.primitives[0].indices,vec![0,1,2]);

        let external_data = data.binary_properties[0].bytes.clone();
        let external_only = UnityObjectDecodedData {
            properties: data.properties.clone(),
            binary_properties: vec![crate::UnityObjectBinaryProperty {
                property_path: "m_IndexBuffer".into(),
                bytes: data.binary_properties[1].bytes.clone(),
            }],
            endianness: data.endianness,
        };
        let decoded_external = decode_unity_mesh_decoded_data(&external_only, Some(&external_data)).unwrap();
        assert_eq!(decoded_external.positions, decoded.positions);
        assert_eq!(decoded_external.primitives, decoded.primitives);
    }

}


/// A scene-resolved joint used when exporting a Unity skinned mesh.
/// Parent indices refer to this array; missing bones must not be guessed.
/// A non-joint Transform retained between a joint and its nearest joint ancestor.
/// These nodes are emitted as ordinary glTF nodes and are deliberately not
/// added to the skin's joint list, preserving m_Bones/JOINTS_0 indices.
#[derive(Debug, Clone, PartialEq)]
pub struct UnityGltfNodeTransform {
    pub name: String,
    pub translation: [f32; 3],
    /// glTF quaternion order: x, y, z, w.
    pub rotation: [f32; 4],
    pub scale: [f32; 3],
}

#[derive(Debug, Clone, PartialEq)]
pub struct UnityGltfJoint {
    pub name: String,
    pub translation: [f32; 3],
    /// glTF quaternion order: x, y, z, w.
    pub rotation: [f32; 4],
    pub scale: [f32; 3],
    pub parent: Option<usize>,
    /// Ordered from the nearest joint ancestor (or scene root) to this joint.
    pub intermediates: Vec<UnityGltfNodeTransform>,
}

/// Scene-specific skin data. Joint and inverse-bind-matrix order must match
/// the SkinnedMeshRenderer m_Bones array.
#[derive(Debug, Clone, PartialEq)]
pub struct UnityGltfSkin {
    pub name: Option<String>,
    pub joints: Vec<UnityGltfJoint>,
    /// Unity Matrix4x4 components in serialized e00..e33 row-major order.
    pub inverse_bind_matrices: Vec<[f32; 16]>,
}

fn validate_gltf_skin(mesh: &UnityDecodedMesh, skin: &UnityGltfSkin) -> Result<Vec<usize>, UnityMeshError> {
    if mesh.joints0.is_none() || mesh.weights0.is_none() {
        return Err(UnityMeshError::Gltf("a glTF skin requires JOINTS_0 and WEIGHTS_0".into()));
    }
    if skin.joints.is_empty() || skin.joints.len() > 65_536 {
        return Err(UnityMeshError::Gltf("skin joint count is empty or exceeds 65536".into()));
    }
    if skin.inverse_bind_matrices.len() != skin.joints.len() {
        return Err(UnityMeshError::Gltf("inverse bind matrix count must equal joint count".into()));
    }
    for (index, joint) in skin.joints.iter().enumerate() {
        if joint.name.is_empty()
            || joint.translation.iter().chain(joint.rotation.iter()).chain(joint.scale.iter()).any(|v| !v.is_finite())
        {
            return Err(UnityMeshError::Gltf(format!("joint {index} has an empty name or non-finite transform")));
        }
        let norm = joint.rotation.iter().map(|v| v * v).sum::<f32>();
        if norm <= f32::EPSILON {
            return Err(UnityMeshError::Gltf(format!("joint {index} has a zero quaternion")));
        }
        if let Some(parent) = joint.parent {
            if parent >= skin.joints.len() || parent == index {
                return Err(UnityMeshError::Gltf(format!("joint {index} has an invalid parent index")));
            }
        }
        if skin.inverse_bind_matrices[index].iter().any(|v| !v.is_finite()) {
            return Err(UnityMeshError::Gltf(format!("joint {index} has a non-finite inverse bind matrix")));
        }
    }
    for (joint_index, joint) in skin.joints.iter().enumerate() {
        for (node_index, node) in joint.intermediates.iter().enumerate() {
            if node.name.is_empty()
                || node.translation.iter().chain(node.rotation.iter()).chain(node.scale.iter()).any(|value| !value.is_finite())
            {
                return Err(UnityMeshError::Gltf(format!("joint {joint_index} intermediate Transform {node_index} has an empty name or non-finite transform")));
            }
            if node.rotation.iter().map(|value| value * value).sum::<f32>() <= f32::EPSILON {
                return Err(UnityMeshError::Gltf(format!("joint {joint_index} intermediate Transform {node_index} has a zero quaternion")));
            }
        }
    }
    let mut state = vec![0_u8; skin.joints.len()];
    for start in 0..skin.joints.len() {
        let mut cursor = Some(start);
        let mut chain = Vec::new();
        while let Some(index) = cursor {
            if state[index] == 2 { break; }
            if state[index] == 1 {
                return Err(UnityMeshError::Gltf("joint hierarchy contains a cycle".into()));
            }
            state[index] = 1;
            chain.push(index);
            cursor = skin.joints[index].parent;
        }
        for index in chain { state[index] = 2; }
    }
    let joint_count = skin.joints.len();
    if mesh.joints0.as_ref().is_some_and(|vertices| {
        vertices.iter().flatten().any(|joint| usize::from(*joint) >= joint_count)
    }) {
        return Err(UnityMeshError::Gltf("JOINTS_0 references a joint outside the skin".into()));
    }
    let roots = skin.joints.iter().enumerate()
        .filter_map(|(index, joint)| joint.parent.is_none().then_some(index))
        .collect::<Vec<_>>();
    if roots.is_empty() {
        return Err(UnityMeshError::Gltf("skin has no root joint".into()));
    }
    Ok(roots)
}

/// Encode a scene-resolved Unity skinned mesh as glTF 2.0.
/// Matrices are transposed from Unity serialized row-major fields to glTF
/// column-major MAT4 storage.
pub fn encode_unity_mesh_gltf_with_skin(
    mesh: &UnityDecodedMesh,
    skin: &UnityGltfSkin,
) -> Result<UnityGltfAsset, UnityMeshError> {
    let roots = validate_gltf_skin(mesh, skin)?;
    let mut asset = encode_unity_mesh_gltf(mesh)?;
    let mut document: Value = serde_json::from_str(&asset.json)
        .map_err(|error| UnityMeshError::Gltf(error.to_string()))?;
    let mut nodes = vec![json!({"mesh":0,"skin":0})];
    let joint_node_indices = (0..skin.joints.len()).map(|_| {
        let index = nodes.len();
        nodes.push(serde_json::Value::Null);
        index
    }).collect::<Vec<_>>();
    let mut intermediate_chains = vec![Vec::<usize>::new(); skin.joints.len()];
    for (joint_index, joint) in skin.joints.iter().enumerate() {
        for transform in &joint.intermediates {
            let rotation_norm = transform.rotation.iter().map(|value| value * value).sum::<f32>().sqrt();
            let normalized_rotation = transform.rotation.map(|value| value / rotation_norm);
            let node_index = nodes.len();
            nodes.push(json!({
                "name": transform.name,
                "translation": transform.translation,
                "rotation": normalized_rotation,
                "scale": transform.scale
            }));
            intermediate_chains[joint_index].push(node_index);
        }
    }
    for (index, joint) in skin.joints.iter().enumerate() {
        let rotation_norm = joint.rotation.iter().map(|value| value * value).sum::<f32>().sqrt();
        let normalized_rotation = joint.rotation.map(|value| value / rotation_norm);
        nodes[joint_node_indices[index]] = json!({
            "name": joint.name,
            "translation": joint.translation,
            "rotation": normalized_rotation,
            "scale": joint.scale
        });
        let chain = &intermediate_chains[index];
        let first_child = chain.first().copied().unwrap_or(joint_node_indices[index]);
        if let Some(parent) = joint.parent {
            let parent_node = joint_node_indices[parent];
            let mut parent_children = nodes[parent_node]["children"].as_array().cloned().unwrap_or_default();
            parent_children.push(json!(first_child));
            nodes[parent_node]["children"] = json!(parent_children);
        }
        for (position, node_index) in chain.iter().enumerate() {
            let child = chain.get(position + 1).copied().unwrap_or(joint_node_indices[index]);
            nodes[*node_index]["children"] = json!([child]);
        }
    }
    let scene_roots = std::iter::once(0_usize)
        .chain(roots.iter().map(|index| {
            intermediate_chains[*index].first().copied().unwrap_or(joint_node_indices[*index])
        }))
        .collect::<Vec<_>>();

    align4(&mut asset.binary);
    let matrix_offset = asset.binary.len();
    for matrix in &skin.inverse_bind_matrices {
        for column in 0..4 {
            for row in 0..4 {
                asset.binary.extend_from_slice(&matrix[row * 4 + column].to_le_bytes());
            }
        }
        if asset.binary.len() > MAX_BUFFER_BYTES {
            return Err(UnityMeshError::LimitExceeded("glTF buffer exceeds 512 MiB".into()));
        }
    }
    let views = document["bufferViews"].as_array_mut()
        .ok_or_else(|| UnityMeshError::Gltf("bufferViews array is missing".into()))?;
    let matrix_view = views.len();
    views.push(json!({"buffer":0,"byteOffset":matrix_offset,"byteLength":asset.binary.len() - matrix_offset}));
    let accessors = document["accessors"].as_array_mut()
        .ok_or_else(|| UnityMeshError::Gltf("accessors array is missing".into()))?;
    let matrix_accessor = accessors.len();
    accessors.push(json!({
        "bufferView":matrix_view,
        "byteOffset":0,
        "componentType":5126,
        "count":skin.joints.len(),
        "type":"MAT4"
    }));
    let scene_roots = std::iter::once(0_usize)
        .chain(roots.iter().map(|index| intermediate_chains[*index].first().copied().unwrap_or(joint_node_indices[*index])))
        .collect::<Vec<_>>();
    document["nodes"] = json!(nodes);
    document["scenes"][0]["nodes"] = json!(scene_roots);
    let mut skin_document = json!({
        "joints":joint_node_indices,
        "inverseBindMatrices":matrix_accessor
    });
    if let Some(name) = &skin.name {
        skin_document["name"] = json!(name);
    }
    if roots.len() == 1 {
        skin_document["skeleton"] = json!(intermediate_chains[roots[0]].first().copied().unwrap_or(joint_node_indices[roots[0]]));
    }
    document["skins"] = json!([skin_document]);
    document["buffers"][0]["byteLength"] = json!(asset.binary.len());
    asset.json = serde_json::to_string_pretty(&document)
        .map_err(|error| UnityMeshError::Gltf(error.to_string()))?;
    Ok(asset)
}

#[cfg(test)]
mod skin_export_tests {
    use super::*;
    use serde_json::Value;

    fn mesh() -> UnityDecodedMesh {
        UnityDecodedMesh {
            positions: vec![[0.0, 0.0, 0.0]],
            normals: None, tangents: None,
            texcoord0: None, texcoord1: None, texcoord2: None, texcoord3: None,
            texcoord4: None, texcoord5: None, texcoord6: None, texcoord7: None,
            colors0: None,
            joints0: Some(vec![[0, 1, 0, 0]]),
            weights0: Some(vec![[0.5, 0.5, 0.0, 0.0]]),
            bind_poses: Vec::new(),
            primitives: vec![UnityMeshPrimitive { indices: vec![0], mode: 0 }],
        }
    }

    fn skin() -> UnityGltfSkin {
        UnityGltfSkin {
            name: Some("TestRig".into()),
            joints: vec![
                UnityGltfJoint {
                    name: "Root".into(), translation: [0.0; 3],
                    rotation: [0.0, 0.0, 0.0, 1.0], scale: [1.0; 3], parent: None, intermediates: Vec::new(),
                },
                UnityGltfJoint {
                    name: "Child".into(), translation: [0.0, 1.0, 0.0],
                    rotation: [0.0, 0.0, 0.0, 1.0], scale: [1.0; 3], parent: Some(0), intermediates: Vec::new(),
                },
            ],
            inverse_bind_matrices: vec![
                [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0, 15.0, 16.0],
                [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0],
            ],
        }
    }

    #[test]
    fn exports_joint_hierarchy_and_inverse_bind_matrices() {
        let asset = encode_unity_mesh_gltf_with_skin(&mesh(), &skin()).unwrap();
        let document: Value = serde_json::from_str(&asset.json).unwrap();
        assert_eq!(document["nodes"][0]["skin"], 0);
        assert_eq!(document["nodes"][1]["name"], "Root");
        assert_eq!(document["nodes"][1]["children"][0], 2);
        assert_eq!(document["skins"][0]["joints"], json!([1, 2]));
        assert_eq!(document["accessors"][document["skins"][0]["inverseBindMatrices"].as_u64().unwrap() as usize]["type"], "MAT4");
        assert_eq!(document["buffers"][0]["byteLength"], asset.binary.len());
        let offset = document["bufferViews"].as_array().unwrap().last().unwrap()["byteOffset"].as_u64().unwrap() as usize;
        assert_eq!(f32::from_le_bytes(asset.binary[offset..offset + 4].try_into().unwrap()), 1.0);
        assert_eq!(f32::from_le_bytes(asset.binary[offset + 4..offset + 8].try_into().unwrap()), 5.0);
    }

    #[test]
    fn emits_intermediate_nodes_without_changing_skin_joint_indices() {
        let mut rig = skin();
        rig.joints[1].intermediates = vec![
            UnityGltfNodeTransform {
                name: "ArmatureOffset".into(),
                translation: [0.0, 2.0, 0.0],
                rotation: [0.0, 0.0, 0.0, 1.0],
                scale: [1.0, 1.0, 1.0],
            },
            UnityGltfNodeTransform {
                name: "Socket".into(),
                translation: [1.0, 0.0, 0.0],
                rotation: [0.0, 0.0, 0.0, 1.0],
                scale: [1.0, 1.0, 1.0],
            },
        ];
        let asset = encode_unity_mesh_gltf_with_skin(&mesh(), &rig).unwrap();
        let document: Value = serde_json::from_str(&asset.json).unwrap();
        assert_eq!(document["skins"][0]["joints"], json!([1, 2]));
        assert_eq!(document["nodes"][1]["children"], json!([3]));
        assert_eq!(document["nodes"][3]["name"], "ArmatureOffset");
        assert_eq!(document["nodes"][3]["children"], json!([4]));
        assert_eq!(document["nodes"][4]["name"], "Socket");
        assert_eq!(document["nodes"][4]["children"], json!([2]));
        assert_eq!(document["nodes"][4]["translation"], json!([1.0, 0.0, 0.0]));
    }

    #[test]
    fn rejects_invalid_joint_count_and_vertex_joint_indices() {
        let mut invalid = skin();
        invalid.inverse_bind_matrices.pop();
        assert!(encode_unity_mesh_gltf_with_skin(&mesh(), &invalid).is_err());
        let mut invalid_mesh = mesh();
        invalid_mesh.joints0 = Some(vec![[0, 2, 0, 0]]);
        assert!(encode_unity_mesh_gltf_with_skin(&invalid_mesh, &skin()).is_err());
    }

    #[test]
    fn rejects_joint_cycles_and_non_finite_matrices() {
        let mut invalid = skin();
        invalid.joints[0].parent = Some(1);
        assert!(encode_unity_mesh_gltf_with_skin(&mesh(), &invalid).is_err());
        let mut invalid = skin();
        invalid.inverse_bind_matrices[0][0] = f32::NAN;
        assert!(encode_unity_mesh_gltf_with_skin(&mesh(), &invalid).is_err());
    }
}
