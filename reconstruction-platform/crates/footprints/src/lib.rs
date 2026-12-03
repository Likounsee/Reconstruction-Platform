//! Versioned Source/Target Footprints and deterministic compressed Playbooks.
use serde::{Deserialize, Serialize};
use std::io::Read;
use thiserror::Error;

pub const FOOTPRINT_SCHEMA_VERSION: u32 = 1;
pub const PLAYBOOK_FORMAT_VERSION: u16 = 1;
const MAGIC: &[u8; 8] = b"RPLAYBK1";
const HEADER: usize = 48;
pub const MAX_COMPRESSED: usize = 5 * 1024 * 1024;
pub const MAX_UNCOMPRESSED: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SourceFootprint {
    pub schema_version: u32, pub id: String, pub display_name: String, pub game_version: String,
    pub engine: EngineDescriptor, pub executables: Vec<ExecutablePattern>, pub archives: Vec<ArchiveDescriptor>,
    pub coordinate_system: CoordinateSystem, pub physics: Vec<PhysicsQuirk>, pub interfaces: Vec<InterfaceDescriptor>,
    pub audio: Vec<AudioDescriptor>, pub localization: LocalizationDescriptor, pub save_formats: Vec<SaveFormatDescriptor>,
    #[serde(default)] pub eligibility: EligibilityPolicy,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TargetFootprint {
    pub schema_version: u32, pub id: String, pub display_name: String, pub runtime: RuntimeDescriptor,
    pub geometry: Vec<String>, pub textures: Vec<String>, pub lighting: LightingDescriptor,
    pub hardware: HardwareEstimate, pub physics_backends: Vec<String>, pub artifact: ArtifactDescriptor,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineDescriptor { pub family: String, pub version: Option<String>, pub scripting: Vec<String> }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutablePattern { pub path: String, pub role: String }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchiveDescriptor { pub extension: String, pub purpose: String, pub compression: Vec<String>, pub notes: Vec<String> }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CoordinateSystem { pub unit_name: String, pub meters_per_unit: f64, pub handedness: String, pub up_axis: String }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PhysicsQuirk { pub subsystem: String, pub condition: String, pub observed_behavior: String, pub mitigation: String }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InterfaceDescriptor { pub format: String, pub extensions: Vec<String>, pub notes: Vec<String> }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AudioDescriptor { pub middleware: String, pub bank_extensions: Vec<String>, pub metadata: Vec<String> }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalizationDescriptor { pub text_formats: Vec<String>, pub font_formats: Vec<String>, pub language_policy: String }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SaveFormatDescriptor { pub extension: String, pub purpose: String, pub fields: Vec<String>, pub migration_notes: Vec<String> }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EligibilityPolicy { pub drm_required: bool, pub kernel_anticheat: bool, pub competitive_multiplayer: bool, pub allowed_modes: Vec<String>, pub notes: Vec<String> }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeDescriptor { pub vendor: String, pub version: String, pub distribution: String, pub official_release_url: Option<String>, pub runtime_archive: Option<String> }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LightingDescriptor { pub model: String, pub features: Vec<String>, pub classic_profile: Option<String> }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardwareEstimate { pub minimum_ram_gib: u16, pub recommended_ram_gib: u16, pub minimum_vram_gib: u16, pub recommended_vram_gib: u16, pub cpu_class: String, pub gpu_class: String }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactDescriptor { pub kind: String, pub target_triple: String, pub entrypoint: String }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Playbook { pub format_version: u16, pub id: String, pub source_footprint_id: String, pub source_version: String, pub source_manifest_sha256: String, pub target_footprint_id: String, pub operations: Vec<PlaybookOperation> }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlaybookOperation { pub id: String, pub kind: OperationKind, pub input_patterns: Vec<String>, pub output_pattern: String, pub parameters: toml::Value, pub deterministic: bool }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind { Extract, Convert, Normalize, Translate, Validate, Package }

#[derive(Debug, Error)]
pub enum FootprintError {
    #[error("TOML parse failed: {0}")] Toml(#[from] toml::de::Error),
    #[error("unsupported schema version {0}")] UnsupportedSchema(u32),
    #[error("invalid footprint: {0}")] Invalid(String),
    #[error("Playbook exceeds configured size limit")] TooLarge,
    #[error("invalid Playbook header")] InvalidHeader,
    #[error("Playbook integrity check failed")] Integrity,
    #[error("Playbook binary data invalid: {0}")] Binary(String),
    #[error("compression failed: {0}")] Compression(String),
}
impl SourceFootprint {
    pub fn from_toml(input: &str) -> Result<Self, FootprintError> { let v: Self = toml::from_str(input)?; v.validate()?; Ok(v) }
    pub fn validate(&self) -> Result<(), FootprintError> {
        common(self.schema_version, &self.id, &self.display_name)?;
        if !self.coordinate_system.meters_per_unit.is_finite() || self.coordinate_system.meters_per_unit <= 0.0 { return Err(FootprintError::Invalid("meters_per_unit must be finite and positive".into())); }
        if self.executables.is_empty() || self.engine.family.trim().is_empty() { return Err(FootprintError::Invalid("engine family and executable patterns are required".into())); }
        Ok(())
    }
}
impl TargetFootprint {
    pub fn from_toml(input: &str) -> Result<Self, FootprintError> { let v: Self = toml::from_str(input)?; v.validate()?; Ok(v) }
    pub fn validate(&self) -> Result<(), FootprintError> {
        common(self.schema_version, &self.id, &self.display_name)?;
        if self.hardware.minimum_ram_gib > self.hardware.recommended_ram_gib || self.hardware.minimum_vram_gib > self.hardware.recommended_vram_gib { return Err(FootprintError::Invalid("minimum hardware exceeds recommended hardware".into())); }
        if self.runtime.vendor.trim().is_empty() || self.artifact.target_triple.trim().is_empty() { return Err(FootprintError::Invalid("runtime vendor and target triple are required".into())); }
        Ok(())
    }
}
fn common(v: u32, id: &str, name: &str) -> Result<(), FootprintError> {
    if v != FOOTPRINT_SCHEMA_VERSION { return Err(FootprintError::UnsupportedSchema(v)); }
    if id.trim().is_empty() || name.trim().is_empty() { return Err(FootprintError::Invalid("id and display_name required".into())); }
    Ok(())
}
pub fn encode_playbook(v: &Playbook) -> Result<Vec<u8>, FootprintError> {
    if v.format_version != PLAYBOOK_FORMAT_VERSION { return Err(FootprintError::Invalid("unsupported Playbook version".into())); }
    let raw = bincode::serde::encode_to_vec(v, bincode::config::standard()).map_err(|e| FootprintError::Binary(e.to_string()))?;
    if raw.len() as u64 > MAX_UNCOMPRESSED { return Err(FootprintError::TooLarge); }
    let z = zstd::stream::encode_all(raw.as_slice(), 9).map_err(|e| FootprintError::Compression(e.to_string()))?;
    if z.len() > MAX_COMPRESSED { return Err(FootprintError::TooLarge); }
    let mut out = Vec::with_capacity(HEADER + z.len()); out.extend_from_slice(MAGIC); out.extend_from_slice(&(z.len() as u64).to_le_bytes()); out.extend_from_slice(blake3::hash(&z).as_bytes()); out.extend_from_slice(&z); Ok(out)
}
pub fn decode_playbook(b: &[u8]) -> Result<Playbook, FootprintError> {
    if b.len() < HEADER || &b[..8] != MAGIC { return Err(FootprintError::InvalidHeader); }
    let len = u64::from_le_bytes(b[8..16].try_into().expect("fixed slice"));
    if len > MAX_COMPRESSED as u64 || len as usize != b.len() - HEADER { return Err(FootprintError::TooLarge); }
    let z = &b[HEADER..]; if blake3::hash(z).as_bytes() != &b[16..48] { return Err(FootprintError::Integrity); }
    let decoder = zstd::stream::read::Decoder::new(z).map_err(|e| FootprintError::Compression(e.to_string()))?;
    let mut raw = Vec::new(); decoder.take(MAX_UNCOMPRESSED + 1).read_to_end(&mut raw).map_err(|e| FootprintError::Compression(e.to_string()))?;
    if raw.len() as u64 > MAX_UNCOMPRESSED { return Err(FootprintError::TooLarge); }
    let (v, used): (Playbook, usize) = bincode::serde::decode_from_slice(&raw, bincode::config::standard()).map_err(|e| FootprintError::Binary(e.to_string()))?;
    if used != raw.len() || v.format_version != PLAYBOOK_FORMAT_VERSION { return Err(FootprintError::Invalid("trailing bytes or unsupported Playbook version".into())); } Ok(v)
}
#[cfg(test)]
mod tests {
 use super::*;
 #[test] fn roundtrip_and_tamper() {
  let p=Playbook{format_version:1,id:"fixture".into(),source_footprint_id:"src".into(),source_version:"1".into(),source_manifest_sha256:"00".repeat(32),target_footprint_id:"dst".into(),operations:vec![]};
  let mut b=encode_playbook(&p).unwrap(); assert_eq!(decode_playbook(&b).unwrap(),p); *b.last_mut().unwrap()^=1; assert!(matches!(decode_playbook(&b),Err(FootprintError::Integrity)));
 }
}
