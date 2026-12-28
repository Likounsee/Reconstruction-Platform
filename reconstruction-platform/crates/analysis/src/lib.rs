//! Evidence-based, best-effort engine identification from a local file inventory.
//! This crate never executes game files or assumes a format from an extension alone.

use reconstruction_domain::{ModelEdge, ModelEdgeKind, ModelNode, ModelNodeId, ModelNodeKind, ModelProvenance, NormalizedGameModel, RelativePath};
use reconstruction_formats::{inspect_container, inspect_gltf_external_references, parse_unity_meta_guid, FormatInspection, GltfDependencyKind, GltfInspectionError, inspect_godot_text_resource_references, GodotTextInspectionError, IoStoreChunkId, IoStoreContainerHeaderReport, IoStoreDirectoryIndex, UnityObjectProperty, UnityScalarValue};
use reconstruction_scanner::{FileKind, FileSignature, InventoryEntry, InventoryReport};
use serde::{Deserialize, Serialize};
use std::{collections::{BTreeMap, BTreeSet}, fs, io::Read, path::Path};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineFamily {
    Unreal,
    Rage,
    Unity,
    Godot,
    Source,
    CryEngine,
    GameMaker,
    RpgMaker,
    IdTech,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineEvidence {
    pub path: String,
    pub reason: String,
    pub weight: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineMatch {
    pub family: EngineFamily,
    /// Heuristic confidence, not a compatibility guarantee.
    pub confidence: u8,
    pub evidence: Vec<EngineEvidence>,
    /// Exact version only when validated engine metadata establishes it.
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineComponentMatch {
    pub family: EngineFamily,
    pub component: EngineComponentKind,
    /// Confidence that the component's files are present, not that it is loaded.
    pub confidence: u8,
    pub evidence: Vec<EngineEvidence>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineComponentKind {
    UnityMono,
    UnityIl2Cpp,
    UnrealIoStore,
    UnrealPak,
    RageRpfArchive,
    RageImgArchive,
    GodotGdScript,
    GodotGdExtension,
    SourceVpk,
    CryEngineRuntime,
    GameMakerData,
    RpgMakerRuntime,
    IdTechPak,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnrealDescriptorKind {
    Project,
    Plugin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnrealModuleDescriptor {
    pub name: String,
    pub module_type: Option<String>,
    pub loading_phase: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnrealPluginDescriptor {
    pub name: String,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnrealDescriptorReport {
    pub path: String,
    pub kind: UnrealDescriptorKind,
    pub file_version: Option<u32>,
    pub engine_association: Option<String>,
    pub friendly_name: Option<String>,
    pub category: Option<String>,
    pub modules: Vec<UnrealModuleDescriptor>,
    pub plugins: Vec<UnrealPluginDescriptor>,
    pub target_platforms: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisReport {
    pub files_analyzed: usize,
    pub engines: Vec<EngineMatch>,
    /// Engine subsystems inferred from files in the installation.
    #[serde(default)]
    pub components: Vec<EngineComponentMatch>,
    /// Parsed Unreal .uproject/.uplugin descriptors; presence does not imply runtime loading.
    #[serde(default)]
    pub unreal_descriptors: Vec<UnrealDescriptorReport>,
    pub limitations: Vec<String>,
    /// Engine-neutral file and directory graph derived from the scanned inventory.
    #[serde(default)]
    pub normalized_model: NormalizedGameModel,
}

#[derive(Default)]
struct Candidate {
    score: u16,
    evidence: Vec<EngineEvidence>,
}

impl Candidate {
    fn add(&mut self, path: &str, reason: &str, weight: u8) {
        if self.evidence.iter().any(|e| e.path == path && e.reason == reason) {
            return;
        }
        self.score = self.score.saturating_add(u16::from(weight));
        self.evidence.push(EngineEvidence {
            path: path.to_string(),
            reason: reason.to_string(),
            weight,
        });
    }

    fn confidence(&self) -> u8 {
        let strongest = self.evidence.iter().map(|item| item.weight).max().unwrap_or(0);
        let supporting = self.score.saturating_sub(u16::from(strongest));
        u16::from(strongest)
            .saturating_add((supporting / 4).min(15))
            .min(100) as u8
    }

    fn finish(self, family: EngineFamily) -> Option<EngineMatch> {
        if self.evidence.is_empty() {
            return None;
        }
        Some(EngineMatch {
            family,
            confidence: self.confidence(),
            evidence: self.evidence,
            version: None,
        })
    }

    fn finish_component(
        self,
        family: EngineFamily,
        component: EngineComponentKind,
    ) -> Option<EngineComponentMatch> {
        if self.evidence.is_empty() {
            return None;
        }
        Some(EngineComponentMatch {
            family,
            component,
            confidence: self.confidence(),
            evidence: self.evidence,
        })
    }
}

fn lower(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

fn is_under_data_dir(path: &str, marker: &str) -> bool {
    path.split('/').any(|part| part.ends_with(marker))
}

fn detect(entries: &[InventoryEntry]) -> Vec<EngineMatch> {
    let mut unreal = Candidate::default();
    let mut rage = Candidate::default();
    let mut unity = Candidate::default();
    let mut godot = Candidate::default();
    let mut source = Candidate::default();
    let mut cryengine = Candidate::default();
    let mut gamemaker = Candidate::default();
    let mut rpgmaker = Candidate::default();
    let mut idtech = Candidate::default();

    let mut seen = BTreeSet::new();
    for entry in entries {
        let path = lower(&entry.relative_path);
        if !seen.insert(path.clone()) {
            continue;
        }
        let name = path.rsplit('/').next().unwrap_or(&path);

        match entry.signature {
            FileSignature::UnityFs => unity.add(&entry.relative_path, "UnityFS binary container signature", 85),
            FileSignature::GodotPck => godot.add(&entry.relative_path, "Godot PCK binary signature", 85),
            FileSignature::RageRpf2 => rage.add(&entry.relative_path, "Rockstar RPF2 archive signature (GTA IV family)", 85),
            FileSignature::RageRpf3 => rage.add(&entry.relative_path, "Rockstar RPF3 archive signature (GTA IV audio family)", 85),
            FileSignature::RageRpf7 => rage.add(&entry.relative_path, "Rockstar RPF7 archive signature", 85),
            FileSignature::Gta4ImgV3 => rage.add(&entry.relative_path, "GTA IV IMG V3 archive signature", 90),
            FileSignature::ValveVpk => source.add(&entry.relative_path, "Valve VPK binary signature (engine family needs corroboration)", 30),
            _ => {}
        }

        // Rockstar RAGE: executable names are corroborating markers; RPF7 magic is the strong archive signature.
        if matches!(name, "gtaiv.exe" | "launchgtaiv.exe" | "gta5.exe" | "rdr2.exe" | "maxpayne3.exe") {
            rage.add(&entry.relative_path, "Rockstar RAGE game executable name", 85);
        }
        if name == "common.rpf" {
            rage.add(&entry.relative_path, "Rockstar common RPF archive layout", 55);
        }

        // Unreal Engine: combine explicit runtime, project, package and IoStore
        // layout markers. A lone .pak/.uasset extension is never sufficient.
        if path.ends_with("engine/build/build.version") {
            unreal.add(&entry.relative_path, "Unreal Engine build metadata path", 75);
        }
        if path.contains("engine/binaries/")
            && (name.ends_with(".dll") || name.ends_with(".so") || name.ends_with(".exe"))
        {
            unreal.add(&entry.relative_path, "Unreal Engine runtime binary location", 65);
        }
        if matches!(name.rsplit('.').next(), Some("ucas" | "utoc")) {
            unreal.add(&entry.relative_path, "Unreal IoStore container", 35);
        }
        if name == "global.utoc" || name == "global.ucas" {
            unreal.add(&entry.relative_path, "Unreal global IoStore container", 65);
        }
        if name.ends_with(".uproject") {
            unreal.add(&entry.relative_path, "Unreal project descriptor", 45);
        }
        if name == "unrealgame.exe" || name == "unrealeditor.exe" {
            unreal.add(&entry.relative_path, "Unreal Engine executable name", 85);
        }
        if path.contains("/content/paks/") && name.starts_with("pakchunk") && name.ends_with(".pak") {
            unreal.add(&entry.relative_path, "Unreal chunk package in Content/Paks", 45);
        }
        if path.contains("/content/") && matches!(name.rsplit('.').next(), Some("uasset" | "umap")) {
            unreal.add(&entry.relative_path, "Unreal asset/map package in Content tree", 15);
        }

        // Unity: runtime, data layout and scripting backend leave independent
        // markers. IL2CPP metadata is distinguished from a generic native DLL.
        if name == "unityplayer.dll" || name == "libunity.so" || name == "libunity.dylib" {
            unity.add(&entry.relative_path, "Unity player runtime library", 80);
        }
        if name == "globalgamemanagers" || path.ends_with("/globalgamemanagers") {
            unity.add(&entry.relative_path, "Unity global game manager data", 75);
        }
        if is_under_data_dir(&path, "_data") {
            unity.add(&entry.relative_path, "Unity-style *_Data directory", 30);
        }
        if name == "gameassembly.dll" || name == "gameassembly.so" {
            unity.add(&entry.relative_path, "Unity IL2CPP native assembly marker", 45);
        }
        if path.contains("/il2cpp_data/") && name == "global-metadata.dat" {
            unity.add(&entry.relative_path, "Unity IL2CPP global metadata", 75);
        }
        if path.contains("/mono/bleedingedge/") {
            unity.add(&entry.relative_path, "Unity Mono scripting runtime layout", 55);
        }
        if path.ends_with("/managed/unityengine.coremodule.dll") {
            unity.add(&entry.relative_path, "Unity managed engine core assembly", 65);
        }

        // Godot: project, imported-resource and native-extension markers are
        // stronger than a standalone PCK archive.
        if name == "project.godot" {
            godot.add(&entry.relative_path, "Godot project descriptor", 85);
        }
        if path.contains("/.godot/imported/") {
            godot.add(&entry.relative_path, "Godot imported-resource cache layout", 45);
        }
        if name.ends_with(".gdextension") {
            godot.add(&entry.relative_path, "Godot GDExtension descriptor", 55);
        }
        if name.ends_with(".pck") {
            godot.add(&entry.relative_path, "Godot package candidate (not unique to Godot)", 15);
        }

        if name == "gameinfo.txt" || name == "gameinfo.gi" {
            source.add(&entry.relative_path, "Source engine game descriptor", 90);
        }
        if path.contains("/steamapps/common/") && path.contains("/game/") && name.ends_with("_dir.vpk") {
            source.add(&entry.relative_path, "Source-family VPK directory archive in game layout", 35);
        }
        if name == "crysystem.dll" || name == "crysystem.so" {
            cryengine.add(&entry.relative_path, "CryEngine system runtime", 85);
        }
        if name == "data.win" {
            gamemaker.add(&entry.relative_path, "GameMaker data.win container", 85);
        }
        if path.ends_with("/www/data/system.json") {
            rpgmaker.add(&entry.relative_path, "RPG Maker MV/MZ data layout", 70);
        }
        if path.ends_with("/www/js/rpg_core.js") {
            rpgmaker.add(&entry.relative_path, "RPG Maker JavaScript runtime", 75);
        }
        if name.ends_with(".pk4") {
            idtech.add(&entry.relative_path, "id Tech PK4 package candidate", 55);
        }

        // Extension-only matches are deliberately weak.
        if entry.kind == FileKind::Archive && matches!(name.rsplit('.').next(), Some("pak" | "vpk")) {
            if path.contains("content/") || path.contains("paks/") {
                unreal.add(&entry.relative_path, "game content archive in common Unreal layout", 10);
            }
        }
    }

    let mut matches = [
        unreal.finish(EngineFamily::Unreal),
        rage.finish(EngineFamily::Rage),
        unity.finish(EngineFamily::Unity),
        godot.finish(EngineFamily::Godot),
        source.finish(EngineFamily::Source),
        cryengine.finish(EngineFamily::CryEngine),
        gamemaker.finish(EngineFamily::GameMaker),
        rpgmaker.finish(EngineFamily::RpgMaker),
        idtech.finish(EngineFamily::IdTech),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();

    matches.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| format!("{:?}", a.family).cmp(&format!("{:?}", b.family)))
    });
    matches
}


/// A parsed Unity SerializedFile found inside a game installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnityAssetFileNode {
    pub path: String,
    pub unity_version: String,
    pub target_platform: i32,
    pub object_count: usize,
    pub type_count: usize,
    pub external_reference_count: usize,
}

/// An indexed object. Payload bytes remain in the original file until explicitly extracted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnityAssetObjectNode {
    pub file_path: String,
    pub path_id: i64,
    pub class_id: Option<i32>,
    pub type_index: i32,
    pub type_name: Option<String>,
    pub script_type_index: Option<i16>,
    pub script_id: Option<String>,
    pub type_tree_format_version: Option<u32>,
    pub payload_offset: u64,
    pub payload_size: u32,
    pub properties: Vec<UnityObjectProperty>,
}

/// A dependency declared by a SerializedFile external-reference table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnityAssetFileDependency {
    pub source_file: String,
    pub target_path: String,
    pub guid: String,
    pub reference_type: i32,
    pub resolved_target: Option<String>,
}

/// A PPtr edge between serialized Unity objects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnityAssetObjectDependency {
    pub source_file: String,
    pub source_path_id: i64,
    pub property_path: String,
    pub target_file_id: i32,
    pub target_file_path: Option<String>,
    pub target_path_id: i64,
    pub target_resolved: bool,
}

/// A GameObject's structural links reconstructed from its component and Transform PPtrs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnityGameObjectHierarchyNode {
    pub file_path: String,
    pub path_id: i64,
    pub transform: Option<UnityAssetObjectReference>,
    pub components: Vec<UnityAssetObjectReference>,
    pub parent: Option<UnityAssetObjectReference>,
    pub children: Vec<UnityAssetObjectReference>,
    /// Name and built-in GameObject state when exposed by an inline TypeTree.
    pub name: Option<String>,
    pub layer: Option<i64>,
    pub tag: Option<String>,
    pub active: Option<bool>,
    /// Set only for objects stored in a Unity levelN SerializedFile.
    pub scene_file: Option<String>,
    pub local_position: Option<[f64; 3]>,
    pub local_rotation: Option<[f64; 4]>,
    pub local_scale: Option<[f64; 3]>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UnityAssetObjectReference {
    pub file_path: String,
    pub path_id: i64,
}

/// A component attached to a GameObject, with its decoded properties and PPtr edges.
/// This is a data-oriented representation: it does not instantiate Unity runtime classes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnityComponentNode {
    pub file_path: String,
    pub path_id: i64,
    pub owner: UnityAssetObjectReference,
    pub class_id: Option<i32>,
    pub type_name: Option<String>,
    /// Stable best-effort category derived from Unity's class ID or TypeTree root.
    pub kind: String,
    pub enabled: Option<bool>,
    pub properties: Vec<UnityObjectProperty>,
    /// Includes unresolved edges so downstream reconstruction can report missing assets.
    pub references: Vec<UnityAssetObjectDependency>,
}

/// One serialized property override stored by a Unity PrefabInstance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnityPrefabModification {
    pub target: Option<UnityAssetObjectReference>,
    pub property_path: Option<String>,
    pub value: Option<UnityScalarValue>,
    pub object_reference: Option<UnityAssetObjectReference>,
}

/// Resource classes that can be exported as serialized Unity object payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnityResourceKind {
    Mesh, Texture2D, Material, Shader, AudioClip, Sprite, AnimationClip,
    Avatar, Font, TextAsset, VideoClip, ComputeShader, Unknown,
}

/// A resource object and the references needed to locate its dependent data.
/// The payload remains Unity-serialized and is not yet a portable interchange format.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnityResourceNode {
    pub file_path: String,
    pub path_id: i64,
    pub class_id: i32,
    pub kind: UnityResourceKind,
    pub type_name: Option<String>,
    pub payload_offset: u64,
    pub payload_size: u32,
    pub properties: Vec<UnityObjectProperty>,
    pub references: Vec<UnityAssetObjectDependency>,
}

fn unity_resource_kind(class_id: i32) -> Option<UnityResourceKind> {
    Some(match class_id {
        21 => UnityResourceKind::Material,
        28 => UnityResourceKind::Texture2D,
        43 => UnityResourceKind::Mesh,
        48 => UnityResourceKind::Shader,
        49 => UnityResourceKind::TextAsset,
        83 => UnityResourceKind::AudioClip,
        90 => UnityResourceKind::Avatar,
        128 => UnityResourceKind::Font,
        74 => UnityResourceKind::AnimationClip,
        213 => UnityResourceKind::Sprite,
        329 => UnityResourceKind::VideoClip,
        720 => UnityResourceKind::ComputeShader,
        _ => return None,
    })
}


/// A serialized PrefabInstance and the references needed to reconnect it to its source.
/// This captures serialized override data; applying it to instantiate a prefab hierarchy
/// is a separate reconstruction stage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnityPrefabInstanceNode {
    pub file_path: String,
    pub path_id: i64,
    pub source_prefab: Option<UnityAssetObjectReference>,
    pub transform_parent: Option<UnityAssetObjectReference>,
    pub modifications: Vec<UnityPrefabModification>,
    pub added_components: Vec<UnityAssetObjectReference>,
    pub added_game_objects: Vec<UnityAssetObjectReference>,
    pub removed_components: Vec<UnityAssetObjectReference>,
    pub removed_game_objects: Vec<UnityAssetObjectReference>,
    pub unresolved_references: Vec<UnityAssetObjectDependency>,
}

/// A stripped Unity object mapped back to its source-prefab object and owning PrefabInstance.
/// The mapping is emitted only when both PPtrs resolve to indexed objects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnityPrefabObjectMapping {
    pub instance_object: UnityAssetObjectReference,
    pub source_object: UnityAssetObjectReference,
    pub prefab_instance: UnityAssetObjectReference,
    pub class_id: Option<i32>,
}

/// Explicit scene roots read from Unity's SceneRoots serialized object (ClassID 1660057539).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitySceneRootNode {
    pub scene_file: String,
    pub scene_roots_path_id: i64,
    pub root_transforms: Vec<UnityAssetObjectReference>,
    pub root_game_objects: Vec<UnityAssetObjectReference>,
    pub unresolved_roots: Vec<UnityAssetObjectDependency>,
}

/// File, object, and partial GameObject hierarchy graph. Edges are resolved only
/// when their target file and PathID are indexed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnityAssetGraph {
    pub files: Vec<UnityAssetFileNode>,
    pub objects: Vec<UnityAssetObjectNode>,
    pub dependencies: Vec<UnityAssetFileDependency>,
    pub object_dependencies: Vec<UnityAssetObjectDependency>,
    pub game_objects: Vec<UnityGameObjectHierarchyNode>,
    pub components: Vec<UnityComponentNode>,
    pub scene_roots: Vec<UnitySceneRootNode>,
    pub prefab_instances: Vec<UnityPrefabInstanceNode>,
    pub prefab_object_mappings: Vec<UnityPrefabObjectMapping>,
    pub resources: Vec<UnityResourceNode>,
    pub hierarchy_warnings: Vec<String>,
    pub warnings: Vec<String>,
}

const MAX_UNITY_GRAPH_FILES: usize = 100_000;
const MAX_UNITY_GRAPH_OBJECTS: usize = 2_000_000;
const MAX_UNITY_GRAPH_REFERENCES: usize = 5_000_000;

fn normalize_asset_path(path: &str) -> String {
    path.replace('\\', "/")
        .trim_start_matches("./")
        .to_ascii_lowercase()
}

fn is_unity_serialized_candidate(path: &str) -> bool {
    let normalized = normalize_asset_path(path);
    let name = normalized.rsplit('/').next().unwrap_or(&normalized);
    matches!(
        Path::new(name).extension().and_then(|value| value.to_str()),
        Some("assets" | "asset" | "sharedassets")
    ) || matches!(name, "globalgamemanagers" | "maindata" | "level0")
}

/// Build a deterministic index of Unity SerializedFiles from a previously
/// scanned installation. Unrecognized or unsupported files are reported as
/// warnings and never treated as successfully parsed assets.
fn resolve_unity_external_target(
    guid: &str,
    external_path: &str,
    path_lookup: &BTreeMap<String, Vec<String>>,
    guid_lookup: &BTreeMap<String, BTreeSet<String>>,
) -> Option<String> {
    match guid_lookup.get(&guid.to_ascii_lowercase()) {
        Some(targets) if targets.len() == 1 => targets.iter().next().cloned(),
        Some(_) => None,
        None => resolve_unity_external_path(external_path, path_lookup),
    }
}

fn build_unity_guid_lookup(
    inventory: &InventoryReport,
    path_lookup: &BTreeMap<String, Vec<String>>,
    warnings: &mut Vec<String>,
) -> BTreeMap<String, BTreeSet<String>> {
    const MAX_META_BYTES: u64 = 1024 * 1024;
    let mut lookup = BTreeMap::<String, BTreeSet<String>>::new();

    for entry in &inventory.entries {
        let normalized_path = normalize_asset_path(&entry.relative_path);
        if !normalized_path.ends_with(".meta") {
            continue;
        }
        let asset_path = &entry.relative_path[..entry.relative_path.len() - ".meta".len()];
        let normalized_asset_path = normalize_asset_path(asset_path);
        let Some(asset_candidates) = path_lookup.get(&normalized_asset_path) else {
            continue;
        };
        if asset_candidates.len() != 1 {
            warnings.push(format!(
                "{}: .meta GUID was not indexed because its asset path is ambiguous",
                entry.relative_path
            ));
            continue;
        }

        let absolute_path = inventory.root.join(&entry.relative_path);
        let mut bytes = Vec::new();
        let read_result = fs::File::open(&absolute_path).and_then(|file| {
            let mut limited = file.take(MAX_META_BYTES + 1);
            limited.read_to_end(&mut bytes)
        });
        if let Err(error) = read_result {
            warnings.push(format!("{}: cannot read Unity .meta file: {error}", entry.relative_path));
            continue;
        }
        match parse_unity_meta_guid(&bytes) {
            Ok(meta) => {
                lookup.entry(meta.guid).or_default().insert(asset_candidates[0].clone());
            }
            Err(error) => warnings.push(format!("{}: invalid Unity .meta GUID: {error}", entry.relative_path)),
        }
    }

    for (guid, targets) in &lookup {
        if targets.len() > 1 {
            warnings.push(format!(
                "Unity .meta GUID {guid} is assigned to multiple assets; GUID-based resolution is ambiguous"
            ));
        }
    }
    lookup
}

fn resolve_unity_external_path(
    external_path: &str,
    path_lookup: &BTreeMap<String, Vec<String>>,
) -> Option<String> {
    let normalized_target = normalize_asset_path(external_path);
    let basename = normalized_target.rsplit('/').next().unwrap_or(&normalized_target);
    let exact = path_lookup.get(&normalized_target);
    let suffix_matches = path_lookup.iter()
        .filter(|(candidate, _)| candidate.ends_with(&format!("/{normalized_target}")))
        .flat_map(|(_, paths)| paths.iter())
        .collect::<BTreeSet<_>>();

    exact
        .filter(|matches| matches.len() == 1)
        .and_then(|matches| matches.first())
        .cloned()
        .or_else(|| {
            if suffix_matches.len() == 1 {
                suffix_matches.iter().next().map(|value| (*value).clone())
            } else {
                None
            }
        })
        .or_else(|| {
            let matches = path_lookup.get(basename)?;
            (matches.len() == 1).then(|| matches[0].clone())
        })
}

fn unity_property<'a>(
    properties: &'a [UnityObjectProperty],
    path: &str,
) -> Option<&'a UnityScalarValue> {
    properties.iter()
        .find(|property| property.property_path == path)
        .map(|property| &property.value)
}

fn unity_property_string(properties: &[UnityObjectProperty], path: &str) -> Option<String> {
    match unity_property(properties, path)? {
        UnityScalarValue::String(value) => Some(value.clone()),
        _ => None,
    }
}

fn unity_property_integer(properties: &[UnityObjectProperty], path: &str) -> Option<i64> {
    match unity_property(properties, path)? {
        UnityScalarValue::Signed(value) => Some(*value),
        UnityScalarValue::Unsigned(value) => i64::try_from(*value).ok(),
        _ => None,
    }
}

fn unity_property_bool(properties: &[UnityObjectProperty], path: &str) -> Option<bool> {
    match unity_property(properties, path)? {
        UnityScalarValue::Bool(value) => Some(*value),
        _ => None,
    }
}

fn unity_property_number(properties: &[UnityObjectProperty], path: &str) -> Option<f64> {
    match unity_property(properties, path)? {
        UnityScalarValue::Float(value) => Some(*value),
        UnityScalarValue::Signed(value) => Some(*value as f64),
        UnityScalarValue::Unsigned(value) => Some(*value as f64),
        _ => None,
    }
}

fn unity_property_vector<const N: usize>(
    properties: &[UnityObjectProperty],
    field: &str,
    axes: [&str; N],
) -> Option<[f64; N]> {
    let mut values = [0.0; N];
    for (index, axis) in axes.into_iter().enumerate() {
        let path = format!("{field}.{axis}");
        values[index] = unity_property_number(properties, &path)?;
    }
    Some(values)
}

fn unity_scene_file(path: &str) -> Option<String> {
    let basename = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let suffix = basename.strip_prefix("level")?;
    (!suffix.is_empty() && suffix.chars().all(|character| character.is_ascii_digit()))
        .then(|| path.to_owned())
}

fn build_unity_game_object_hierarchy(
    objects: &[UnityAssetObjectNode],
    dependencies: &[UnityAssetObjectDependency],
) -> (Vec<UnityGameObjectHierarchyNode>, Vec<String>) {
    let object_index = objects.iter()
        .map(|object| {
            (
                (normalize_asset_path(&object.file_path), object.path_id),
                object,
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut game_objects = BTreeMap::<(String, i64), UnityGameObjectHierarchyNode>::new();
    for object in objects.iter().filter(|object| object.class_id == Some(1)) {
        let key = (normalize_asset_path(&object.file_path), object.path_id);
        game_objects.insert(key, UnityGameObjectHierarchyNode {
            file_path: object.file_path.clone(),
            path_id: object.path_id,
            transform: None,
            components: Vec::new(),
            parent: None,
            children: Vec::new(),
            name: unity_property_string(&object.properties, "m_Name"),
            layer: unity_property_integer(&object.properties, "m_Layer"),
            tag: unity_property_string(&object.properties, "m_TagString"),
            active: unity_property_bool(&object.properties, "m_IsActive"),
            scene_file: unity_scene_file(&object.file_path),
            local_position: None,
            local_rotation: None,
            local_scale: None,
        });
    }

    let mut transform_owners = BTreeMap::<(String, i64), (String, i64)>::new();
    for dependency in dependencies {
        if dependency.property_path != "m_GameObject" || !dependency.target_resolved {
            continue;
        }
        let source_key = (normalize_asset_path(&dependency.source_file), dependency.source_path_id);
        let target_key = dependency.target_file_path.as_ref()
            .map(|path| (normalize_asset_path(path), dependency.target_path_id));
        let (Some(source), Some(target_key)) = (object_index.get(&source_key), target_key) else {
            continue;
        };
        if !matches!(source.class_id, Some(4 | 224))
            || object_index.get(&target_key).is_none_or(|target| target.class_id != Some(1))
        {
            continue;
        }
        transform_owners.insert(source_key, target_key);
    }

    for dependency in dependencies {
        if !dependency.property_path.starts_with("m_Component[") || !dependency.target_resolved {
            continue;
        }
        let source_key = (normalize_asset_path(&dependency.source_file), dependency.source_path_id);
        let Some(source) = object_index.get(&source_key) else { continue };
        if source.class_id != Some(1) {
            continue;
        }
        let Some(target_path) = dependency.target_file_path.as_ref() else { continue };
        let target_key = (normalize_asset_path(target_path), dependency.target_path_id);
        if !object_index.contains_key(&target_key) {
            continue;
        }
        let Some(game_object) = game_objects.get_mut(&source_key) else { continue };
        let reference = UnityAssetObjectReference {
            file_path: target_path.clone(),
            path_id: dependency.target_path_id,
        };
        if !game_object.components.contains(&reference) {
            game_object.components.push(reference.clone());
        }
        if let Some(transform) = object_index.get(&target_key)
            .filter(|target| matches!(target.class_id, Some(4 | 224)))
        {
            game_object.transform = Some(reference);
            game_object.local_position = unity_property_vector(
                &transform.properties, "m_LocalPosition", ["x", "y", "z"]
            );
            game_object.local_rotation = unity_property_vector(
                &transform.properties, "m_LocalRotation", ["x", "y", "z", "w"]
            );
            game_object.local_scale = unity_property_vector(
                &transform.properties, "m_LocalScale", ["x", "y", "z"]
            );
        }
    }

    let mut hierarchy_warnings = Vec::new();
    for dependency in dependencies {
        if dependency.property_path != "m_Father" || !dependency.target_resolved {
            continue;
        }
        let source_key = (normalize_asset_path(&dependency.source_file), dependency.source_path_id);
        let Some(owner_key) = transform_owners.get(&source_key) else { continue };
        let Some(target_path) = dependency.target_file_path.as_ref() else { continue };
        let target_transform = (normalize_asset_path(target_path), dependency.target_path_id);
        let Some(parent_key) = transform_owners.get(&target_transform) else {
            hierarchy_warnings.push(format!(
                "{} PathID {} has a parent Transform without a resolved GameObject owner",
                dependency.source_file, dependency.source_path_id
            ));
            continue;
        };
        if owner_key == parent_key {
            hierarchy_warnings.push(format!(
                "{} PathID {} refers to itself as its parent Transform",
                dependency.source_file, dependency.source_path_id
            ));
            continue;
        }
        let parent_reference = game_objects.get(parent_key).map(|parent| {
            UnityAssetObjectReference {
                file_path: parent.file_path.clone(),
                path_id: parent.path_id,
            }
        });
        if let (Some(game_object), Some(parent_reference)) =
            (game_objects.get_mut(owner_key), parent_reference)
        {
            game_object.parent = Some(parent_reference);
        }
    }

    // Some builds preserve the child list more reliably than the parent pointer.
    // Use it only as a fallback; explicit m_Father relationships take precedence.
    for dependency in dependencies {
        if !dependency.property_path.starts_with("m_Children[") || !dependency.target_resolved {
            continue;
        }
        let source_transform = (normalize_asset_path(&dependency.source_file), dependency.source_path_id);
        let Some(parent_key) = transform_owners.get(&source_transform) else { continue };
        let Some(target_path) = dependency.target_file_path.as_ref() else { continue };
        let child_transform = (normalize_asset_path(target_path), dependency.target_path_id);
        let Some(child_key) = transform_owners.get(&child_transform) else { continue };
        let parent_reference = game_objects.get(parent_key).map(|parent| {
            UnityAssetObjectReference {
                file_path: parent.file_path.clone(),
                path_id: parent.path_id,
            }
        });
        if let (Some(child), Some(parent_reference)) =
            (game_objects.get_mut(child_key), parent_reference)
        {
            if child.parent.is_none() {
                child.parent = Some(parent_reference);
            }
        }
    }

    let parent_links = game_objects.iter()
        .filter_map(|(key, object)| {
            let parent = object.parent.as_ref()?;
            Some((
                (normalize_asset_path(&parent.file_path), parent.path_id),
                key.clone(),
                UnityAssetObjectReference {
                    file_path: object.file_path.clone(),
                    path_id: object.path_id,
                },
            ))
        })
        .collect::<Vec<_>>();
    for (parent_key, _child_key, child_reference) in parent_links {
        if let Some(parent) = game_objects.get_mut(&parent_key) {
            if !parent.children.contains(&child_reference) {
                parent.children.push(child_reference);
            }
        }
    }

    for (key, game_object) in &game_objects {
        let mut visited = BTreeSet::new();
        let mut cursor = Some(key.clone());
        while let Some(current) = cursor {
            if !visited.insert(current.clone()) {
                hierarchy_warnings.push(format!(
                    "{} PathID {} belongs to a cyclic Transform parent chain",
                    game_object.file_path, game_object.path_id
                ));
                break;
            }
            cursor = game_objects.get(&current).and_then(|object| object.parent.as_ref())
                .map(|parent| (normalize_asset_path(&parent.file_path), parent.path_id));
        }
    }

    let mut result = game_objects.into_values().collect::<Vec<_>>();
    for game_object in &mut result {
        game_object.components.sort();
        game_object.children.sort();
    }
    result.sort_by(|a, b| {
        normalize_asset_path(&a.file_path)
            .cmp(&normalize_asset_path(&b.file_path))
            .then_with(|| a.path_id.cmp(&b.path_id))
    });
    hierarchy_warnings.sort();
    (result, hierarchy_warnings)
}

/// Assigns GameObjects to the scene that owns their SceneRoots, including objects
/// stored in shared asset files. Ambiguous multi-scene ownership is left unset and warned.
fn apply_unity_scene_root_attribution(
    game_objects: &mut [UnityGameObjectHierarchyNode],
    scene_roots: &[UnitySceneRootNode],
) -> Vec<String> {
    let indices = game_objects.iter().enumerate()
        .map(|(index, object)| (
            (normalize_asset_path(&object.file_path), object.path_id),
            index,
        ))
        .collect::<BTreeMap<_, _>>();
    let mut scene_candidates = BTreeMap::<(String, i64), BTreeSet<String>>::new();

    for scene in scene_roots {
        let scene_path = scene.scene_file.clone();
        let mut pending = scene.root_game_objects.iter()
            .map(|root| (normalize_asset_path(&root.file_path), root.path_id))
            .collect::<Vec<_>>();
        let mut visited = BTreeSet::new();
        while let Some(key) = pending.pop() {
            if !visited.insert(key.clone()) {
                continue;
            }
            let Some(index) = indices.get(&key).copied() else {
                continue;
            };
            scene_candidates.entry(key.clone()).or_default().insert(scene_path.clone());
            let object = &game_objects[index];
            for child in &object.children {
                pending.push((normalize_asset_path(&child.file_path), child.path_id));
            }
        }
    }

    let mut warnings = Vec::new();
    for (key, candidates) in scene_candidates {
        let Some(index) = indices.get(&key).copied() else { continue };
        let object = &mut game_objects[index];
        if candidates.len() == 1 {
            object.scene_file = candidates.into_iter().next();
        } else {
            object.scene_file = None;
            warnings.push(format!(
                "{} PathID {} is reachable from multiple SceneRoots objects; scene ownership is ambiguous",
                object.file_path, object.path_id
            ));
        }
    }
    warnings.sort();
    warnings
}

fn unity_component_kind(class_id: Option<i32>, type_name: Option<&str>) -> String {
    let by_class = match class_id {
        Some(4) => Some("Transform"),
        Some(224) => Some("RectTransform"),
        Some(20) => Some("Camera"),
        Some(23) => Some("MeshRenderer"),
        Some(33) => Some("MeshFilter"),
        Some(50) => Some("Rigidbody2D"),
        Some(54) => Some("Rigidbody"),
        Some(61) => Some("BoxCollider2D"),
        Some(65) => Some("BoxCollider"),
        Some(82) => Some("AudioSource"),
        Some(95) => Some("Animator"),
        Some(108) => Some("Light"),
        Some(111) => Some("Animation"),
        Some(135) => Some("SphereCollider"),
        Some(136) => Some("CapsuleCollider"),
        Some(137) => Some("SkinnedMeshRenderer"),
        Some(198) => Some("ParticleSystem"),
        Some(212) => Some("SpriteRenderer"),
        Some(223) => Some("Canvas"),
        _ => None,
    };
    by_class.map(str::to_owned)
        .or_else(|| type_name.map(str::to_owned))
        .unwrap_or_else(|| "UnknownComponent".to_owned())
}

fn build_unity_component_nodes(
    objects: &[UnityAssetObjectNode],
    dependencies: &[UnityAssetObjectDependency],
) -> Vec<UnityComponentNode> {
    let object_index = objects.iter()
        .map(|object| ((normalize_asset_path(&object.file_path), object.path_id), object))
        .collect::<BTreeMap<_, _>>();
    let mut owners = BTreeMap::<(String, i64), BTreeSet<UnityAssetObjectReference>>::new();
    for dependency in dependencies {
        if !dependency.property_path.starts_with("m_Component[") || !dependency.target_resolved {
            continue;
        }
        let Some(target_path) = dependency.target_file_path.as_ref() else { continue };
        let Some(owner) = object_index.get(&(
            normalize_asset_path(&dependency.source_file),
            dependency.source_path_id,
        )) else { continue };
        if owner.class_id != Some(1) {
            continue;
        }
        let component_key = (normalize_asset_path(target_path), dependency.target_path_id);
        if !object_index.contains_key(&component_key) {
            continue;
        }
        owners.entry(component_key).or_default().insert(UnityAssetObjectReference {
            file_path: owner.file_path.clone(),
            path_id: owner.path_id,
        });
    }

    // Build the reverse edge index once. Re-scanning every edge for every
    // component would turn large scenes into O(components * references) work.
    let mut references_by_object =
        BTreeMap::<(String, i64), Vec<UnityAssetObjectDependency>>::new();
    for dependency in dependencies {
        references_by_object
            .entry((
                normalize_asset_path(&dependency.source_file),
                dependency.source_path_id,
            ))
            .or_default()
            .push(dependency.clone());
    }

    let mut result = Vec::new();
    for ((normalized_path, path_id), component_owners) in owners {
        let Some(object) = object_index.get(&(normalized_path.clone(), path_id)) else { continue };
        let references = references_by_object
            .get(&(normalized_path, path_id))
            .cloned()
            .unwrap_or_default();
        let kind = unity_component_kind(object.class_id, object.type_name.as_deref());
        let enabled = unity_property_bool(&object.properties, "m_Enabled");
        for owner in component_owners {
            result.push(UnityComponentNode {
                file_path: object.file_path.clone(),
                path_id: object.path_id,
                owner,
                class_id: object.class_id,
                type_name: object.type_name.clone(),
                kind: kind.clone(),
                enabled,
                properties: object.properties.clone(),
                references: references.clone(),
            });
        }
    }
    result.sort_by(|a, b| {
        normalize_asset_path(&a.owner.file_path)
            .cmp(&normalize_asset_path(&b.owner.file_path))
            .then_with(|| a.owner.path_id.cmp(&b.owner.path_id))
            .then_with(|| normalize_asset_path(&a.file_path).cmp(&normalize_asset_path(&b.file_path)))
            .then_with(|| a.path_id.cmp(&b.path_id))
    });
    result
}

fn build_unity_scene_roots(
    objects: &[UnityAssetObjectNode],
    dependencies: &[UnityAssetObjectDependency],
) -> Vec<UnitySceneRootNode> {
    const SCENE_ROOTS_CLASS_ID: i32 = 1_660_059_753;
    let object_index = objects.iter()
        .map(|object| ((normalize_asset_path(&object.file_path), object.path_id), object))
        .collect::<BTreeMap<_, _>>();
    let mut transform_owners = BTreeMap::<(String, i64), UnityAssetObjectReference>::new();
    for dependency in dependencies {
        if dependency.property_path != "m_GameObject" || !dependency.target_resolved {
            continue;
        }
        let source_key = (normalize_asset_path(&dependency.source_file), dependency.source_path_id);
        let Some(source) = object_index.get(&source_key) else { continue };
        if !matches!(source.class_id, Some(4 | 224)) {
            continue;
        }
        let Some(target_path) = dependency.target_file_path.as_ref() else { continue };
        let target_key = (normalize_asset_path(target_path), dependency.target_path_id);
        if object_index.get(&target_key).is_none_or(|target| target.class_id != Some(1)) {
            continue;
        }
        transform_owners.insert(source_key, UnityAssetObjectReference {
            file_path: target_path.clone(),
            path_id: dependency.target_path_id,
        });
    }

    let mut scenes = Vec::new();
    for scene_roots in objects.iter().filter(|object| object.class_id == Some(SCENE_ROOTS_CLASS_ID)) {
        let mut root_transforms = Vec::new();
        let mut root_game_objects = Vec::new();
        let mut unresolved_roots = Vec::new();
        for edge in dependencies.iter().filter(|edge| {
            normalize_asset_path(&edge.source_file) == normalize_asset_path(&scene_roots.file_path)
                && edge.source_path_id == scene_roots.path_id
                && edge.property_path.starts_with("m_Roots[")
        }) {
            if let Some(target_path) = edge.target_file_path.as_ref() {
                let transform = UnityAssetObjectReference {
                    file_path: target_path.clone(),
                    path_id: edge.target_path_id,
                };
                if !root_transforms.contains(&transform) {
                    root_transforms.push(transform.clone());
                }
                if edge.target_resolved {
                    let transform_key = (normalize_asset_path(target_path), edge.target_path_id);
                    if let Some(owner) = transform_owners.get(&transform_key) {
                        if !root_game_objects.contains(owner) {
                            root_game_objects.push(owner.clone());
                        }
                    } else {
                        unresolved_roots.push(edge.clone());
                    }
                } else {
                    unresolved_roots.push(edge.clone());
                }
            } else {
                unresolved_roots.push(edge.clone());
            }
        }
        root_transforms.sort();
        root_game_objects.sort();
        unresolved_roots.sort_by(|a, b| {
            a.property_path.cmp(&b.property_path)
                .then_with(|| a.target_path_id.cmp(&b.target_path_id))
        });
        scenes.push(UnitySceneRootNode {
            scene_file: scene_roots.file_path.clone(),
            scene_roots_path_id: scene_roots.path_id,
            root_transforms,
            root_game_objects,
            unresolved_roots,
        });
    }
    scenes.sort_by(|a, b| {
        normalize_asset_path(&a.scene_file).cmp(&normalize_asset_path(&b.scene_file))
            .then_with(|| a.scene_roots_path_id.cmp(&b.scene_roots_path_id))
    });
    scenes
}

fn build_unity_resource_nodes(
    objects: &[UnityAssetObjectNode],
    dependencies: &[UnityAssetObjectDependency],
) -> Vec<UnityResourceNode> {
    let mut references = BTreeMap::<(String, i64), Vec<UnityAssetObjectDependency>>::new();
    for edge in dependencies {
        references.entry((normalize_asset_path(&edge.source_file), edge.source_path_id))
            .or_default().push(edge.clone());
    }
    let mut result = objects.iter().filter_map(|object| {
        let class_id = object.class_id?;
        let kind = unity_resource_kind(class_id)?;
        Some(UnityResourceNode {
            file_path: object.file_path.clone(), path_id: object.path_id, class_id, kind,
            type_name: object.type_name.clone(), payload_offset: object.payload_offset,
            payload_size: object.payload_size, properties: object.properties.clone(),
            references: references.get(&(normalize_asset_path(&object.file_path), object.path_id))
                .cloned().unwrap_or_default(),
        })
    }).collect::<Vec<_>>();
    result.sort_by(|a, b| normalize_asset_path(&a.file_path).cmp(&normalize_asset_path(&b.file_path))
        .then_with(|| a.path_id.cmp(&b.path_id)));
    result
}

fn prefab_array_index(path: &str, prefix: &str, suffix: &str) -> Option<usize> {
    let index = path.strip_prefix(prefix)?.strip_suffix(suffix)?;
    if index.is_empty() || !index.bytes().all(|byte| byte.is_ascii_digit()) { return None; }
    index.parse().ok()
}

fn build_unity_prefab_object_mappings(
    objects: &[UnityAssetObjectNode],
    dependencies: &[UnityAssetObjectDependency],
) -> Vec<UnityPrefabObjectMapping> {
    let object_index = objects.iter()
        .map(|object| ((normalize_asset_path(&object.file_path), object.path_id), object))
        .collect::<BTreeMap<_, _>>();
    let mut edges_by_object = BTreeMap::<(String, i64), Vec<&UnityAssetObjectDependency>>::new();
    for edge in dependencies {
        edges_by_object.entry((normalize_asset_path(&edge.source_file), edge.source_path_id))
            .or_default().push(edge);
    }
    let mut mappings = Vec::new();
    for object in objects {
        let key = (normalize_asset_path(&object.file_path), object.path_id);
        let Some(edges) = edges_by_object.get(&key) else { continue };
        let source = edges.iter().find(|edge| edge.property_path == "m_CorrespondingSourceObject");
        let instance = edges.iter().find(|edge| edge.property_path == "m_PrefabInstance");
        let (Some(source), Some(instance)) = (source, instance) else { continue };
        if !source.target_resolved || !instance.target_resolved { continue; }
        let (Some(source_path), Some(instance_path)) =
            (source.target_file_path.as_ref(), instance.target_file_path.as_ref()) else { continue };
        let source_key = (normalize_asset_path(source_path), source.target_path_id);
        let instance_key = (normalize_asset_path(instance_path), instance.target_path_id);
        if !object_index.contains_key(&source_key)
            || object_index.get(&instance_key).is_none_or(|target| target.class_id != Some(1001))
        {
            continue;
        }
        mappings.push(UnityPrefabObjectMapping {
            instance_object: UnityAssetObjectReference {
                file_path: object.file_path.clone(), path_id: object.path_id,
            },
            source_object: UnityAssetObjectReference {
                file_path: source_path.clone(), path_id: source.target_path_id,
            },
            prefab_instance: UnityAssetObjectReference {
                file_path: instance_path.clone(), path_id: instance.target_path_id,
            },
            class_id: object.class_id,
        });
    }
    mappings.sort_by(|a, b| {
        normalize_asset_path(&a.prefab_instance.file_path)
            .cmp(&normalize_asset_path(&b.prefab_instance.file_path))
            .then_with(|| a.prefab_instance.path_id.cmp(&b.prefab_instance.path_id))
            .then_with(|| normalize_asset_path(&a.source_object.file_path).cmp(&normalize_asset_path(&b.source_object.file_path)))
            .then_with(|| a.source_object.path_id.cmp(&b.source_object.path_id))
    });
    mappings
}

fn build_unity_prefab_instances(
    objects: &[UnityAssetObjectNode],
    dependencies: &[UnityAssetObjectDependency],
) -> Vec<UnityPrefabInstanceNode> {
    const PREFAB_INSTANCE_CLASS_ID: i32 = 1001;
    let mut by_source = BTreeMap::<(String, i64), Vec<&UnityAssetObjectDependency>>::new();
    for edge in dependencies {
        by_source.entry((normalize_asset_path(&edge.source_file), edge.source_path_id))
            .or_default().push(edge);
    }

    let mut result = Vec::new();
    for object in objects.iter().filter(|object| object.class_id == Some(PREFAB_INSTANCE_CLASS_ID)) {
        let key = (normalize_asset_path(&object.file_path), object.path_id);
        let edges = by_source.get(&key).cloned().unwrap_or_default();
        let reference_for = |edge: &UnityAssetObjectDependency| -> Option<UnityAssetObjectReference> {
            if !edge.target_resolved { return None; }
            edge.target_file_path.as_ref().map(|file_path| UnityAssetObjectReference {
                file_path: file_path.clone(), path_id: edge.target_path_id,
            })
        };
        let mut source_prefab = None;
        let mut transform_parent = None;
        let mut targets = BTreeMap::<usize, Option<UnityAssetObjectReference>>::new();
        let mut object_references = BTreeMap::<usize, Option<UnityAssetObjectReference>>::new();
        let mut added_components = Vec::new();
        let mut added_game_objects = Vec::new();
        let mut removed_components = Vec::new();
        let mut removed_game_objects = Vec::new();
        let mut unresolved_references = Vec::new();

        for edge in edges {
            let reference = reference_for(edge);
            match edge.property_path.as_str() {
                "m_SourcePrefab" => {
                    if let Some(value) = reference { source_prefab = Some(value); }
                    else { unresolved_references.push((*edge).clone()); }
                }
                "m_TransformParent" => {
                    if let Some(value) = reference { transform_parent = Some(value); }
                    else if edge.target_path_id != 0 { unresolved_references.push((*edge).clone()); }
                }
                path if path.starts_with("m_Modification.m_Modifications[") && path.ends_with("].target") => {
                    if let Some(index) = prefab_array_index(path, "m_Modification.m_Modifications[", "].target") {
                        if reference.is_none() { unresolved_references.push((*edge).clone()); }
                        targets.insert(index, reference);
                    }
                }
                path if path.starts_with("m_Modification.m_Modifications[") && path.ends_with("].objectReference") => {
                    if let Some(index) = prefab_array_index(path, "m_Modification.m_Modifications[", "].objectReference") {
                        if reference.is_none() && edge.target_path_id != 0 { unresolved_references.push((*edge).clone()); }
                        object_references.insert(index, reference);
                    }
                }
                path if path.starts_with("m_AddedComponents[") && path.ends_with("].addedObject") => {
                    if let Some(value) = reference { added_components.push(value); }
                    else { unresolved_references.push((*edge).clone()); }
                }
                path if path.starts_with("m_AddedGameObjects[") && path.ends_with("].addedObject") => {
                    if let Some(value) = reference { added_game_objects.push(value); }
                    else { unresolved_references.push((*edge).clone()); }
                }
                path if path.starts_with("m_RemovedComponents[") => {
                    if let Some(value) = reference { removed_components.push(value); }
                    else { unresolved_references.push((*edge).clone()); }
                }
                path if path.starts_with("m_RemovedGameObjects[") => {
                    if let Some(value) = reference { removed_game_objects.push(value); }
                    else { unresolved_references.push((*edge).clone()); }
                }
                _ => {}
            }
        }

        let mut modifications = Vec::new();
        for (index, target) in targets {
            let property_prefix = format!("m_Modification.m_Modifications[{index}].");
            let property_path = object.properties.iter().find(|property| property.property_path == format!("{property_prefix}propertyPath"))
                .and_then(|property| match &property.value { UnityScalarValue::String(value) => Some(value.clone()), _ => None });
            let value = object.properties.iter().find(|property| property.property_path == format!("{property_prefix}value"))
                .map(|property| property.value.clone());
            modifications.push(UnityPrefabModification {
                target,
                property_path,
                value,
                object_reference: object_references.remove(&index).flatten(),
            });
        }
        for list in [&mut added_components, &mut added_game_objects, &mut removed_components, &mut removed_game_objects] {
            list.sort(); list.dedup();
        }
        unresolved_references.sort_by(|a, b| a.property_path.cmp(&b.property_path)
            .then_with(|| a.target_path_id.cmp(&b.target_path_id)));
        result.push(UnityPrefabInstanceNode {
            file_path: object.file_path.clone(), path_id: object.path_id,
            source_prefab, transform_parent, modifications, added_components,
            added_game_objects, removed_components, removed_game_objects,
            unresolved_references,
        });
    }
    result.sort_by(|a, b| normalize_asset_path(&a.file_path).cmp(&normalize_asset_path(&b.file_path))
        .then_with(|| a.path_id.cmp(&b.path_id)));
    result
}

pub fn build_unity_asset_graph(inventory: &InventoryReport) -> UnityAssetGraph {
    let mut files = Vec::new();
    let mut objects = Vec::new();
    let mut dependencies = Vec::new();
    let mut object_dependencies = Vec::new();
    let mut property_index = BTreeMap::<(String, i64), Vec<UnityObjectProperty>>::new();
    let mut warnings = Vec::new();
    let mut candidates = inventory.entries.iter()
        .filter(|entry| is_unity_serialized_candidate(&entry.relative_path))
        .collect::<Vec<_>>();
    candidates.sort_by(|a, b| {
        normalize_asset_path(&a.relative_path).cmp(&normalize_asset_path(&b.relative_path))
    });

    if candidates.len() > MAX_UNITY_GRAPH_FILES {
        warnings.push(format!(
            "Unity SerializedFile candidate count {} exceeds the {} file limit; remaining candidates were skipped",
            candidates.len(), MAX_UNITY_GRAPH_FILES
        ));
        candidates.truncate(MAX_UNITY_GRAPH_FILES);
    }

    let mut path_lookup: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in &inventory.entries {
        let normalized = normalize_asset_path(&entry.relative_path);
        let exact = path_lookup.entry(normalized.clone()).or_default();
        if !exact.contains(&entry.relative_path) {
            exact.push(entry.relative_path.clone());
        }
        let basename = normalized.rsplit('/').next().unwrap_or(&normalized);
        if basename != normalized {
            let matches = path_lookup.entry(basename.to_string()).or_default();
            if !matches.contains(&entry.relative_path) {
                matches.push(entry.relative_path.clone());
            }
        }
    }
    for matches in path_lookup.values_mut() {
        matches.sort();
        matches.dedup();
    }
    let guid_lookup = build_unity_guid_lookup(inventory, &path_lookup, &mut warnings);

    for entry in candidates {
        let absolute_path = inventory.root.join(&entry.relative_path);
        let parsed = match reconstruction_formats::read_unity_serialized_objects(&absolute_path) {
            Ok(parsed) => parsed,
            Err(error) => {
                warnings.push(format!("{}: {error}", entry.relative_path));
                continue;
            }
        };

        if objects.len().saturating_add(parsed.objects.len()) > MAX_UNITY_GRAPH_OBJECTS {
            warnings.push(format!(
                "Unity object index reached the {} object limit; remaining files were skipped",
                MAX_UNITY_GRAPH_OBJECTS
            ));
            break;
        }

        files.push(UnityAssetFileNode {
            path: entry.relative_path.clone(),
            unity_version: parsed.unity_version.clone(),
            target_platform: parsed.target_platform,
            object_count: parsed.objects.len(),
            type_count: parsed.types.len(),
            external_reference_count: parsed.external_references.len(),
        });

        match reconstruction_formats::scan_unity_object_references(&absolute_path) {
            Ok(scan) => {
                if !scan.warnings.is_empty() {
                    warnings.push(format!(
                        "{}: {} object payload(s) could not be fully interpreted; first warning: {}",
                        entry.relative_path,
                        scan.warnings.len(),
                        scan.warnings[0]
                    ));
                }
                for object_scan in scan.objects {
                    if !object_scan.properties.is_empty() {
                        property_index.insert(
                            (normalize_asset_path(&entry.relative_path), object_scan.source_path_id),
                            object_scan.properties,
                        );
                    }
                    for reference in object_scan.references {
                        if object_dependencies.len() >= MAX_UNITY_GRAPH_REFERENCES {
                            warnings.push(format!(
                                "Unity object dependency index reached the {} edge limit; remaining references were skipped",
                                MAX_UNITY_GRAPH_REFERENCES
                            ));
                            break;
                        }
                        let target_file_path = if reference.file_id == 0 {
                            Some(entry.relative_path.clone())
                        } else if reference.file_id > 0 {
                            parsed.external_references
                                .get((reference.file_id - 1) as usize)
                                .and_then(|external| resolve_unity_external_target(&external.guid, &external.path, &path_lookup, &guid_lookup))
                        } else {
                            None
                        };
                        object_dependencies.push(UnityAssetObjectDependency {
                            source_file: entry.relative_path.clone(),
                            source_path_id: object_scan.source_path_id,
                            property_path: reference.property_path,
                            target_file_id: reference.file_id,
                            target_file_path,
                            target_path_id: reference.path_id,
                            target_resolved: false,
                        });
                    }
                    if object_dependencies.len() >= MAX_UNITY_GRAPH_REFERENCES {
                        break;
                    }
                }
            }
            Err(error) => warnings.push(format!(
                "{}: object references were not scanned: {error}",
                entry.relative_path
            )),
        }

        for object in parsed.objects {
            let serialized_type = usize::try_from(object.type_index)
                .ok()
                .and_then(|index| parsed.types.get(index));
            objects.push(UnityAssetObjectNode {
                file_path: entry.relative_path.clone(),
                path_id: object.path_id,
                class_id: object.class_id,
                type_index: object.type_index,
                type_name: serialized_type
                    .and_then(|value| value.type_tree_nodes.first())
                    .and_then(|node| node.type_name.clone()),
                script_type_index: serialized_type.map(|value| value.script_type_index),
                script_id: serialized_type.and_then(|value| value.script_id.clone()),
                type_tree_format_version: serialized_type.and_then(|value| value.type_tree_format_version),
                payload_offset: object.data_offset,
                payload_size: object.size,
                properties: property_index.remove(&(normalize_asset_path(&entry.relative_path), object.path_id))
                    .unwrap_or_default(),
            });
        }

        for external in parsed.external_references {
            let resolved_target = resolve_unity_external_target(&external.guid, &external.path, &path_lookup, &guid_lookup);
            dependencies.push(UnityAssetFileDependency {
                source_file: entry.relative_path.clone(),
                target_path: external.path,
                guid: external.guid,
                reference_type: external.reference_type,
                resolved_target,
            });
        }
    }

    let object_index = objects.iter()
        .map(|object| (normalize_asset_path(&object.file_path), object.path_id))
        .collect::<BTreeSet<_>>();
    for dependency in &mut object_dependencies {
        dependency.target_resolved = dependency.target_file_path.as_ref()
            .is_some_and(|path| object_index.contains(&(normalize_asset_path(path), dependency.target_path_id)));
    }

    files.sort_by(|a, b| normalize_asset_path(&a.path).cmp(&normalize_asset_path(&b.path)));
    objects.sort_by(|a, b| {
        normalize_asset_path(&a.file_path)
            .cmp(&normalize_asset_path(&b.file_path))
            .then_with(|| a.path_id.cmp(&b.path_id))
    });
    dependencies.sort_by(|a, b| {
        normalize_asset_path(&a.source_file)
            .cmp(&normalize_asset_path(&b.source_file))
            .then_with(|| normalize_asset_path(&a.target_path).cmp(&normalize_asset_path(&b.target_path)))
    });
    object_dependencies.sort_by(|a, b| {
        normalize_asset_path(&a.source_file)
            .cmp(&normalize_asset_path(&b.source_file))
            .then_with(|| a.source_path_id.cmp(&b.source_path_id))
            .then_with(|| a.property_path.cmp(&b.property_path))
            .then_with(|| a.target_file_path.cmp(&b.target_file_path))
            .then_with(|| a.target_path_id.cmp(&b.target_path_id))
    });
    let scene_roots = build_unity_scene_roots(&objects, &object_dependencies);
    let (mut game_objects, mut hierarchy_warnings) =
        build_unity_game_object_hierarchy(&objects, &object_dependencies);
    hierarchy_warnings.extend(apply_unity_scene_root_attribution(&mut game_objects, &scene_roots));
    hierarchy_warnings.sort();
    let components = build_unity_component_nodes(&objects, &object_dependencies);
    let prefab_instances = build_unity_prefab_instances(&objects, &object_dependencies);
    let prefab_object_mappings = build_unity_prefab_object_mappings(&objects, &object_dependencies);
    let resources = build_unity_resource_nodes(&objects, &object_dependencies);

    warnings.sort();

    UnityAssetGraph {
        files,
        objects,
        dependencies,
        object_dependencies,
        game_objects,
        components,
        scene_roots,
        prefab_instances,
        prefab_object_mappings,
        resources,
        hierarchy_warnings,
        warnings,
    }
}


/// Build the engine-neutral graph for an installation inventory.
///
/// Directory nodes preserve containment, while file nodes retain scanner evidence
/// (kind, signature, size and digest). IDs are deterministic within an installation
/// and deliberately do not encode any engine-specific object identity.
pub fn build_normalized_inventory_model(inventory: &InventoryReport) -> NormalizedGameModel {
    let mut model = NormalizedGameModel::default();
    let mut directories = BTreeSet::<String>::new();
    let mut indexed_paths = BTreeSet::<String>::new();
    let mut entries = inventory.entries.iter().collect::<Vec<_>>();
    entries.sort_by(|left, right| {
        left.relative_path.replace('\\', "/").cmp(&right.relative_path.replace('\\', "/"))
    });

    for entry in entries {
        let path = entry.relative_path.replace('\\', "/");
        let components = path.split('/').collect::<Vec<_>>();
        if components.is_empty() || components.iter().any(|part| part.is_empty() || *part == "." || *part == "..") {
            continue;
        }
        let Ok(source_path) = RelativePath::new(path.clone()) else { continue };
        if !indexed_paths.insert(path.clone()) {
            continue;
        }

        for index in 1..components.len() {
            directories.insert(components[..index].join("/"));
        }

        let kind = match entry.kind {
            FileKind::Script => ModelNodeKind::Script,
            FileKind::Asset | FileKind::Archive | FileKind::Save => ModelNodeKind::Resource,
            FileKind::Executable | FileKind::Configuration | FileKind::Unknown => ModelNodeKind::Other,
        };
        let id = ModelNodeId::new(format!("file:{path}"))
            .expect("non-empty inventory path produces a valid model node id");
        let mut properties = BTreeMap::new();
        properties.insert("file_kind".into(), serde_json::json!(entry.kind));
        properties.insert("signature".into(), serde_json::json!(entry.signature));
        properties.insert("size_bytes".into(), serde_json::json!(entry.size_bytes));
        properties.insert("sha256".into(), serde_json::json!(entry.sha256));

        model.nodes.push(ModelNode {
            id,
            kind,
            name: components.last().map(|name| (*name).to_string()),
            properties,
            provenance: vec![ModelProvenance {
                source_format: format!("{:?}", entry.signature),
                source_path: Some(source_path),
                source_object_id: None,
                decoder: "reconstruction-scanner".into(),
                decoder_version: env!("CARGO_PKG_VERSION").into(),
            }],
        });
    }

    // Every installation has an explicit root node. This keeps top-level files and
    // directories connected instead of leaving them as unrelated graph roots.
    model.nodes.push(ModelNode {
        id: ModelNodeId::new("directory:.").expect("static root id is valid"),
        kind: ModelNodeKind::Other,
        name: None,
        properties: BTreeMap::from([
            ("node_role".into(), serde_json::json!("installation_root")),
        ]),
        provenance: Vec::new(),
    });

    for directory in &directories {
        model.nodes.push(ModelNode {
            id: ModelNodeId::new(format!("directory:{directory}"))
                .expect("non-empty directory path produces a valid model node id"),
            kind: ModelNodeKind::Other,
            name: directory.rsplit('/').next().map(str::to_string),
            properties: BTreeMap::from([("node_role".into(), serde_json::json!("directory"))]),
            provenance: Vec::new(),
        });
    }

    for directory in &directories {
        if !directory.contains('/') {
            model.edges.push(ModelEdge {
                from: ModelNodeId::new("directory:.").unwrap(),
                to: ModelNodeId::new(format!("directory:{directory}")).unwrap(),
                kind: ModelEdgeKind::Contains,
                properties: BTreeMap::new(),
            });
        }
    }

    for directory in &directories {
        let parent = directory.rsplit_once('/').map(|(parent, _)| parent);
        if let Some(parent) = parent {
            model.edges.push(ModelEdge {
                from: ModelNodeId::new(format!("directory:{parent}")).unwrap(),
                to: ModelNodeId::new(format!("directory:{directory}")).unwrap(),
                kind: ModelEdgeKind::Contains,
                properties: BTreeMap::new(),
            });
        }
    }

    for path in &indexed_paths {
        let file_id = ModelNodeId::new(format!("file:{path}")).unwrap();
        let parent_id = path.rsplit_once('/')
            .map(|(parent, _)| format!("directory:{parent}"))
            .unwrap_or_else(|| "directory:.".to_string());
        if parent_id != "directory:." && !directories.contains(
            path.rsplit_once('/').map(|(parent, _)| parent).unwrap_or("")
        ) {
            continue;
        }
        model.edges.push(ModelEdge {
            from: ModelNodeId::new(parent_id).unwrap(),
            to: file_id,
            kind: ModelEdgeKind::Contains,
            properties: BTreeMap::new(),
        });
    }

    model.nodes.sort_by(|left, right| left.id.cmp(&right.id));
    model.edges.sort_by(|left, right| {
        left.from.cmp(&right.from)
            .then_with(|| left.kind.cmp(&right.kind))
            .then_with(|| left.to.cmp(&right.to))
    });
    model
}

/// A format adapter's explicit file-to-file dependency evidence.
/// Paths are relative to the analyzed installation root; this type deliberately
/// contains no engine-specific identifiers or path conventions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDependencyEvidence {
    pub source_path: String,
    pub target_path: String,
    pub relation: ModelEdgeKind,
    /// Adapter-defined evidence label, e.g. "gltf_buffer_uri" or "godot_ext_resource".
    pub evidence: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyResolutionStatus {
    Resolved,
    MissingSource,
    MissingTarget,
    AmbiguousSource,
    AmbiguousTarget,
    UnsupportedRelation,
    InvalidPath,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyResolution {
    pub evidence: FileDependencyEvidence,
    pub status: DependencyResolutionStatus,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyResolutionReport {
    /// Number of evidence records whose source and target resolved uniquely.
    /// This includes records matching an edge that was already present.
    pub resolved: usize,
    pub unresolved: Vec<DependencyResolution>,
}

/// Why an IoStore package import could not be connected to file paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnrealPackagePathStatus {
    MissingSourcePath,
    MissingTargetPath,
    MissingSourceAndTargetPaths,
    AmbiguousSourcePath,
    AmbiguousTargetPath,
    AmbiguousSourceAndTargetPaths,
}

/// Package-ID dependency retained when the package-to-path index lacks an endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnrealUnresolvedPackageDependency {
    pub source_package_id: u64,
    pub target_package_id: u64,
    pub status: UnrealPackagePathStatus,
}

/// Result of translating explicit IoStore package-store imports into file evidence.
/// Unresolved records preserve package IDs; no synthetic paths are introduced.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnrealPackageDependencyExtraction {
    pub file_evidence: Vec<FileDependencyEvidence>,
    pub unresolved: Vec<UnrealUnresolvedPackageDependency>,
}

/// Exact package-to-file mapping recovered from a decoded IoStore directory index.
/// Only UE5 ExportBundleData chunks in the base realm (chunk index zero) are
/// eligible. Optional-segment and non-package chunks are deliberately excluded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnrealIoStorePackagePathIndex {
    pub package_paths: BTreeMap<u64, String>,
    /// A package ID is ambiguous when multiple distinct base package paths claim it.
    pub ambiguous_package_ids: BTreeSet<u64>,
}

/// Build package-ID-to-path mappings from the TOC's decoded directory index.
/// UE5 maps FPackageId to the chunk ID's 64-bit identifier; base package data
/// uses ExportBundleData (chunk type 1) and chunk index zero.
pub fn build_unreal_iostore_package_path_index(
    directory: &IoStoreDirectoryIndex,
) -> UnrealIoStorePackagePathIndex {
    const UE5_EXPORT_BUNDLE_DATA_CHUNK_TYPE: u8 = 1;
    let mut candidates = BTreeMap::<u64, BTreeSet<String>>::new();

    for file in &directory.resolved_files {
        if file.chunk_id.chunk_type != UE5_EXPORT_BUNDLE_DATA_CHUNK_TYPE
            || file.chunk_id.index != 0
        {
            continue;
        }
        candidates.entry(file.chunk_id.id).or_default().insert(file.path.clone());
    }

    let mut result = UnrealIoStorePackagePathIndex::default();
    for (package_id, paths) in candidates {
        if paths.len() == 1 {
            if let Some(path) = paths.into_iter().next() {
                result.package_paths.insert(package_id, path);
            }
        } else {
            result.ambiguous_package_ids.insert(package_id);
        }
    }
    result
}

/// End-to-end IoStore dependency extraction using package paths recovered from
/// the same TOC directory index. Ambiguous IDs remain explicit diagnostics.
pub fn extract_unreal_iostore_dependencies_from_directory_index(
    directory: &IoStoreDirectoryIndex,
    header: &IoStoreContainerHeaderReport,
) -> UnrealIoStoreDependencyExtraction {
    let package_path_index = build_unreal_iostore_package_path_index(directory);
    let mut dependencies =
        extract_unreal_iostore_file_dependency_evidence(header, &package_path_index.package_paths);

    for unresolved in &mut dependencies.unresolved {
        let source_ambiguous = package_path_index.ambiguous_package_ids.contains(&unresolved.source_package_id);
        let target_ambiguous = package_path_index.ambiguous_package_ids.contains(&unresolved.target_package_id);
        unresolved.status = match (source_ambiguous, target_ambiguous) {
            (true, true) => UnrealPackagePathStatus::AmbiguousSourceAndTargetPaths,
            (true, false) => UnrealPackagePathStatus::AmbiguousSourcePath,
            (false, true) => UnrealPackagePathStatus::AmbiguousTargetPath,
            (false, false) => unresolved.status,
        };
    }

    UnrealIoStoreDependencyExtraction { package_path_index, dependencies }
}

/// Combined package path index and dependency evidence for one IoStore container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnrealIoStoreDependencyExtraction {
    pub package_path_index: UnrealIoStorePackagePathIndex,
    pub dependencies: UnrealPackageDependencyExtraction,
}

/// Translate UE5 IoStore package-store imports into common dependency evidence.
/// The caller supplies exact package-ID-to-inventory-path mappings, typically
/// obtained from decoded IoStore directory/package metadata. Base and optional
/// segment packages are both considered as sources and targets.
pub fn extract_unreal_iostore_file_dependency_evidence(
    header: &IoStoreContainerHeaderReport,
    package_paths: &BTreeMap<u64, String>,
) -> UnrealPackageDependencyExtraction {
    let mut result = UnrealPackageDependencyExtraction::default();
    let mut seen = BTreeSet::new();

    for package in header.packages.iter().chain(header.optional_segment_packages.iter()) {
        for &target_package_id in &package.imported_package_ids {
            if !seen.insert((package.package_id, target_package_id)) {
                continue;
            }
            let source_path = package_paths.get(&package.package_id);
            let target_path = package_paths.get(&target_package_id);
            match (source_path, target_path) {
                (Some(source_path), Some(target_path)) => {
                    result.file_evidence.push(FileDependencyEvidence {
                        source_path: source_path.clone(),
                        target_path: target_path.clone(),
                        relation: ModelEdgeKind::DependsOn,
                        evidence: "unreal_iostore_package_import".into(),
                    });
                }
                (None, None) => result.unresolved.push(UnrealUnresolvedPackageDependency {
                    source_package_id: package.package_id,
                    target_package_id,
                    status: UnrealPackagePathStatus::MissingSourceAndTargetPaths,
                }),
                (None, Some(_)) => result.unresolved.push(UnrealUnresolvedPackageDependency {
                    source_package_id: package.package_id,
                    target_package_id,
                    status: UnrealPackagePathStatus::MissingSourcePath,
                }),
                (Some(_), None) => result.unresolved.push(UnrealUnresolvedPackageDependency {
                    source_package_id: package.package_id,
                    target_package_id,
                    status: UnrealPackagePathStatus::MissingTargetPath,
                }),
            }
        }
    }

    result.file_evidence.sort_by(|left, right| {
        left.source_path.cmp(&right.source_path)
            .then_with(|| left.target_path.cmp(&right.target_path))
    });
    result.unresolved.sort_by_key(|item| (item.source_package_id, item.target_package_id));
    result
}

/// Read glTF JSON dependency declarations and translate them into the platform's
/// engine-neutral evidence format. Resolution against an installation inventory
/// remains a separate step so absent resources are diagnosed consistently.
pub fn extract_gltf_file_dependency_evidence(
    source_path: &str,
    json: &[u8],
) -> Result<Vec<FileDependencyEvidence>, GltfInspectionError> {
    let references = inspect_gltf_external_references(source_path, json)?;
    Ok(references.into_iter().map(|reference| FileDependencyEvidence {
        source_path: reference.source_path,
        target_path: reference.target_path,
        relation: match reference.kind {
            GltfDependencyKind::DependsOn => ModelEdgeKind::DependsOn,
            GltfDependencyKind::Uses => ModelEdgeKind::Uses,
        },
        evidence: reference.evidence,
    }).collect())
}

/// Extract explicit Godot .tscn/.tres external resource declarations into the
/// shared engine-neutral dependency evidence model.
pub fn extract_godot_file_dependency_evidence(
    source_path: &str,
    text: &[u8],
) -> Result<Vec<FileDependencyEvidence>, GodotTextInspectionError> {
    let references = inspect_godot_text_resource_references(source_path, text)?;
    Ok(references.into_iter().map(|reference| FileDependencyEvidence {
        source_path: reference.source_path,
        target_path: reference.target_path,
        relation: ModelEdgeKind::DependsOn,
        evidence: reference.evidence,
    }).collect())
}

/// Resolve adapter-provided dependency evidence against the normalized file inventory.
/// Only exact, unique paths become graph edges. Missing, ambiguous, unsafe, or
/// semantically unsupported evidence remains explicit in the report, never guessed.
pub fn resolve_file_dependencies(
    model: &mut NormalizedGameModel,
    evidence: &[FileDependencyEvidence],
) -> DependencyResolutionReport {
    let mut paths = BTreeMap::<String, BTreeSet<ModelNodeId>>::new();
    for node in &model.nodes {
        for provenance in &node.provenance {
            if let Some(path) = provenance.source_path.as_ref() {
                paths.entry(path.as_str().replace('\\', "/"))
                    .or_default().insert(node.id.clone());
            }
        }
    }

    let mut report = DependencyResolutionReport::default();
    let mut existing = model.edges.iter()
        .map(|edge| (edge.from.clone(), edge.kind, edge.to.clone()))
        .collect::<BTreeSet<_>>();

    for item in evidence {
        let source = item.source_path.replace('\\', "/");
        let target = item.target_path.replace('\\', "/");
        if RelativePath::new(source.clone()).is_err() || RelativePath::new(target.clone()).is_err() {
            report.unresolved.push(DependencyResolution {
                evidence: item.clone(),
                status: DependencyResolutionStatus::InvalidPath,
            });
            continue;
        }
        if !matches!(item.relation, ModelEdgeKind::DependsOn | ModelEdgeKind::References | ModelEdgeKind::Uses) {
            report.unresolved.push(DependencyResolution {
                evidence: item.clone(),
                status: DependencyResolutionStatus::UnsupportedRelation,
            });
            continue;
        }
        let source_ids = paths.get(&source);
        let target_ids = paths.get(&target);
        let status = match (source_ids, target_ids) {
            (None, _) => Some(DependencyResolutionStatus::MissingSource),
            (Some(s), _) if s.len() != 1 => Some(DependencyResolutionStatus::AmbiguousSource),
            (_, None) => Some(DependencyResolutionStatus::MissingTarget),
            (_, Some(t)) if t.len() != 1 => Some(DependencyResolutionStatus::AmbiguousTarget),
            _ => None,
        };
        if let Some(status) = status {
            report.unresolved.push(DependencyResolution { evidence: item.clone(), status });
            continue;
        }
        let (Some(source_ids), Some(target_ids)) = (source_ids, target_ids) else { continue };
        let (Some(from), Some(to)) = (source_ids.iter().next(), target_ids.iter().next()) else { continue };
        let from = from.clone();
        let to = to.clone();
        if existing.insert((from.clone(), item.relation, to.clone())) {
            model.edges.push(ModelEdge {
                from,
                to,
                kind: item.relation,
                properties: BTreeMap::from([
                    ("evidence".into(), serde_json::json!(item.evidence)),
                ]),
            });
        }
        report.resolved += 1;
    }

    model.edges.sort_by(|left, right| {
        left.from.cmp(&right.from)
            .then_with(|| left.kind.cmp(&right.kind))
            .then_with(|| left.to.cmp(&right.to))
    });
    report
}

/// Analyze an inventory. Results are ranked heuristics and must be corroborated
/// with engine-specific metadata before claiming exact compatibility.
fn detect_components(entries: &[InventoryEntry]) -> Vec<EngineComponentMatch> {
    let mut candidates = BTreeMap::<(EngineFamily, EngineComponentKind), Candidate>::new();
    let mut seen = BTreeSet::new();

    for entry in entries {
        let path = lower(&entry.relative_path);
        if !seen.insert(path.clone()) {
            continue;
        }
        let name = path.rsplit('/').next().unwrap_or(&path);
        let mut add = |family, component, reason: &str, weight| {
            candidates.entry((family, component)).or_default()
                .add(&entry.relative_path, reason, weight);
        };

        // Rockstar RPF7 archives are recognized by their binary signature, not extension alone.
        if matches!(entry.signature, FileSignature::RageRpf2 | FileSignature::RageRpf3 | FileSignature::RageRpf7) {
            add(EngineFamily::Rage, EngineComponentKind::RageRpfArchive,
                "Rockstar RPF archive signature", 85);
        }

        if entry.signature == FileSignature::Gta4ImgV3 {
            add(EngineFamily::Rage, EngineComponentKind::RageImgArchive,
                "GTA IV IMG V3 archive signature", 90);
        }

        // These are presence fingerprints only. A binary may ship optional or
        // unused runtimes, so no component is described as active or loaded.
        if name == "gameassembly.dll" || name == "gameassembly.so" {
            add(EngineFamily::Unity, EngineComponentKind::UnityIl2Cpp,
                "Unity IL2CPP native GameAssembly", 80);
        }
        if path.contains("/il2cpp_data/") && name == "global-metadata.dat" {
            add(EngineFamily::Unity, EngineComponentKind::UnityIl2Cpp,
                "Unity IL2CPP metadata registry", 85);
        }
        if path.contains("/mono/bleedingedge/")
            || path.ends_with("/managed/unityengine.coremodule.dll")
        {
            add(EngineFamily::Unity, EngineComponentKind::UnityMono,
                "Unity Mono runtime/managed engine assembly", 75);
        }
        if matches!(name.rsplit('.').next(), Some("utoc" | "ucas")) {
            add(EngineFamily::Unreal, EngineComponentKind::UnrealIoStore,
                "Unreal IoStore container pair/member", 55);
        }
        if path.contains("/content/paks/") && name.ends_with(".pak") {
            add(EngineFamily::Unreal, EngineComponentKind::UnrealPak,
                "Unreal PAK package in Content/Paks", 70);
        }
        if name.ends_with(".gd") || name.ends_with(".gdc") {
            add(EngineFamily::Godot, EngineComponentKind::GodotGdScript,
                "Godot script source/compiled-script candidate", 35);
        }
        if name.ends_with(".gdextension") {
            add(EngineFamily::Godot, EngineComponentKind::GodotGdExtension,
                "Godot native extension descriptor", 80);
        }
        if name.ends_with(".vpk") {
            add(EngineFamily::Source, EngineComponentKind::SourceVpk,
                "Valve VPK package", 45);
        }
        if name == "crysystem.dll" || name == "crysystem.so" {
            add(EngineFamily::CryEngine, EngineComponentKind::CryEngineRuntime,
                "CryEngine system runtime", 85);
        }
        if name == "data.win" {
            add(EngineFamily::GameMaker, EngineComponentKind::GameMakerData,
                "GameMaker data.win package", 85);
        }
        if path.ends_with("/www/js/rpg_core.js") {
            add(EngineFamily::RpgMaker, EngineComponentKind::RpgMakerRuntime,
                "RPG Maker JavaScript runtime", 80);
        }
        if name.ends_with(".pk4") {
            add(EngineFamily::IdTech, EngineComponentKind::IdTechPak,
                "id Tech PK4 package candidate", 55);
        }
    }

    let mut result = candidates.into_iter().filter_map(|((family, component), candidate)| {
        candidate.finish_component(family, component)
    }).collect::<Vec<_>>();
    result.sort_by(|a, b| {
        a.family.cmp(&b.family)
            .then_with(|| a.component.cmp(&b.component))
    });
    result
}

/// Analyze an inventory. Results are ranked heuristics and must be corroborated
/// with engine-specific metadata before claiming exact compatibility.
pub fn analyze_inventory(inventory: &InventoryReport) -> AnalysisReport {
    let engines = detect(&inventory.entries);
    let components = detect_components(&inventory.entries);
    let normalized_model = build_normalized_inventory_model(inventory);
    let mut limitations = if engines.is_empty() {
        vec![
            "No known engine marker was found; the game may use a proprietary or unsupported engine."
                .to_string(),
            "No game files were executed and no binary content was reverse engineered.".to_string(),
        ]
    } else {
        vec![
            "Engine identification is heuristic and does not establish game compatibility."
                .to_string(),
            "Engine version is not inferred unless validated version metadata is added."
                .to_string(),
        ]
    };
    if !components.is_empty() {
        limitations.push(
            "Engine components describe files present in the installation; they do not prove that the component is loaded or used at runtime.".into()
        );
    }
    AnalysisReport {
        files_analyzed: inventory.entries.len(),
        engines,
        components,
        unreal_descriptors: Vec::new(),
        limitations,
        normalized_model,
    }
}



const MAX_UNREAL_DESCRIPTOR_BYTES: u64 = 8 * 1024 * 1024;

fn json_string(value: &serde_json::Value, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(str::to_owned)
}

fn parse_unreal_descriptor_bytes(path: &str, bytes: &[u8]) -> Result<UnrealDescriptorReport, String> {
    if bytes.len() > MAX_UNREAL_DESCRIPTOR_BYTES as usize {
        return Err("descriptor exceeds the 8 MiB parsing limit".into());
    }
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| format!("invalid JSON descriptor: {error}"))?;
    let kind = match Path::new(path).extension().and_then(|value| value.to_str()) {
        Some(extension) if extension.eq_ignore_ascii_case("uproject") => UnrealDescriptorKind::Project,
        Some(extension) if extension.eq_ignore_ascii_case("uplugin") => UnrealDescriptorKind::Plugin,
        _ => return Err("unsupported Unreal descriptor extension".into()),
    };
    let mut warnings = Vec::new();
    let mut modules = Vec::new();
    if let Some(items) = value.get("Modules").and_then(serde_json::Value::as_array) {
        for (index, item) in items.iter().enumerate() {
            let Some(name) = json_string(item, "Name").filter(|name| !name.trim().is_empty()) else {
                warnings.push(format!("Modules[{index}] has no valid Name and was skipped"));
                continue;
            };
            modules.push(UnrealModuleDescriptor {
                name,
                module_type: json_string(item, "Type"),
                loading_phase: json_string(item, "LoadingPhase"),
            });
        }
    } else if value.get("Modules").is_some() {
        warnings.push("Modules is not an array".into());
    }

    let mut plugins = Vec::new();
    if let Some(items) = value.get("Plugins").and_then(serde_json::Value::as_array) {
        for (index, item) in items.iter().enumerate() {
            let Some(name) = json_string(item, "Name").filter(|name| !name.trim().is_empty()) else {
                warnings.push(format!("Plugins[{index}] has no valid Name and was skipped"));
                continue;
            };
            let enabled = item.get("Enabled").and_then(serde_json::Value::as_bool);
            plugins.push(UnrealPluginDescriptor { name, enabled });
        }
    } else if value.get("Plugins").is_some() {
        warnings.push("Plugins is not an array".into());
    }

    let target_platforms = value.get("TargetPlatforms")
        .and_then(serde_json::Value::as_array)
        .map(|items| items.iter().filter_map(serde_json::Value::as_str)
            .map(str::to_owned).collect())
        .unwrap_or_default();

    Ok(UnrealDescriptorReport {
        path: path.to_owned(),
        kind,
        file_version: value.get("FileVersion").and_then(serde_json::Value::as_u64)
            .and_then(|version| u32::try_from(version).ok()),
        engine_association: json_string(&value, "EngineAssociation"),
        friendly_name: json_string(&value, "FriendlyName"),
        category: json_string(&value, "Category"),
        modules,
        plugins,
        target_platforms,
        warnings,
    })
}

fn inspect_unreal_descriptor(path: &Path, relative_path: &str) -> Option<UnrealDescriptorReport> {
    let metadata = fs::metadata(path).ok()?;
    if metadata.len() > MAX_UNREAL_DESCRIPTOR_BYTES {
        return Some(UnrealDescriptorReport {
            path: relative_path.to_owned(),
            kind: if lower(relative_path).ends_with(".uproject") {
                UnrealDescriptorKind::Project
            } else {
                UnrealDescriptorKind::Plugin
            },
            file_version: None,
            engine_association: None,
            friendly_name: None,
            category: None,
            modules: Vec::new(),
            plugins: Vec::new(),
            target_platforms: Vec::new(),
            warnings: vec!["descriptor exceeds the 8 MiB parsing limit".into()],
        });
    }
    let bytes = fs::read(path).ok()?;
    Some(parse_unreal_descriptor_bytes(relative_path, &bytes).unwrap_or_else(|warning| {
        UnrealDescriptorReport {
            path: relative_path.to_owned(),
            kind: if lower(relative_path).ends_with(".uproject") {
                UnrealDescriptorKind::Project
            } else {
                UnrealDescriptorKind::Plugin
            },
            file_version: None,
            engine_association: None,
            friendly_name: None,
            category: None,
            modules: Vec::new(),
            plugins: Vec::new(),
            target_platforms: Vec::new(),
            warnings: vec![warning],
        }
    }))
}

fn parse_unreal_build_version(path: &Path) -> Option<String> {
    let source = fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&source).ok()?;
    let major = value.get("MajorVersion")?.as_u64()?;
    let minor = value.get("MinorVersion")?.as_u64()?;
    let patch = value.get("PatchVersion")?.as_u64()?;
    Some(format!("{major}.{minor}.{patch}"))
}

/// Analyze an installation and enrich engine candidates with versions read from
/// validated Unreal Build.version, UnityFS, or Godot PCK metadata. Conflicts stay unresolved.
pub fn analyze_installation(inventory: &InventoryReport) -> AnalysisReport {
    let mut report = analyze_inventory(inventory);
    let mut versions: BTreeMap<EngineFamily, BTreeMap<String, String>> = BTreeMap::new();

    for entry in &inventory.entries {
        let normalized = lower(&entry.relative_path);
        if normalized.ends_with(".uproject") || normalized.ends_with(".uplugin") {
            if let Some(descriptor) = inspect_unreal_descriptor(
                &inventory.root.join(&entry.relative_path),
                &entry.relative_path,
            ) {
                report.unreal_descriptors.push(descriptor);
            }
        }
    }
    report.unreal_descriptors.sort_by(|left, right| left.path.cmp(&right.path));

    for entry in &inventory.entries {
        let path = inventory.root.join(&entry.relative_path);
        if lower(&entry.relative_path).ends_with("engine/build/build.version") {
            if let Some(version) = parse_unreal_build_version(&path) {
                versions.entry(EngineFamily::Unreal).or_default()
                    .entry(version).or_insert_with(|| entry.relative_path.clone());
            }
        }

        let family = match entry.signature {
            FileSignature::UnityFs => EngineFamily::Unity,
            FileSignature::GodotPck => EngineFamily::Godot,
            _ => continue,
        };
        let Ok(inspection) = inspect_container(&path) else { continue };
        let version = match inspection {
            FormatInspection::UnityFs(header) => {
                if family != EngineFamily::Unity { continue; }
                header.engine_version
            }
            FormatInspection::GodotPck(header) => {
                if family != EngineFamily::Godot { continue; }
                header.engine_version
            }
        };
        versions.entry(family).or_default()
            .entry(version).or_insert_with(|| entry.relative_path.clone());
    }

    for engine in &mut report.engines {
        let Some(candidates) = versions.get(&engine.family) else { continue };
        if candidates.len() == 1 {
            if let Some((version, path)) = candidates.iter().next() {
                engine.version = Some(version.clone());
                engine.evidence.push(EngineEvidence {
                    path: path.clone(),
                    reason: format!("validated container header reports engine version {version}"),
                    weight: 20,
                });
            }
        } else if candidates.len() > 1 {
            report.limitations.push(format!(
                "Conflicting {:?} engine versions were found in container metadata; exact version left unresolved: {}",
                engine.family,
                candidates.keys().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
    }

    report.limitations.retain(|limitation| {
        limitation != "Engine version is not inferred unless validated version metadata is added."
    });
    report.limitations.push(
        "Exact engine versions are populated from Unreal Build.version, UnityFS, and Godot PCK metadata; other engine families may remain version-unknown.".into()
    );
    if !report.unreal_descriptors.is_empty() {
        report.limitations.push(
            "Unreal project/plugin descriptors expose declared modules and plugin settings; they do not prove that modules are built, loaded, or active.".into()
        );
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use reconstruction_scanner::{FileKind, InventoryEntry};

    #[test]
    fn parses_unreal_project_modules_plugins_and_targets() {
        let json = br#"{
            "FileVersion": 3,
            "EngineAssociation": "5.4",
            "Category": "Games",
            "Description": "Sample project",
            "Modules": [
                {"Name": "GameRuntime", "Type": "Runtime", "LoadingPhase": "Default"},
                {"Name": "EditorTools", "Type": "Editor", "LoadingPhase": "PostEngineInit"}
            ],
            "Plugins": [
                {"Name": "EnhancedInput", "Enabled": true},
                {"Name": "UnusedPlugin", "Enabled": false}
            ],
            "TargetPlatforms": ["Windows", "Linux"]
        }"#;
        let parsed = parse_unreal_descriptor_bytes("Sample.uproject", json).unwrap();
        assert_eq!(parsed.kind, UnrealDescriptorKind::Project);
        assert_eq!(parsed.file_version, Some(3));
        assert_eq!(parsed.engine_association.as_deref(), Some("5.4"));
        assert_eq!(parsed.modules.len(), 2);
        assert_eq!(parsed.modules[0].module_type.as_deref(), Some("Runtime"));
        assert_eq!(parsed.plugins[0].enabled, Some(true));
        assert_eq!(parsed.target_platforms, vec!["Windows", "Linux"]);
        assert!(parsed.warnings.is_empty());
    }

    #[test]
    fn parses_unreal_plugin_descriptor_and_reports_malformed_entries() {
        let json = br#"{
            "FileVersion": 3,
            "FriendlyName": "Sample Plugin",
            "Modules": [{"Name": "SampleRuntime", "Type": "Runtime"}, {"Type": "Editor"}]
        }"#;
        let parsed = parse_unreal_descriptor_bytes("Sample.uplugin", json).unwrap();
        assert_eq!(parsed.kind, UnrealDescriptorKind::Plugin);
        assert_eq!(parsed.friendly_name.as_deref(), Some("Sample Plugin"));
        assert_eq!(parsed.modules.len(), 1);
        assert_eq!(parsed.warnings.len(), 1);
    }

    #[test]
    fn rejects_oversized_unreal_descriptor_before_json_parsing() {
        let bytes = vec![b' '; MAX_UNREAL_DESCRIPTOR_BYTES as usize + 1];
        let error = parse_unreal_descriptor_bytes("Sample.uproject", &bytes).unwrap_err();
        assert!(error.contains("8 MiB"));
    }

    #[test]
    fn assigns_cross_file_scene_descendants_from_scene_roots() {
        let mut objects = vec![
            UnityGameObjectHierarchyNode {
                file_path: "sharedassets0.assets".into(),
                path_id: 10,
                transform: None,
                components: Vec::new(),
                parent: None,
                children: vec![UnityAssetObjectReference {
                    file_path: "level0".into(),
                    path_id: 20,
                }],
                name: Some("Root".into()),
                layer: None,
                tag: None,
                active: None,
                scene_file: None,
                local_position: None,
                local_rotation: None,
                local_scale: None,
            },
            UnityGameObjectHierarchyNode {
                file_path: "level0".into(),
                path_id: 20,
                transform: None,
                components: Vec::new(),
                parent: Some(UnityAssetObjectReference {
                    file_path: "sharedassets0.assets".into(),
                    path_id: 10,
                }),
                children: Vec::new(),
                name: Some("Child".into()),
                layer: None,
                tag: None,
                active: None,
                scene_file: Some("level0".into()),
                local_position: None,
                local_rotation: None,
                local_scale: None,
            },
        ];
        let roots = vec![UnitySceneRootNode {
            scene_file: "level0".into(),
            scene_roots_path_id: 99,
            root_transforms: Vec::new(),
            root_game_objects: vec![UnityAssetObjectReference {
                file_path: "sharedassets0.assets".into(),
                path_id: 10,
            }],
            unresolved_roots: Vec::new(),
        }];

        let warnings = apply_unity_scene_root_attribution(&mut objects, &roots);
        assert!(warnings.is_empty());
        assert_eq!(objects[0].scene_file.as_deref(), Some("level0"));
        assert_eq!(objects[1].scene_file.as_deref(), Some("level0"));
    }

    #[test]
    fn leaves_scene_ownership_unassigned_when_roots_conflict() {
        let mut objects = vec![UnityGameObjectHierarchyNode {
            file_path: "sharedassets0.assets".into(),
            path_id: 10,
            transform: None,
            components: Vec::new(),
            parent: None,
            children: Vec::new(),
            name: Some("Shared".into()),
            layer: None,
            tag: None,
            active: None,
            scene_file: None,
            local_position: None,
            local_rotation: None,
            local_scale: None,
        }];
        let roots = ["level0", "level1"].into_iter().map(|scene_file| UnitySceneRootNode {
            scene_file: scene_file.into(),
            scene_roots_path_id: 99,
            root_transforms: Vec::new(),
            root_game_objects: vec![UnityAssetObjectReference {
                file_path: "sharedassets0.assets".into(),
                path_id: 10,
            }],
            unresolved_roots: Vec::new(),
        }).collect::<Vec<_>>();

        let warnings = apply_unity_scene_root_attribution(&mut objects, &roots);
        assert_eq!(warnings.len(), 1);
        assert!(objects[0].scene_file.is_none());
        assert!(warnings[0].contains("ambiguous"));
    }

    fn entry(path: &str, kind: FileKind) -> InventoryEntry {
        InventoryEntry {
            relative_path: path.to_string(),
            size_bytes: 1,
            sha256: "0".repeat(64),
            kind,
            signature: FileSignature::Unknown,
        }
    }

    fn inventory(entries: Vec<InventoryEntry>) -> InventoryReport {
        InventoryReport {
            root: ".".into(),
            files_scanned: entries.len(),
            total_bytes: entries.len() as u64,
            entries,
            warnings: Vec::new(),
        }
    }


    #[test]
    fn unity_external_resolution_prefers_unique_meta_guid_and_rejects_duplicate_guids() {
        let paths = BTreeMap::from([
            ("assets/material.mat".to_string(), vec!["Assets/Material.mat".to_string()]),
            ("assets/other.mat".to_string(), vec!["Assets/Other.mat".to_string()]),
        ]);
        let unique = BTreeMap::from([(
            "0123456789abcdef0123456789abcdef".to_string(),
            BTreeSet::from(["Assets/Material.mat".to_string()]),
        )]);
        assert_eq!(
            resolve_unity_external_target(
                "0123456789ABCDEF0123456789ABCDEF",
                "Assets/Other.mat",
                &paths,
                &unique,
            ),
            Some("Assets/Material.mat".into()),
        );

        let duplicate = BTreeMap::from([(
            "0123456789abcdef0123456789abcdef".to_string(),
            BTreeSet::from([
                "Assets/Material.mat".to_string(),
                "Assets/Other.mat".to_string(),
            ]),
        )]);
        assert_eq!(
            resolve_unity_external_target(
                "0123456789abcdef0123456789abcdef",
                "Assets/Material.mat",
                &paths,
                &duplicate,
            ),
            None,
        );
        assert_eq!(
            resolve_unity_external_target("ffffffffffffffffffffffffffffffff", "Assets/Material.mat", &paths, &unique),
            Some("Assets/Material.mat".into()),
        );
    }

    #[test]
    fn unreal_iostore_package_imports_become_shared_file_evidence_without_guessing_paths() {
        let header = IoStoreContainerHeaderReport {
            version: 5,
            container_id: 7,
            package_count: 2,
            packages: vec![
                reconstruction_formats::IoStorePackageStoreEntry {
                    package_id: 10,
                    imported_package_ids: vec![20, 20, 30],
                    shader_map_hashes: Vec::new(),
                },
                reconstruction_formats::IoStorePackageStoreEntry {
                    package_id: 20,
                    imported_package_ids: vec![10],
                    shader_map_hashes: Vec::new(),
                },
            ],
            optional_segment_package_count: 1,
            optional_segment_packages: vec![
                reconstruction_formats::IoStorePackageStoreEntry {
                    package_id: 30,
                    imported_package_ids: vec![20],
                    shader_map_hashes: Vec::new(),
                },
            ],
            redirect_names: Vec::new(),
            localized_packages: Vec::new(),
            package_redirects: Vec::new(),
            soft_package_references_present: false,
            soft_package_ids: Vec::new(),
            soft_package_indices: Vec::new(),
            trailing_bytes: 0,
            warnings: Vec::new(),
        };
        let directory = IoStoreDirectoryIndex {
            mount_point: "Content".into(),
            directories: Vec::new(),
            files: Vec::new(),
            string_table: Vec::new(),
            resolved_files: vec![
                reconstruction_formats::IoStoreIndexedFile {
                    path: "Content/A.uasset".into(),
                    chunk_index: 0,
                    chunk_id: IoStoreChunkId { id: 10, index: 0, chunk_type: 1 },
                },
                reconstruction_formats::IoStoreIndexedFile {
                    path: "Content/B.uasset".into(),
                    chunk_index: 1,
                    chunk_id: IoStoreChunkId { id: 20, index: 0, chunk_type: 1 },
                },
            ],
        };

        let extracted =
            extract_unreal_iostore_dependencies_from_directory_index(&directory, &header).dependencies;
        assert_eq!(extracted.file_evidence.len(), 2);
        assert_eq!(extracted.file_evidence[0].source_path, "Content/A.uasset");
        assert_eq!(extracted.file_evidence[0].target_path, "Content/B.uasset");
        assert_eq!(extracted.file_evidence[0].relation, ModelEdgeKind::DependsOn);
        assert_eq!(extracted.file_evidence[0].evidence, "unreal_iostore_package_import");
        assert_eq!(extracted.unresolved.len(), 2);
        assert_eq!(
            extracted.unresolved[0],
            UnrealUnresolvedPackageDependency {
                source_package_id: 10,
                target_package_id: 30,
                status: UnrealPackagePathStatus::MissingTargetPath,
            },
        );
        assert_eq!(
            extracted.unresolved[1],
            UnrealUnresolvedPackageDependency {
                source_package_id: 30,
                target_package_id: 20,
                status: UnrealPackagePathStatus::MissingSourcePath,
            },
        );

        let mut model = build_normalized_inventory_model(&inventory(vec![
            entry("Content/A.uasset", FileKind::Asset),
            entry("Content/B.uasset", FileKind::Asset),
        ]));
        let resolution = resolve_file_dependencies(&mut model, &extracted.file_evidence);
        assert_eq!(resolution.resolved, 2);
        assert!(resolution.unresolved.is_empty());
        assert_eq!(model.edges.iter().filter(|edge| edge.kind == ModelEdgeKind::DependsOn).count(), 2);

        let mut ambiguous_directory = directory.clone();
        ambiguous_directory.resolved_files.push(reconstruction_formats::IoStoreIndexedFile {
            path: "Content/A_duplicate.uasset".into(),
            chunk_index: 2,
            chunk_id: IoStoreChunkId { id: 10, index: 0, chunk_type: 1 },
        });
        let ambiguous =
            extract_unreal_iostore_dependencies_from_directory_index(&ambiguous_directory, &header);
        assert!(ambiguous.dependencies.file_evidence.is_empty());
        assert!(ambiguous.dependencies.unresolved.iter().any(|item| {
            item.source_package_id == 10
                && item.status == UnrealPackagePathStatus::AmbiguousSourcePath
        }));
    }

    #[test]
    fn unreal_iostore_directory_index_maps_only_unique_base_package_chunks() {
        let directory = IoStoreDirectoryIndex {
            mount_point: "Demo/Content".into(),
            directories: Vec::new(),
            files: Vec::new(),
            string_table: Vec::new(),
            resolved_files: vec![
                reconstruction_formats::IoStoreIndexedFile {
                    path: "Demo/Content/A.uasset".into(),
                    chunk_index: 0,
                    chunk_id: IoStoreChunkId { id: 10, index: 0, chunk_type: 1 },
                },
                reconstruction_formats::IoStoreIndexedFile {
                    path: "Demo/Content/B.uasset".into(),
                    chunk_index: 1,
                    chunk_id: IoStoreChunkId { id: 20, index: 0, chunk_type: 1 },
                },
                reconstruction_formats::IoStoreIndexedFile {
                    path: "Demo/Content/B_optional.uasset".into(),
                    chunk_index: 2,
                    chunk_id: IoStoreChunkId { id: 20, index: 1, chunk_type: 1 },
                },
                reconstruction_formats::IoStoreIndexedFile {
                    path: "Demo/Content/not-a-package.bin".into(),
                    chunk_index: 3,
                    chunk_id: IoStoreChunkId { id: 30, index: 0, chunk_type: 7 },
                },
                reconstruction_formats::IoStoreIndexedFile {
                    path: "Demo/Content/C1.uasset".into(),
                    chunk_index: 4,
                    chunk_id: IoStoreChunkId { id: 40, index: 0, chunk_type: 1 },
                },
                reconstruction_formats::IoStoreIndexedFile {
                    path: "Demo/Content/C2.uasset".into(),
                    chunk_index: 5,
                    chunk_id: IoStoreChunkId { id: 40, index: 0, chunk_type: 1 },
                },
            ],
        };

        let index = build_unreal_iostore_package_path_index(&directory);
        assert_eq!(
            index.package_paths,
            BTreeMap::from([
                (10, "Demo/Content/A.uasset".into()),
                (20, "Demo/Content/B.uasset".into()),
            ]),
        );
        assert_eq!(index.ambiguous_package_ids, BTreeSet::from([40]));
    }

    #[test]
    fn normalized_inventory_model_is_engine_neutral_and_preserves_directory_containment() {
        let report = inventory(vec![
            entry("Content/Scenes/level.scene", FileKind::Asset),
            entry("Content/Scripts/player.lua", FileKind::Script),
            entry("bin/game.exe", FileKind::Executable),
        ]);
        let model = build_normalized_inventory_model(&report);

        assert_eq!(model.nodes.len(), 8);
        assert!(model.validate().is_valid());
        assert!(model.nodes.iter().any(|node| {
            node.id.as_str() == "file:Content/Scripts/player.lua"
                && node.kind == ModelNodeKind::Script
                && node.provenance[0].decoder == "reconstruction-scanner"
        }));
        assert!(model.edges.iter().any(|edge| {
            edge.from.as_str() == "directory:Content"
                && edge.to.as_str() == "directory:Content/Scenes"
                && edge.kind == ModelEdgeKind::Contains
        }));
        assert!(model.edges.iter().any(|edge| {
            edge.from.as_str() == "directory:bin"
                && edge.to.as_str() == "file:bin/game.exe"
        }));
        assert!(model.edges.iter().any(|edge| {
            edge.from.as_str() == "directory:."
                && edge.to.as_str() == "directory:Content"
                && edge.kind == ModelEdgeKind::Contains
        }));
    }

    #[test]
    fn normalized_inventory_model_connects_top_level_files_to_installation_root() {
        let report = inventory(vec![
            entry("game.exe", FileKind::Executable),
            entry("readme.txt", FileKind::Unknown),
        ]);
        let model = build_normalized_inventory_model(&report);

        assert_eq!(model.nodes.len(), 3);
        assert_eq!(model.edges.len(), 2);
        assert!(model.edges.iter().all(|edge| {
            edge.from.as_str() == "directory:."
                && edge.kind == ModelEdgeKind::Contains
        }));
        assert!(model.validate().is_valid());
    }

    #[test]
    fn gltf_adapter_evidence_flows_into_the_universal_dependency_graph() {
        let report = inventory(vec![
            entry("Scenes/main.gltf", FileKind::Asset),
            entry("geometry/mesh.bin", FileKind::Asset),
            entry("textures/albedo.png", FileKind::Asset),
        ]);
        let mut model = build_normalized_inventory_model(&report);
        let evidence = extract_gltf_file_dependency_evidence(
            "Scenes/main.gltf",
            br#"{"buffers":[{"uri":"../geometry/mesh.bin"}],"images":[{"uri":"../textures/albedo.png"}]}"#,
        ).unwrap();
        let resolution = resolve_file_dependencies(&mut model, &evidence);

        assert_eq!(resolution.resolved, 2);
        assert!(resolution.unresolved.is_empty());
        assert!(model.edges.iter().any(|edge| {
            edge.from.as_str() == "file:Scenes/main.gltf"
                && edge.to.as_str() == "file:geometry/mesh.bin"
                && edge.kind == ModelEdgeKind::DependsOn
        }));
        assert!(model.edges.iter().any(|edge| {
            edge.from.as_str() == "file:Scenes/main.gltf"
                && edge.to.as_str() == "file:textures/albedo.png"
                && edge.kind == ModelEdgeKind::Uses
        }));
    }

    #[test]
    fn godot_adapter_evidence_flows_into_the_universal_dependency_graph() {
        let report = inventory(vec![
            entry("Scenes/level.tscn", FileKind::Asset),
            entry("Actors/player.tscn", FileKind::Asset),
            entry("Textures/albedo.png", FileKind::Asset),
        ]);
        let mut model = build_normalized_inventory_model(&report);
        let evidence = extract_godot_file_dependency_evidence(
            "Scenes/level.tscn",
            br#"[ext_resource type="PackedScene" path="res://Actors/player.tscn" id="1"]
[ext_resource type="Texture2D" path="res://Textures/albedo.png" id="2"]"#,
        ).unwrap();
        let resolution = resolve_file_dependencies(&mut model, &evidence);

        assert_eq!(resolution.resolved, 2);
        assert!(resolution.unresolved.is_empty());
        assert_eq!(model.edges.iter().filter(|edge| {
            edge.from.as_str() == "file:Scenes/level.tscn"
                && edge.kind == ModelEdgeKind::DependsOn
        }).count(), 2);
    }

    #[test]
    fn resolves_only_exact_unique_file_dependency_evidence() {
        let report = inventory(vec![
            entry("scenes/main.gltf", FileKind::Asset),
            entry("meshes/hero.bin", FileKind::Asset),
            entry("textures/albedo.png", FileKind::Asset),
        ]);
        let mut model = build_normalized_inventory_model(&report);
        let resolution = resolve_file_dependencies(&mut model, &[
            FileDependencyEvidence {
                source_path: "scenes/main.gltf".into(),
                target_path: "meshes/hero.bin".into(),
                relation: ModelEdgeKind::DependsOn,
                evidence: "gltf_buffer_uri".into(),
            },
            FileDependencyEvidence {
                source_path: "scenes/main.gltf".into(),
                target_path: "missing.bin".into(),
                relation: ModelEdgeKind::References,
                evidence: "missing_reference".into(),
            },
            FileDependencyEvidence {
                source_path: "../outside.gltf".into(),
                target_path: "textures/albedo.png".into(),
                relation: ModelEdgeKind::Uses,
                evidence: "unsafe_path".into(),
            },
        ]);

        assert_eq!(resolution.resolved, 1);
        assert_eq!(resolution.unresolved.len(), 2);
        assert_eq!(resolution.unresolved[0].status, DependencyResolutionStatus::MissingTarget);
        assert_eq!(resolution.unresolved[1].status, DependencyResolutionStatus::InvalidPath);
        assert!(model.edges.iter().any(|edge| {
            edge.from.as_str() == "file:scenes/main.gltf"
                && edge.to.as_str() == "file:meshes/hero.bin"
                && edge.kind == ModelEdgeKind::DependsOn
                && edge.properties["evidence"] == "gltf_buffer_uri"
        }));
        assert!(model.validate().is_valid());
    }

    #[test]
    fn dependency_resolution_deduplicates_same_identity_and_rejects_hierarchy_edges() {
        let mut model = build_normalized_inventory_model(&inventory(vec![
            entry("a.asset", FileKind::Asset),
            entry("b.asset", FileKind::Asset),
        ]));
        let duplicate = model.nodes.iter().find(|node| node.id.as_str() == "file:a.asset").unwrap().clone();
        model.nodes.push(duplicate);
        let report = resolve_file_dependencies(&mut model, &[
            FileDependencyEvidence {
                source_path: "a.asset".into(),
                target_path: "b.asset".into(),
                relation: ModelEdgeKind::References,
                evidence: "duplicate_identity".into(),
            },
            FileDependencyEvidence {
                source_path: "a.asset".into(),
                target_path: "b.asset".into(),
                relation: ModelEdgeKind::ParentOf,
                evidence: "not_a_dependency".into(),
            },
        ]);
        assert_eq!(report.resolved, 1);
        assert_eq!(report.unresolved.len(), 1);
        assert_eq!(report.unresolved[0].status, DependencyResolutionStatus::UnsupportedRelation);
    }

    #[test]
    fn analysis_report_exposes_normalized_model_for_unknown_engine_inventory() {
        let report = analyze_inventory(&inventory(vec![
            entry("assets/custom.bundle", FileKind::Archive),
            entry("scripts/start.lua", FileKind::Script),
        ]));

        assert!(report.engines.is_empty());
        assert_eq!(report.normalized_model.nodes.len(), 5);
        assert!(report.normalized_model.validate().is_valid());
    }

    #[test]
    fn normalized_inventory_model_skips_unsafe_relative_paths() {
        let report = inventory(vec![
            entry("../outside.bin", FileKind::Asset),
            entry("safe/file.bin", FileKind::Asset),
        ]);
        let model = build_normalized_inventory_model(&report);

        assert_eq!(model.nodes.len(), 3);
        assert!(model.nodes.iter().all(|node| !node.id.as_str().contains("outside")));
        assert!(model.validate().is_valid());
    }

    #[test]
    fn recognizes_gta_iv_and_rockstar_rpf_as_rage_engine_evidence() {
        let report = analyze_inventory(&inventory(vec![
            entry("GTAIV.exe", FileKind::Executable),
            entry("common.rpf", FileKind::Archive),
            InventoryEntry {
                relative_path: "pc/models/world.rpf".into(),
                size_bytes: 4096,
                sha256: "1".repeat(64),
                kind: FileKind::Archive,
                signature: FileSignature::RageRpf3,
            },
            InventoryEntry {
                relative_path: "pc/models/cdimages/vehicles.img".into(),
                size_bytes: 8192,
                sha256: "2".repeat(64),
                kind: FileKind::Archive,
                signature: FileSignature::Gta4ImgV3,
            },
        ]));

        assert_eq!(report.engines.len(), 1);
        assert_eq!(report.engines[0].family, EngineFamily::Rage);
        assert!(report.engines[0].confidence >= 85);
        assert!(report.engines[0].evidence.iter().any(|item| item.reason.contains("GTA") || item.reason.contains("RAGE")));
        assert!(report.components.iter().any(|item| {
            item.family == EngineFamily::Rage
                && item.component == EngineComponentKind::RageRpfArchive
        }));
        assert!(report.components.iter().any(|item| {
            item.family == EngineFamily::Rage
                && item.component == EngineComponentKind::RageImgArchive
        }));
    }

    #[test]
    fn does_not_claim_rage_from_an_rpf_extension_without_binary_signature_or_game_marker() {
        let report = analyze_inventory(&inventory(vec![
            entry("mods/unrelated.rpf", FileKind::Archive),
        ]));
        assert!(report.engines.is_empty());
        assert!(!report.components.iter().any(|item| item.family == EngineFamily::Rage));
    }

    #[test]
    fn recognizes_unity_from_runtime_markers() {
        let report = analyze_inventory(&inventory(vec![
            entry("Game/UnityPlayer.dll", FileKind::Executable),
            entry("Game/Game_Data/globalgamemanagers", FileKind::Unknown),
        ]));
        assert_eq!(report.engines[0].family, EngineFamily::Unity);
        assert!(report.engines[0].confidence >= 80);
    }

    #[test]
    fn combines_engine_runtime_and_content_markers_without_overweighting_weak_evidence() {
        let report = analyze_inventory(&inventory(vec![
            entry("Game/Binaries/Win64/UnrealGame.exe", FileKind::Executable),
            entry("Game/Content/Paks/pakchunk0-Windows.pak", FileKind::Archive),
            entry("Game/Content/Maps/Main.umap", FileKind::Asset),
            entry("Game/Content/Characters/Hero.uasset", FileKind::Asset),
        ]));
        assert_eq!(report.engines.len(), 1);
        assert_eq!(report.engines[0].family, EngineFamily::Unreal);
        assert!(report.engines[0].confidence >= 85);
        assert!(report.engines[0].evidence.iter().any(|item| item.reason.contains("Unreal chunk package")));
        assert!(report.engines[0].evidence.iter().any(|item| item.reason.contains("Unreal asset/map")));
    }

    #[test]
    fn recognizes_unity_il2cpp_and_godot_extension_layouts() {
        let unity = analyze_inventory(&inventory(vec![
            entry("Game/GameAssembly.dll", FileKind::Executable),
            entry("Game/Game_Data/il2cpp_data/Metadata/global-metadata.dat", FileKind::Asset),
        ]));
        assert_eq!(unity.engines[0].family, EngineFamily::Unity);
        assert!(unity.engines[0].evidence.iter().any(|item| item.reason.contains("IL2CPP global metadata")));

        let godot = analyze_inventory(&inventory(vec![
            entry("Project/project.godot", FileKind::Configuration),
            entry("Project/bin/native.gdextension", FileKind::Configuration),
            entry("Project/.godot/imported/texture-abc.ctex", FileKind::Asset),
        ]));
        assert_eq!(godot.engines[0].family, EngineFamily::Godot);
        assert!(godot.engines[0].evidence.iter().any(|item| item.reason.contains("GDExtension")));
    }

    #[test]
    fn reports_scripting_and_package_components_separately_from_engine_family() {
        let report = analyze_inventory(&inventory(vec![
            entry("Game/GameAssembly.dll", FileKind::Executable),
            entry("Game/Game_Data/il2cpp_data/Metadata/global-metadata.dat", FileKind::Asset),
            entry("Game/Content/Paks/pakchunk0-Windows.pak", FileKind::Archive),
            entry("Game/Content/Paks/global.utoc", FileKind::Archive),
            entry("Game/Content/Paks/global.ucas", FileKind::Archive),
        ]));
        assert!(report.components.iter().any(|component| {
            component.family == EngineFamily::Unity
                && component.component == EngineComponentKind::UnityIl2Cpp
                && component.confidence >= 85
        }));
        assert!(report.components.iter().any(|component| {
            component.family == EngineFamily::Unreal
                && component.component == EngineComponentKind::UnrealPak
        }));
        assert!(report.components.iter().any(|component| {
            component.family == EngineFamily::Unreal
                && component.component == EngineComponentKind::UnrealIoStore
        }));
        assert!(report.limitations.iter().any(|item| item.contains("do not prove")));
    }

    #[test]
    fn generic_evidence_cannot_overwhelm_a_strong_engine_marker() {
        let mut entries = vec![entry("game.pck", FileKind::Archive)];
        for index in 0..20 {
            entries.push(entry(&format!("content/paks/part-{index}.pak"), FileKind::Archive));
        }
        let report = analyze_inventory(&inventory(entries));
        assert!(report.engines.iter().any(|engine| engine.family == EngineFamily::Godot));
        assert!(report.engines.iter().any(|engine| engine.family == EngineFamily::Unreal));
        let godot = report.engines.iter().find(|engine| engine.family == EngineFamily::Godot).unwrap();
        assert_eq!(godot.confidence, 15);
    }

    #[test]
    fn does_not_claim_godot_from_pck_alone_with_high_confidence() {
        let report = analyze_inventory(&inventory(vec![entry("game.pck", FileKind::Archive)]));
        assert_eq!(report.engines[0].family, EngineFamily::Godot);
        assert!(report.engines[0].confidence < 50);
    }

    #[test]
    fn extracts_unreal_engine_version_from_build_metadata() {
        use std::{fs, time::{SystemTime, UNIX_EPOCH}};

        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("reconstruction-analysis-unreal-{nonce}"));
        let metadata_dir = root.join("Engine/Build");
        fs::create_dir_all(&metadata_dir).unwrap();
        fs::write(metadata_dir.join("Build.version"), r#"{"MajorVersion":5,"MinorVersion":4,"PatchVersion":3,"Changelist":0}"#).unwrap();

        let mut report_input = inventory(vec![entry("Engine/Build/Build.version", FileKind::Configuration)]);
        report_input.root = root.clone();
        let report = analyze_installation(&report_input);
        assert_eq!(report.engines[0].family, EngineFamily::Unreal);
        assert_eq!(report.engines[0].version.as_deref(), Some("5.4.3"));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn extracts_godot_engine_version_from_validated_pck_header() {
        use std::{fs, time::{SystemTime, UNIX_EPOCH}};

        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("reconstruction-analysis-{nonce}"));
        fs::create_dir_all(&root).unwrap();

        let mut bytes = b"GDPC".to_vec();
        for value in [3_u32, 4, 3, 1, 0] {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.extend_from_slice(&104_u64.to_le_bytes());
        bytes.extend_from_slice(&128_u64.to_le_bytes());
        bytes.resize(256, 0);
        bytes[128..132].copy_from_slice(&0_u32.to_le_bytes());
        fs::write(root.join("game.pck"), bytes).unwrap();

        let mut pck = entry("game.pck", FileKind::Archive);
        pck.signature = FileSignature::GodotPck;
        let mut report_input = inventory(vec![pck]);
        report_input.root = root.clone();

        let report = analyze_installation(&report_input);
        assert_eq!(report.engines[0].family, EngineFamily::Godot);
        assert_eq!(report.engines[0].version.as_deref(), Some("4.3.1"));
        assert!(report.engines[0].evidence.iter().any(|e| e.reason.contains("validated container header")));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn leaves_engine_version_unresolved_when_container_versions_conflict() {
        use std::{fs, time::{SystemTime, UNIX_EPOCH}};

        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("reconstruction-analysis-conflict-{nonce}"));
        fs::create_dir_all(&root).unwrap();

        let mut entries = Vec::new();
        for (name, minor) in [("one.pck", 3_u32), ("two.pck", 4_u32)] {
            let mut bytes = b"GDPC".to_vec();
            for value in [3_u32, 4, minor, 1, 0] {
                bytes.extend_from_slice(&value.to_le_bytes());
            }
            bytes.extend_from_slice(&104_u64.to_le_bytes());
            bytes.extend_from_slice(&128_u64.to_le_bytes());
            bytes.resize(256, 0);
            bytes[128..132].copy_from_slice(&0_u32.to_le_bytes());
            fs::write(root.join(name), bytes).unwrap();
            let mut item = entry(name, FileKind::Archive);
            item.signature = FileSignature::GodotPck;
            entries.push(item);
        }

        let mut report_input = inventory(entries);
        report_input.root = root.clone();
        let report = analyze_installation(&report_input);
        assert_eq!(report.engines[0].version, None);
        assert!(report.limitations.iter().any(|value| value.contains("Conflicting Godot engine versions")));

        fs::remove_dir_all(root).unwrap();
    }

    fn unity_serialized_fixture(external_path: Option<&str>) -> Vec<u8> {
        let mut metadata = b"2022.3.1f1\0".to_vec();
        metadata.extend_from_slice(&13_i32.to_le_bytes());
        metadata.push(0); // EnableTypeTree
        metadata.extend_from_slice(&0_i32.to_le_bytes()); // type count
        metadata.extend_from_slice(&0_i32.to_le_bytes()); // object count
        metadata.extend_from_slice(&0_i32.to_le_bytes()); // script count
        match external_path {
            Some(path) => {
                metadata.extend_from_slice(&1_i32.to_le_bytes());
                metadata.push(0); // empty reserved string
                metadata.extend_from_slice(&[0xAB; 16]);
                metadata.extend_from_slice(&2_i32.to_le_bytes());
                metadata.extend_from_slice(path.as_bytes());
                metadata.push(0);
            }
            None => metadata.extend_from_slice(&0_i32.to_le_bytes()),
        }
        metadata.extend_from_slice(&0_i32.to_le_bytes()); // ref type count

        let data_offset = 48_u64 + metadata.len() as u64;
        let mut bytes = vec![0_u8; 48];
        bytes[8..12].copy_from_slice(&22_u32.to_be_bytes());
        bytes[16..24].copy_from_slice(&(metadata.len() as u64).to_be_bytes());
        bytes[24..32].copy_from_slice(&data_offset.to_be_bytes());
        bytes[32..40].copy_from_slice(&data_offset.to_be_bytes());
        bytes[40] = 0;
        bytes.extend_from_slice(&metadata);
        bytes
    }

    #[test]
    fn maps_stripped_prefab_objects_to_source_and_prefab_instance() {
        let objects = vec![
            UnityAssetObjectNode {
                file_path: "Assets/source.prefab".into(), path_id: 10,
                class_id: Some(1), type_index: 0, type_name: Some("GameObject".into()),
                script_type_index: None, script_id: None, type_tree_format_version: None,
                payload_offset: 0, payload_size: 0, properties: Vec::new(),
            },
            UnityAssetObjectNode {
                file_path: "Assets/level0".into(), path_id: 20,
                class_id: Some(1), type_index: 0, type_name: Some("GameObject".into()),
                script_type_index: None, script_id: None, type_tree_format_version: None,
                payload_offset: 0, payload_size: 0, properties: Vec::new(),
            },
            UnityAssetObjectNode {
                file_path: "Assets/level0".into(), path_id: 30,
                class_id: Some(1001), type_index: 0, type_name: Some("PrefabInstance".into()),
                script_type_index: None, script_id: None, type_tree_format_version: None,
                payload_offset: 0, payload_size: 0, properties: Vec::new(),
            },
        ];
        let edge = |property_path: &str, target_file_path: &str, target_path_id| UnityAssetObjectDependency {
            source_file: "Assets/level0".into(), source_path_id: 20,
            property_path: property_path.into(), target_file_id: 1,
            target_file_path: Some(target_file_path.into()), target_path_id,
            target_resolved: true,
        };
        let mappings = build_unity_prefab_object_mappings(&objects, &[
            edge("m_CorrespondingSourceObject", "Assets/source.prefab", 10),
            edge("m_PrefabInstance", "Assets/level0", 30),
        ]);
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].instance_object.path_id, 20);
        assert_eq!(mappings[0].source_object.path_id, 10);
        assert_eq!(mappings[0].prefab_instance.path_id, 30);
    }

    #[test]
    fn builds_unity_serialized_file_dependency_graph() {
        use std::{fs, time::{SystemTime, UNIX_EPOCH}};

        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("reconstruction-unity-graph-{nonce}"));
        fs::create_dir_all(root.join("Data")).unwrap();
        fs::write(
            root.join("Data/main.assets"),
            unity_serialized_fixture(Some("sharedassets0.assets")),
        ).unwrap();
        fs::write(
            root.join("Data/sharedassets0.assets"),
            unity_serialized_fixture(None),
        ).unwrap();

        let entries = vec![
            entry("Data/main.assets", FileKind::Asset),
            entry("Data/sharedassets0.assets", FileKind::Asset),
        ];
        let mut report = inventory(entries);
        report.root = root.clone();
        let graph = build_unity_asset_graph(&report);
        fs::remove_dir_all(root).unwrap();

        assert_eq!(graph.files.len(), 2);
        assert_eq!(graph.dependencies.len(), 1);
        assert!(graph.object_dependencies.is_empty());
        assert_eq!(graph.dependencies[0].source_file, "Data/main.assets");
        assert_eq!(
            graph.dependencies[0].resolved_target.as_deref(),
            Some("Data/sharedassets0.assets")
        );
    }

    #[test]
    fn reconstructs_gameobject_components_and_transform_parent_links() {
        let objects = vec![
            UnityAssetObjectNode {
                file_path: "Data/level0".into(), path_id: 1, class_id: Some(1),
                type_index: 0, type_name: Some("GameObject".into()), script_type_index: None, script_id: None,
                type_tree_format_version: None, payload_offset: 0, payload_size: 0,
                properties: vec![
                    UnityObjectProperty { property_path: "m_Name".into(), value: UnityScalarValue::String("Root".into()) },
                    UnityObjectProperty { property_path: "m_Layer".into(), value: UnityScalarValue::Signed(3) },
                    UnityObjectProperty { property_path: "m_TagString".into(), value: UnityScalarValue::String("Player".into()) },
                    UnityObjectProperty { property_path: "m_IsActive".into(), value: UnityScalarValue::Bool(true) },
                ],
            },
            UnityAssetObjectNode {
                file_path: "Data/level0".into(), path_id: 2, class_id: Some(4),
                type_index: 0, type_name: Some("Transform".into()), script_type_index: None, script_id: None,
                type_tree_format_version: None, payload_offset: 0, payload_size: 0,
                properties: vec![
                    UnityObjectProperty { property_path: "m_LocalPosition.x".into(), value: UnityScalarValue::Float(1.0) },
                    UnityObjectProperty { property_path: "m_LocalPosition.y".into(), value: UnityScalarValue::Float(2.0) },
                    UnityObjectProperty { property_path: "m_LocalPosition.z".into(), value: UnityScalarValue::Float(3.0) },
                    UnityObjectProperty { property_path: "m_LocalScale.x".into(), value: UnityScalarValue::Float(1.0) },
                    UnityObjectProperty { property_path: "m_LocalScale.y".into(), value: UnityScalarValue::Float(1.0) },
                    UnityObjectProperty { property_path: "m_LocalScale.z".into(), value: UnityScalarValue::Float(1.0) },
                ],
            },
            UnityAssetObjectNode {
                file_path: "Data/level0".into(), path_id: 3, class_id: Some(1),
                type_index: 0, type_name: Some("GameObject".into()), script_type_index: None, script_id: None,
                type_tree_format_version: None, payload_offset: 0, payload_size: 0,
                properties: vec![
                    UnityObjectProperty { property_path: "m_Name".into(), value: UnityScalarValue::String("Child".into()) },
                    UnityObjectProperty { property_path: "m_IsActive".into(), value: UnityScalarValue::Bool(false) },
                ],
            },
            UnityAssetObjectNode {
                file_path: "Data/level0".into(), path_id: 4, class_id: Some(224),
                type_index: 0, type_name: Some("RectTransform".into()), script_type_index: None, script_id: None,
                type_tree_format_version: None, payload_offset: 0, payload_size: 0,
                properties: vec![
                    UnityObjectProperty { property_path: "m_LocalRotation.x".into(), value: UnityScalarValue::Float(0.0) },
                    UnityObjectProperty { property_path: "m_LocalRotation.y".into(), value: UnityScalarValue::Float(0.0) },
                    UnityObjectProperty { property_path: "m_LocalRotation.z".into(), value: UnityScalarValue::Float(0.0) },
                    UnityObjectProperty { property_path: "m_LocalRotation.w".into(), value: UnityScalarValue::Float(1.0) },
                ],
            },
            UnityAssetObjectNode {
                file_path: "Data/level0".into(), path_id: 5, class_id: Some(23),
                type_index: 0, type_name: Some("MeshRenderer".into()), script_type_index: None, script_id: None,
                type_tree_format_version: None, payload_offset: 0, payload_size: 0, properties: Vec::new(),
            },
        ];
        let edge = |source_path_id, property_path: &str, target_path_id| {
            UnityAssetObjectDependency {
                source_file: "Data/level0".into(),
                source_path_id,
                property_path: property_path.into(),
                target_file_id: 0,
                target_file_path: Some("Data/level0".into()),
                target_path_id,
                target_resolved: true,
            }
        };
        let dependencies = vec![
            edge(1, "m_Component[0].component", 2),
            edge(1, "m_Component[1].component", 5),
            edge(2, "m_GameObject", 1),
            edge(2, "m_Father", 4),
            edge(3, "m_Component[0].component", 4),
            edge(4, "m_GameObject", 3),
        ];

        let (hierarchy, warnings) = build_unity_game_object_hierarchy(&objects, &dependencies);
        assert!(warnings.is_empty());
        assert_eq!(hierarchy.len(), 2);
        assert_eq!(hierarchy[0].path_id, 1);
        assert_eq!(hierarchy[0].transform.as_ref().unwrap().path_id, 2);
        assert_eq!(hierarchy[0].components.len(), 2);
        assert_eq!(hierarchy[0].name.as_deref(), Some("Root"));
        assert_eq!(objects[0].type_name.as_deref(), Some("GameObject"));
        assert_eq!(objects[1].type_name.as_deref(), Some("Transform"));
        assert_eq!(objects[4].type_name.as_deref(), Some("MeshRenderer"));
        assert_eq!(hierarchy[0].layer, Some(3));
        assert_eq!(hierarchy[0].tag.as_deref(), Some("Player"));
        assert_eq!(hierarchy[0].active, Some(true));
        assert_eq!(hierarchy[0].scene_file.as_deref(), Some("Data/level0"));
        assert_eq!(hierarchy[0].local_position, Some([1.0, 2.0, 3.0]));
        assert_eq!(hierarchy[0].local_scale, Some([1.0, 1.0, 1.0]));
        assert_eq!(hierarchy[0].parent.as_ref().unwrap().path_id, 3);
        assert_eq!(hierarchy[1].path_id, 3);
        assert_eq!(hierarchy[1].name.as_deref(), Some("Child"));
        assert_eq!(hierarchy[1].active, Some(false));
        assert_eq!(hierarchy[1].transform.as_ref().unwrap().path_id, 4);
        assert_eq!(hierarchy[1].local_rotation, Some([0.0, 0.0, 0.0, 1.0]));
        assert_eq!(hierarchy[1].children.len(), 1);
        assert_eq!(hierarchy[1].children[0].path_id, 1);
    }

    #[test]
    fn indexes_attached_unity_components_with_properties_and_asset_edges() {
        let objects = vec![
            UnityAssetObjectNode {
                file_path: "Data/level0".into(), path_id: 1, class_id: Some(1),
                type_index: 0, type_name: Some("GameObject".into()), script_type_index: None,
                script_id: None, type_tree_format_version: None, payload_offset: 0,
                payload_size: 0, properties: Vec::new(),
            },
            UnityAssetObjectNode {
                file_path: "Data/level0".into(), path_id: 2, class_id: Some(23),
                type_index: 1, type_name: Some("MeshRenderer".into()), script_type_index: None,
                script_id: None, type_tree_format_version: None, payload_offset: 0,
                payload_size: 0,
                properties: vec![
                    UnityObjectProperty {
                        property_path: "m_Enabled".into(),
                        value: UnityScalarValue::Bool(true),
                    },
                    UnityObjectProperty {
                        property_path: "m_CastShadows".into(),
                        value: UnityScalarValue::Signed(1),
                    },
                ],
            },
        ];
        let dependencies = vec![
            UnityAssetObjectDependency {
                source_file: "Data/level0".into(), source_path_id: 1,
                property_path: "m_Component[0].component".into(), target_file_id: 0,
                target_file_path: Some("Data/level0".into()), target_path_id: 2,
                target_resolved: true,
            },
            UnityAssetObjectDependency {
                source_file: "Data/level0".into(), source_path_id: 2,
                property_path: "m_Materials[0]".into(), target_file_id: 1,
                target_file_path: Some("Data/sharedassets0.assets".into()), target_path_id: 99,
                target_resolved: false,
            },
        ];

        let components = build_unity_component_nodes(&objects, &dependencies);
        assert_eq!(components.len(), 1);
        assert_eq!(components[0].kind, "MeshRenderer");
        assert_eq!(components[0].owner.path_id, 1);
        assert_eq!(components[0].path_id, 2);
        assert_eq!(components[0].enabled, Some(true));
        assert_eq!(components[0].properties.len(), 2);
        assert_eq!(components[0].references.len(), 1);
        assert!(!components[0].references[0].target_resolved);
    }

    #[test]
    fn classifies_unity_reconstruction_resources_and_keeps_references() {
        let objects = vec![
            UnityAssetObjectNode { file_path: "Data/sharedassets0.assets".into(), path_id: 7,
                class_id: Some(43), type_index: 0, type_name: Some("Mesh".into()),
                script_type_index: None, script_id: None, type_tree_format_version: None,
                payload_offset: 128, payload_size: 4096, properties: Vec::new() },
            UnityAssetObjectNode { file_path: "Data/sharedassets0.assets".into(), path_id: 8,
                class_id: Some(1), type_index: 0, type_name: Some("GameObject".into()),
                script_type_index: None, script_id: None, type_tree_format_version: None,
                payload_offset: 0, payload_size: 8, properties: Vec::new() },
        ];
        let edge = UnityAssetObjectDependency { source_file: "Data/sharedassets0.assets".into(),
            source_path_id: 7, property_path: "m_Materials[0]".into(), target_file_id: 0,
            target_file_path: Some("Data/sharedassets0.assets".into()), target_path_id: 99,
            target_resolved: false };
        let resources = build_unity_resource_nodes(&objects, &[edge]);
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].kind, UnityResourceKind::Mesh);
        assert_eq!(resources[0].payload_size, 4096);
        assert_eq!(resources[0].references.len(), 1);
        assert!(!resources[0].references[0].target_resolved);
    }

    #[test]
    fn decodes_prefab_override_values_and_added_removed_objects() {
        let object = UnityAssetObjectNode {
            file_path: "Data/level0".into(), path_id: 50, class_id: Some(1001),
            type_index: 0, type_name: Some("PrefabInstance".into()), script_type_index: None,
            script_id: None, type_tree_format_version: None, payload_offset: 0,
            payload_size: 0,
            properties: vec![
                UnityObjectProperty { property_path: "m_Modification.m_Modifications[0].propertyPath".into(), value: UnityScalarValue::String("m_LocalPosition.x".into()) },
                UnityObjectProperty { property_path: "m_Modification.m_Modifications[0].value".into(), value: UnityScalarValue::String("2.5".into()) },
            ],
        };
        let edge = |property_path: &str, target_path_id: i64| UnityAssetObjectDependency {
            source_file: "Data/level0".into(), source_path_id: 50,
            property_path: property_path.into(), target_file_id: 1,
            target_file_path: Some("Data/sharedassets0.assets".into()), target_path_id,
            target_resolved: true,
        };
        let dependencies = vec![
            edge("m_SourcePrefab", 900), edge("m_TransformParent", 901),
            edge("m_Modification.m_Modifications[0].target", 902),
            edge("m_AddedComponents[0].addedObject", 903),
            edge("m_AddedGameObjects[0].addedObject", 904),
            edge("m_RemovedComponents[0]", 905),
            edge("m_RemovedGameObjects[0]", 906),
        ];
        let prefabs = build_unity_prefab_instances(&[object], &dependencies);
        assert_eq!(prefabs.len(), 1);
        assert_eq!(prefabs[0].source_prefab.as_ref().unwrap().path_id, 900);
        assert_eq!(prefabs[0].transform_parent.as_ref().unwrap().path_id, 901);
        assert_eq!(prefabs[0].modifications.len(), 1);
        assert_eq!(prefabs[0].modifications[0].target.as_ref().unwrap().path_id, 902);
        assert_eq!(prefabs[0].modifications[0].property_path.as_deref(), Some("m_LocalPosition.x"));
        assert_eq!(prefabs[0].modifications[0].value, Some(UnityScalarValue::String("2.5".into())));
        assert_eq!(prefabs[0].added_components[0].path_id, 903);
        assert_eq!(prefabs[0].added_game_objects[0].path_id, 904);
        assert_eq!(prefabs[0].removed_components[0].path_id, 905);
        assert_eq!(prefabs[0].removed_game_objects[0].path_id, 906);
        assert!(prefabs[0].unresolved_references.is_empty());
    }

    #[test]
    fn resolves_scene_roots_to_root_gameobjects_using_scene_roots_object() {
        let objects = vec![
            UnityAssetObjectNode {
                file_path: "Data/level0".into(), path_id: 100,
                class_id: Some(1_660_059_753), type_index: 0,
                type_name: Some("SceneRoots".into()), script_type_index: None,
                script_id: None, type_tree_format_version: None, payload_offset: 0,
                payload_size: 0, properties: Vec::new(),
            },
            UnityAssetObjectNode {
                file_path: "Data/level0".into(), path_id: 10, class_id: Some(4),
                type_index: 1, type_name: Some("Transform".into()), script_type_index: None,
                script_id: None, type_tree_format_version: None, payload_offset: 0,
                payload_size: 0, properties: Vec::new(),
            },
            UnityAssetObjectNode {
                file_path: "Data/level0".into(), path_id: 1, class_id: Some(1),
                type_index: 2, type_name: Some("GameObject".into()), script_type_index: None,
                script_id: None, type_tree_format_version: None, payload_offset: 0,
                payload_size: 0, properties: Vec::new(),
            },
        ];
        let dependencies = vec![
            UnityAssetObjectDependency {
                source_file: "Data/level0".into(), source_path_id: 100,
                property_path: "m_Roots[0]".into(), target_file_id: 0,
                target_file_path: Some("Data/level0".into()), target_path_id: 10,
                target_resolved: true,
            },
            UnityAssetObjectDependency {
                source_file: "Data/level0".into(), source_path_id: 10,
                property_path: "m_GameObject".into(), target_file_id: 0,
                target_file_path: Some("Data/level0".into()), target_path_id: 1,
                target_resolved: true,
            },
        ];

        let scenes = build_unity_scene_roots(&objects, &dependencies);
        assert_eq!(scenes.len(), 1);
        assert_eq!(scenes[0].scene_file, "Data/level0");
        assert_eq!(scenes[0].root_transforms.len(), 1);
        assert_eq!(scenes[0].root_transforms[0].path_id, 10);
        assert_eq!(scenes[0].root_game_objects.len(), 1);
        assert_eq!(scenes[0].root_game_objects[0].path_id, 1);
        assert!(scenes[0].unresolved_roots.is_empty());
    }

    #[test]
    fn unknown_engine_is_explicit() {
        let report = analyze_inventory(&inventory(vec![entry("readme.txt", FileKind::Unknown)]));
        assert!(report.engines.is_empty());
        assert!(!report.limitations.is_empty());
    }
}
