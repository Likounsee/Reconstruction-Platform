//! Stable domain types shared by the Reconstruction Platform workspace.
//!
//! This crate intentionally contains no filesystem, network, database, or UI code.

use serde::{de::Error as _, Deserialize, Deserializer, Serialize};
use std::{collections::{BTreeMap, BTreeSet, HashMap, VecDeque}, fmt, str::FromStr};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    #[error("{0} must not be empty")]
    EmptyIdentifier(&'static str),
    #[error("invalid relative path: {0}")]
    InvalidRelativePath(String),
    #[error("invalid SHA-256 digest: expected 64 hexadecimal characters")]
    InvalidDigest,
    #[error("invalid state transition: {from:?} -> {to:?}")]
    InvalidTransition { from: BuildState, to: BuildState },
}

macro_rules! identifier {
    ($name:ident, $label:literal) => {
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
                let value = value.into();
                if value.trim().is_empty() {
                    return Err(DomainError::EmptyIdentifier($label));
                }
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let value = String::deserialize(deserializer)?;
                Self::new(value).map_err(D::Error::custom)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = DomainError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::new(value)
            }
        }
    };
}

identifier!(GameId, "game id");
identifier!(InstallationId, "installation id");
identifier!(ReconstructionId, "reconstruction id");
identifier!(InstanceId, "instance id");
identifier!(BuildJobId, "build job id");

/// A normalized path relative to the root of a game installation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct RelativePath(String);

impl RelativePath {
    pub fn new(value: impl Into<String>) -> Result<Self, DomainError> {
        let value = value.into();
        let invalid = || DomainError::InvalidRelativePath(value.clone());

        if value.is_empty()
            || value.starts_with('/')
            || value.starts_with('\\')
            || value.contains('\0')
            || value.contains(':')
        {
            return Err(invalid());
        }

        let normalized = value.replace('\\', "/");
        if normalized
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err(invalid());
        }

        Ok(Self(normalized))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for RelativePath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(D::Error::custom)
    }
}

impl fmt::Display for RelativePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A content fingerprint. The digest is SHA-256 in lowercase hexadecimal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileFingerprint {
    pub sha256: String,
    pub size_bytes: u64,
}

impl FileFingerprint {
    pub fn new(sha256: impl Into<String>, size_bytes: u64) -> Result<Self, DomainError> {
        let sha256 = sha256.into();
        if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DomainError::InvalidDigest);
        }
        Ok(Self {
            sha256: sha256.to_ascii_lowercase(),
            size_bytes,
        })
    }
}

impl<'de> Deserialize<'de> for FileFingerprint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawFingerprint {
            sha256: String,
            size_bytes: u64,
        }

        let raw = RawFingerprint::deserialize(deserializer)?;
        Self::new(raw.sha256, raw.size_bytes).map_err(D::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallationSource {
    Steam,
    Epic,
    Gog,
    Xbox,
    Standalone,
    UserSelected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Game {
    pub id: GameId,
    pub title: String,
    pub developer: Option<String>,
    pub publisher: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameInstallation {
    pub id: InstallationId,
    pub game_id: GameId,
    pub root_path: String,
    pub source: InstallationSource,
    pub detected_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameVersion {
    pub game_id: GameId,
    pub version: String,
    pub edition: Option<String>,
    pub manifest_fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameFileKind {
    Executable,
    Archive,
    Asset,
    Script,
    Configuration,
    Save,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameFile {
    pub path: RelativePath,
    pub fingerprint: FileFingerprint,
    pub kind: GameFileKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EligibilityStatus {
    Eligible,
    NeedsReview,
    Ineligible,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibilityAssessment {
    pub status: EligibilityStatus,
    pub reasons: Vec<String>,
    pub assessed_by: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildState {
    Queued,
    Discovering,
    Analyzing,
    Decoding,
    Reconstructing,
    Validating,
    Staging,
    Activating,
    Completed,
    Failed,
    Recovering,
    Cancelled,
}

impl BuildState {
    pub fn can_transition_to(self, next: Self) -> bool {
        use BuildState::*;
        matches!(
            (self, next),
            (Queued, Discovering)
                | (Discovering, Analyzing)
                | (Analyzing, Decoding)
                | (Decoding, Reconstructing)
                | (Reconstructing, Validating)
                | (Validating, Staging)
                | (Staging, Activating)
                | (Activating, Completed)
                | (Activating, Failed)
                | (Failed, Recovering)
                | (Recovering, Queued)
                | (Recovering, Failed)
                | (Queued, Cancelled)
                | (Discovering, Cancelled)
                | (Analyzing, Cancelled)
                | (Decoding, Cancelled)
                | (Reconstructing, Cancelled)
                | (Validating, Cancelled)
                | (Staging, Cancelled)
        ) || (matches!(
            self,
            Discovering | Analyzing | Decoding | Reconstructing | Validating | Staging
        ) && next == Failed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildJob {
    pub id: BuildJobId,
    pub game_id: GameId,
    pub installation_id: InstallationId,
    pub reconstruction_id: ReconstructionId,
    pub state: BuildState,
    pub attempt: u32,
}

impl BuildJob {
    pub fn transition(&mut self, next: BuildState) -> Result<(), DomainError> {
        if !self.state.can_transition_to(next) {
            return Err(DomainError::InvalidTransition {
                from: self.state,
                to: next,
            });
        }
        self.state = next;
        if next == BuildState::Queued {
            self.attempt = self.attempt.saturating_add(1);
        }
        Ok(())
    }
}


/// Stable identifier for a node in the engine-independent normalized model.
identifier!(ModelNodeId, "model node id");

/// Schema version for the normalized model serialized by this crate.
pub const NORMALIZED_MODEL_SCHEMA_VERSION: u32 = 1;

/// Engine-neutral categories. Engine-specific details belong in properties and provenance,
/// never in this shared vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelNodeKind {
    Scene,
    Entity,
    Component,
    Resource,
    Script,
    Material,
    Mesh,
    Texture,
    Animation,
    Audio,
    Shader,
    Other,
}

/// Directed semantic relationship between two normalized nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelEdgeKind {
    Contains,
    ParentOf,
    Owns,
    References,
    DependsOn,
    Uses,
    Implements,
    Overrides,
    InstanceOf,
}

/// Where a normalized node came from. Source identities are opaque and are not
/// interpreted by the domain layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelProvenance {
    pub source_format: String,
    pub source_path: Option<RelativePath>,
    pub source_object_id: Option<String>,
    pub decoder: String,
    pub decoder_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelNode {
    pub id: ModelNodeId,
    pub kind: ModelNodeKind,
    pub name: Option<String>,
    #[serde(default)]
    pub properties: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub provenance: Vec<ModelProvenance>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelEdge {
    pub from: ModelNodeId,
    pub to: ModelNodeId,
    pub kind: ModelEdgeKind,
    #[serde(default)]
    pub properties: BTreeMap<String, serde_json::Value>,
}

/// Canonical intermediate representation shared by all engine and file-format adapters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedGameModel {
    pub schema_version: u32,
    pub game_id: Option<GameId>,
    pub nodes: Vec<ModelNode>,
    pub edges: Vec<ModelEdge>,
}

impl Default for NormalizedGameModel {
    fn default() -> Self {
        Self {
            schema_version: NORMALIZED_MODEL_SCHEMA_VERSION,
            game_id: None,
            nodes: Vec::new(),
            edges: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum ModelValidationIssue {
    UnsupportedSchema { found: u32, expected: u32 },
    DuplicateNodeId { node_id: ModelNodeId },
    MissingEdgeEndpoint { edge_index: usize, node_id: ModelNodeId },
    DuplicateEdge { edge_index: usize },
    MultipleHierarchyParents { child: ModelNodeId, parent_count: usize },
    HierarchyCycle { nodes: Vec<ModelNodeId> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelValidationReport {
    pub node_count: usize,
    pub edge_count: usize,
    pub issues: Vec<ModelValidationIssue>,
}

impl ModelValidationReport {
    pub fn is_valid(&self) -> bool {
        self.issues.is_empty()
    }
}

impl NormalizedGameModel {
    /// Validate structural invariants without imposing engine-specific semantics.
    /// Reference/dependency cycles are allowed; only ParentOf edges must form a forest.
    pub fn validate(&self) -> ModelValidationReport {
        let mut issues = Vec::new();
        if self.schema_version != NORMALIZED_MODEL_SCHEMA_VERSION {
            issues.push(ModelValidationIssue::UnsupportedSchema {
                found: self.schema_version,
                expected: NORMALIZED_MODEL_SCHEMA_VERSION,
            });
        }

        let mut node_ids = BTreeSet::new();
        for node in &self.nodes {
            if !node_ids.insert(node.id.clone()) {
                issues.push(ModelValidationIssue::DuplicateNodeId {
                    node_id: node.id.clone(),
                });
            }
        }

        let mut unique_edges = BTreeSet::new();
        let mut parent_counts: HashMap<ModelNodeId, usize> = HashMap::new();
        let mut hierarchy: HashMap<ModelNodeId, Vec<ModelNodeId>> = HashMap::new();
        let mut indegree: HashMap<ModelNodeId, usize> =
            node_ids.iter().cloned().map(|id| (id, 0)).collect();

        for (edge_index, edge) in self.edges.iter().enumerate() {
            if !node_ids.contains(&edge.from) {
                issues.push(ModelValidationIssue::MissingEdgeEndpoint {
                    edge_index,
                    node_id: edge.from.clone(),
                });
            }
            if !node_ids.contains(&edge.to) {
                issues.push(ModelValidationIssue::MissingEdgeEndpoint {
                    edge_index,
                    node_id: edge.to.clone(),
                });
            }
            if !unique_edges.insert((edge.from.clone(), edge.kind, edge.to.clone())) {
                issues.push(ModelValidationIssue::DuplicateEdge { edge_index });
            }

            if edge.kind == ModelEdgeKind::ParentOf
                && node_ids.contains(&edge.from)
                && node_ids.contains(&edge.to)
            {
                *parent_counts.entry(edge.to.clone()).or_default() += 1;
                hierarchy.entry(edge.from.clone()).or_default().push(edge.to.clone());
                *indegree.entry(edge.to.clone()).or_default() += 1;
            }
        }

        for (child, parent_count) in parent_counts {
            if parent_count > 1 {
                issues.push(ModelValidationIssue::MultipleHierarchyParents {
                    child,
                    parent_count,
                });
            }
        }

        // Kahn's algorithm detects hierarchy cycles in O(V + E). Other edge kinds
        // are deliberately excluded because dependency/reference cycles can be valid.
        let mut ready = VecDeque::new();
        for (node_id, degree) in &indegree {
            if *degree == 0 {
                ready.push_back(node_id.clone());
            }
        }
        let mut visited = 0usize;
        while let Some(node_id) = ready.pop_front() {
            visited += 1;
            if let Some(children) = hierarchy.get(&node_id) {
                for child in children {
                    if let Some(degree) = indegree.get_mut(child) {
                        *degree -= 1;
                        if *degree == 0 {
                            ready.push_back(child.clone());
                        }
                    }
                }
            }
        }
        if visited < indegree.len() {
            let mut cycle_nodes = indegree
                .into_iter()
                .filter_map(|(node_id, degree)| (degree > 0).then_some(node_id))
                .collect::<Vec<_>>();
            cycle_nodes.sort();
            issues.push(ModelValidationIssue::HierarchyCycle { nodes: cycle_nodes });
        }

        ModelValidationReport {
            node_count: self.nodes.len(),
            edge_count: self.edges.len(),
            issues,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;



    fn model_node(id: &str, kind: ModelNodeKind) -> ModelNode {
        ModelNode {
            id: ModelNodeId::new(id).unwrap(),
            kind,
            name: None,
            properties: BTreeMap::new(),
            provenance: Vec::new(),
        }
    }

    #[test]
    fn normalized_model_accepts_cross_engine_graph_and_reference_cycles() {
        let mut model = NormalizedGameModel::default();
        model.nodes = vec![
            model_node("scene", ModelNodeKind::Scene),
            model_node("entity", ModelNodeKind::Entity),
            model_node("mesh", ModelNodeKind::Mesh),
        ];
        model.edges = vec![
            ModelEdge {
                from: ModelNodeId::new("scene").unwrap(),
                to: ModelNodeId::new("entity").unwrap(),
                kind: ModelEdgeKind::ParentOf,
                properties: BTreeMap::new(),
            },
            ModelEdge {
                from: ModelNodeId::new("entity").unwrap(),
                to: ModelNodeId::new("mesh").unwrap(),
                kind: ModelEdgeKind::Uses,
                properties: BTreeMap::new(),
            },
            ModelEdge {
                from: ModelNodeId::new("mesh").unwrap(),
                to: ModelNodeId::new("entity").unwrap(),
                kind: ModelEdgeKind::References,
                properties: BTreeMap::new(),
            },
        ];

        assert!(model.validate().is_valid());
    }

    #[test]
    fn normalized_model_reports_missing_endpoints_and_duplicate_ids() {
        let mut model = NormalizedGameModel::default();
        model.nodes = vec![
            model_node("same", ModelNodeKind::Entity),
            model_node("same", ModelNodeKind::Component),
        ];
        model.edges.push(ModelEdge {
            from: ModelNodeId::new("same").unwrap(),
            to: ModelNodeId::new("missing").unwrap(),
            kind: ModelEdgeKind::References,
            properties: BTreeMap::new(),
        });

        let report = model.validate();
        assert!(!report.is_valid());
        assert!(report.issues.iter().any(|issue| matches!(
            issue,
            ModelValidationIssue::DuplicateNodeId { .. }
        )));
        assert!(report.issues.iter().any(|issue| matches!(
            issue,
            ModelValidationIssue::MissingEdgeEndpoint { .. }
        )));
    }

    #[test]
    fn normalized_model_rejects_hierarchy_cycles_and_multiple_parents() {
        let mut model = NormalizedGameModel::default();
        model.nodes = vec![
            model_node("a", ModelNodeKind::Entity),
            model_node("b", ModelNodeKind::Entity),
            model_node("c", ModelNodeKind::Entity),
        ];
        let edge = |from: &str, to: &str| ModelEdge {
            from: ModelNodeId::new(from).unwrap(),
            to: ModelNodeId::new(to).unwrap(),
            kind: ModelEdgeKind::ParentOf,
            properties: BTreeMap::new(),
        };
        model.edges = vec![edge("a", "b"), edge("b", "a"), edge("c", "b")];

        let report = model.validate();
        assert!(report.issues.iter().any(|issue| matches!(
            issue,
            ModelValidationIssue::HierarchyCycle { .. }
        )));
        assert!(report.issues.iter().any(|issue| matches!(
            issue,
            ModelValidationIssue::MultipleHierarchyParents { .. }
        )));
    }

    #[test]
    fn normalized_model_rejects_duplicate_edges_and_unknown_schema() {
        let mut model = NormalizedGameModel::default();
        model.schema_version += 1;
        model.nodes = vec![model_node("a", ModelNodeKind::Entity)];
        let edge = ModelEdge {
            from: ModelNodeId::new("a").unwrap(),
            to: ModelNodeId::new("a").unwrap(),
            kind: ModelEdgeKind::References,
            properties: BTreeMap::new(),
        };
        model.edges = vec![edge.clone(), edge];

        let report = model.validate();
        assert!(report.issues.iter().any(|issue| matches!(
            issue,
            ModelValidationIssue::UnsupportedSchema { .. }
        )));
        assert!(report.issues.iter().any(|issue| matches!(
            issue,
            ModelValidationIssue::DuplicateEdge { .. }
        )));
    }

    #[test]
    fn relative_path_rejects_traversal_and_absolute_paths() {
        for path in [
            "../secret",
            "assets/../../secret",
            "/etc/passwd",
            r"C:\Windows\x",
            "assets/./x",
        ] {
            assert!(RelativePath::new(path).is_err(), "accepted {path}");
        }
        assert_eq!(
            RelativePath::new(r"Data\Meshes\tree.nif").unwrap().as_str(),
            "Data/Meshes/tree.nif"
        );
    }

    #[test]
    fn fingerprint_normalizes_hexadecimal() {
        let fingerprint = FileFingerprint::new("A".repeat(64), 42).unwrap();
        assert_eq!(fingerprint.sha256, "a".repeat(64));
        assert_eq!(fingerprint.size_bytes, 42);
        assert!(FileFingerprint::new("not-a-hash", 0).is_err());
    }

    #[test]
    fn build_state_machine_rejects_skipped_stages() {
        assert!(!BuildState::Queued.can_transition_to(BuildState::Reconstructing));
        assert!(BuildState::Queued.can_transition_to(BuildState::Discovering));
        assert!(BuildState::Validating.can_transition_to(BuildState::Staging));
        assert!(BuildState::Activating.can_transition_to(BuildState::Failed));
        assert!(!BuildState::Completed.can_transition_to(BuildState::Failed));
    }

    #[test]
    fn failed_jobs_must_recover_before_retry() {
        let mut job = BuildJob {
            id: BuildJobId::new("job-1").unwrap(),
            game_id: GameId::new("game-1").unwrap(),
            installation_id: InstallationId::new("install-1").unwrap(),
            reconstruction_id: ReconstructionId::new("recon-1").unwrap(),
            state: BuildState::Failed,
            attempt: 1,
        };

        assert!(job.transition(BuildState::Queued).is_err());
        job.transition(BuildState::Recovering).unwrap();
        job.transition(BuildState::Queued).unwrap();
        assert_eq!(job.attempt, 2);
    }
}
