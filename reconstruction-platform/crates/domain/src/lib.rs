//! Stable domain types shared by the Reconstruction Platform workspace.
//!
//! This crate intentionally contains no filesystem, network, database, or UI code.

use serde::{de::Error as _, Deserialize, Deserializer, Serialize};
use std::{fmt, str::FromStr};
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
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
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

#[cfg(test)]
mod tests {
    use super::*;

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
