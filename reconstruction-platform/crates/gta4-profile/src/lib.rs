//! Read-only identification helpers for supported Grand Theft Auto IV builds.
//!
//! This crate identifies known executable builds by a complete SHA-256 digest
//! and file size. It does not patch, execute, unpack, or redistribute game data.

use reconstruction_binary_inspection::{inspect_binary, BinaryInspection, BinaryInspectionError};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufReader, Read},
    path::{Path, PathBuf},
};
use thiserror::Error;

pub const MAX_GTA4_EXECUTABLE_SIZE: u64 = 512 * 1024 * 1024;

/// SHA-256 and size reported by the user for their Steam Complete Edition executable.
pub const GTA4_STEAM_COMPLETE_1_2_0_59_SHA256: &str =
    "08759a5516f9837920ea504436236bbab89d0826a8e4d04ff106345177b5345d";
pub const GTA4_STEAM_COMPLETE_1_2_0_59_SIZE: u64 = 17_425_752;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct KnownGta4Build {
    pub title: &'static str,
    pub distribution: &'static str,
    pub version: &'static str,
    pub sha256: &'static str,
    pub size_bytes: u64,
    pub fingerprint_source: &'static str,
}

pub const KNOWN_BUILDS: &[KnownGta4Build] = &[KnownGta4Build {
    title: "Grand Theft Auto IV: Complete Edition",
    distribution: "Steam",
    version: "1.2.0.59",
    sha256: GTA4_STEAM_COMPLETE_1_2_0_59_SHA256,
    size_bytes: GTA4_STEAM_COMPLETE_1_2_0_59_SIZE,
    fingerprint_source: "PowerShell FileVersion/ProductVersion and SHA-256 supplied by the user",
}];

#[derive(Debug, Serialize)]
pub struct Gta4IdentificationReport {
    pub inspected_path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
    pub matched_build: Option<KnownGta4Build>,
    pub format: String,
    pub architecture: String,
    pub is_64_bit: bool,
    pub binary_inspection: BinaryInspection,
    pub notes: Vec<String>,
}

#[derive(Debug, Error)]
pub enum Gta4ProfileError {
    #[error("cannot read executable: {0}")]
    Io(#[from] std::io::Error),
    #[error("executable exceeds the GTA IV inspection limit ({limit} bytes; got {actual})")]
    TooLarge { limit: u64, actual: u64 },
    #[error("binary inspection failed: {0}")]
    Inspection(#[from] BinaryInspectionError),
}

/// Return a known GTA IV build only when both the complete digest and size match.
pub fn match_known_build(sha256: &str, size_bytes: u64) -> Option<KnownGta4Build> {
    KNOWN_BUILDS
        .iter()
        .copied()
        .find(|build| build.size_bytes == size_bytes && build.sha256.eq_ignore_ascii_case(sha256))
}

fn sha256_file(path: &Path) -> Result<String, Gta4ProfileError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];

    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }

    Ok(format!("{:x}", hasher.finalize()))
}

/// Inspect and identify a local GTA IV executable without executing or modifying it.
pub fn identify_gta4_executable(
    path: impl AsRef<Path>,
) -> Result<Gta4IdentificationReport, Gta4ProfileError> {
    let path = path.as_ref();
    let metadata = std::fs::metadata(path)?;
    if metadata.len() > MAX_GTA4_EXECUTABLE_SIZE {
        return Err(Gta4ProfileError::TooLarge {
            limit: MAX_GTA4_EXECUTABLE_SIZE,
            actual: metadata.len(),
        });
    }

    let sha256 = sha256_file(path)?;
    let binary_inspection = inspect_binary(path)?;
    let matched_build = match_known_build(&sha256, metadata.len());

    let mut notes = vec![
        "Static, read-only inspection only; the executable was not launched or modified."
            .to_owned(),
        "A matching fingerprint identifies the exact known file, not its original source code."
            .to_owned(),
    ];
    if matched_build.is_none() {
        notes.push(
            "No known GTA IV build fingerprint matched. Treat the version as unknown until independently verified."
                .to_owned(),
        );
    }

    Ok(Gta4IdentificationReport {
        inspected_path: path.to_path_buf(),
        size_bytes: metadata.len(),
        sha256,
        matched_build,
        format: binary_inspection.format.clone(),
        architecture: binary_inspection.architecture.clone(),
        is_64_bit: binary_inspection.is_64_bit,
        binary_inspection,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_only_the_exact_user_reported_steam_fingerprint() {
        let matched = match_known_build(
            GTA4_STEAM_COMPLETE_1_2_0_59_SHA256,
            GTA4_STEAM_COMPLETE_1_2_0_59_SIZE,
        );
        assert_eq!(matched.map(|build| build.version), Some("1.2.0.59"));
        assert_eq!(matched.map(|build| build.distribution), Some("Steam"));
    }

    #[test]
    fn rejects_a_digest_or_size_mismatch() {
        assert!(match_known_build(
            &"0".repeat(64),
            GTA4_STEAM_COMPLETE_1_2_0_59_SIZE
        )
        .is_none());
        assert!(match_known_build(
            GTA4_STEAM_COMPLETE_1_2_0_59_SHA256,
            GTA4_STEAM_COMPLETE_1_2_0_59_SIZE + 1
        )
        .is_none());
    }

    #[test]
    fn digest_comparison_is_case_insensitive() {
        assert!(match_known_build(
            &GTA4_STEAM_COMPLETE_1_2_0_59_SHA256.to_ascii_uppercase(),
            GTA4_STEAM_COMPLETE_1_2_0_59_SIZE
        )
        .is_some());
    }
}
