//! Deterministic comparison of two RemakeRS inventory snapshots.
//!
//! Input files are JSON reports produced by reconstruction-cli scan.
//! Game files are never opened or modified by this tool.

use clap::Parser;
use reconstruction_scanner::{InventoryEntry, InventoryReport, ScanWarning};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    path::PathBuf,
};

const MAX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;
const DIFF_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Parser)]
#[command(
    name = "remakers-snapshot",
    version,
    about = "Compare two local RemakeRS SHA-256 inventory snapshots"
)]
struct Args {
    /// Earlier inventory JSON produced by the scan command.
    #[arg(long)]
    before: PathBuf,
    /// Later inventory JSON produced by the scan command.
    #[arg(long)]
    after: PathBuf,
    /// Write the comparison report to a new file. Defaults to stdout.
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
struct ModifiedFile {
    path: String,
    before: InventoryEntry,
    after: InventoryEntry,
}

#[derive(Debug, Serialize)]
struct SnapshotDiff {
    schema_version: u32,
    before_root: PathBuf,
    after_root: PathBuf,
    before_files: usize,
    after_files: usize,
    before_total_bytes: u64,
    after_total_bytes: u64,
    unchanged_files: usize,
    added: Vec<InventoryEntry>,
    removed: Vec<InventoryEntry>,
    modified: Vec<ModifiedFile>,
    before_warnings: Vec<ScanWarning>,
    after_warnings: Vec<ScanWarning>,
    /// False when either inventory contains unreadable paths or other warnings.
    /// A partial snapshot must not be mistaken for a complete comparison.
    complete: bool,
}

fn read_snapshot(path: &PathBuf) -> Result<InventoryReport, Box<dyn std::error::Error>> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_SNAPSHOT_BYTES {
        return Err(format!(
            "snapshot exceeds the {} byte input limit: {}",
            MAX_SNAPSHOT_BYTES,
            path.display()
        )
        .into());
    }
    let bytes = fs::read(path)?;
    let report = serde_json::from_slice(&bytes)?;
    Ok(report)
}

fn compare_snapshots(before: &InventoryReport, after: &InventoryReport) -> SnapshotDiff {
    let old: BTreeMap<&str, &InventoryEntry> = before
        .entries
        .iter()
        .map(|entry| (entry.relative_path.as_str(), entry))
        .collect();
    let new: BTreeMap<&str, &InventoryEntry> = after
        .entries
        .iter()
        .map(|entry| (entry.relative_path.as_str(), entry))
        .collect();
    let paths: BTreeSet<&str> = old.keys().chain(new.keys()).copied().collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    let mut unchanged_files = 0;

    for path in paths {
        match (old.get(path), new.get(path)) {
            (None, Some(entry)) => added.push((**entry).clone()),
            (Some(entry), None) => removed.push((**entry).clone()),
            (Some(old_entry), Some(new_entry)) if old_entry != new_entry => {
                modified.push(ModifiedFile {
                    path: path.to_owned(),
                    before: (**old_entry).clone(),
                    after: (**new_entry).clone(),
                });
            }
            (Some(_), Some(_)) => unchanged_files += 1,
            (None, None) => unreachable!("path came from at least one snapshot"),
        }
    }

    SnapshotDiff {
        schema_version: DIFF_SCHEMA_VERSION,
        before_root: before.root.clone(),
        after_root: after.root.clone(),
        before_files: before.entries.len(),
        after_files: after.entries.len(),
        before_total_bytes: before.total_bytes,
        after_total_bytes: after.total_bytes,
        unchanged_files,
        added,
        removed,
        modified,
        before_warnings: before.warnings.clone(),
        after_warnings: after.warnings.clone(),
        complete: before.warnings.is_empty() && after.warnings.is_empty(),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let before = read_snapshot(&args.before)?;
    let after = read_snapshot(&args.after)?;
    let diff = compare_snapshots(&before, &after);

    if let Some(path) = args.output {
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("cannot create report {}: {error}", path.display()),
                )
            })?;
        let mut writer = io::BufWriter::new(file);
        serde_json::to_writer_pretty(&mut writer, &diff)?;
        writer.write_all(b"\n")?;
        writer.flush()?;
    } else {
        let stdout = io::stdout();
        let mut writer = stdout.lock();
        serde_json::to_writer_pretty(&mut writer, &diff)?;
        writer.write_all(b"\n")?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reconstruction_scanner::{FileKind, FileSignature};

    fn entry(path: &str, digest: &str, size: u64) -> InventoryEntry {
        InventoryEntry {
            relative_path: path.to_owned(),
            size_bytes: size,
            sha256: digest.to_owned(),
            kind: FileKind::Asset,
            signature: FileSignature::Unknown,
        }
    }

    fn report(entries: Vec<InventoryEntry>, warnings: Vec<ScanWarning>) -> InventoryReport {
        InventoryReport {
            root: PathBuf::from("/games/test"),
            files_scanned: entries.len(),
            total_bytes: entries.iter().map(|entry| entry.size_bytes).sum(),
            entries,
            warnings,
        }
    }

    #[test]
    fn reports_added_removed_modified_and_unchanged_files() {
        let before = report(
            vec![
                entry("keep.bin", &"a".repeat(64), 10),
                entry("change.bin", &"b".repeat(64), 20),
                entry("remove.bin", &"c".repeat(64), 30),
            ],
            vec![],
        );
        let after = report(
            vec![
                entry("keep.bin", &"a".repeat(64), 10),
                entry("change.bin", &"d".repeat(64), 21),
                entry("add.bin", &"e".repeat(64), 40),
            ],
            vec![],
        );

        let diff = compare_snapshots(&before, &after);
        assert_eq!(diff.unchanged_files, 1);
        assert_eq!(
            diff.added.iter().map(|item| item.relative_path.as_str()).collect::<Vec<_>>(),
            ["add.bin"]
        );
        assert_eq!(
            diff.removed.iter().map(|item| item.relative_path.as_str()).collect::<Vec<_>>(),
            ["remove.bin"]
        );
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].path, "change.bin");
        assert!(diff.complete);
    }

    #[test]
    fn marks_comparison_incomplete_when_either_scan_has_warnings() {
        let warning = ScanWarning {
            path: "locked.dat".to_owned(),
            message: "permission denied".to_owned(),
        };
        let before = report(vec![], vec![warning]);
        let after = report(vec![], vec![]);

        let diff = compare_snapshots(&before, &after);
        assert!(!diff.complete);
        assert_eq!(diff.before_warnings.len(), 1);
    }

    #[test]
    fn identical_snapshots_have_no_changes() {
        let files = vec![entry("data/file.bin", &"f".repeat(64), 128)];
        let before = report(files.clone(), vec![]);
        let after = report(files, vec![]);

        let diff = compare_snapshots(&before, &after);
        assert_eq!(diff.unchanged_files, 1);
        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());
        assert!(diff.modified.is_empty());
    }
}
