//! Build a deterministic, local-only handoff manifest for an external asset agent.
//! This binary never modifies source assets and deliberately excludes audio.

use clap::Parser;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Debug, Parser)]
#[command(about = "Index extracted game assets for an independent AI asset worker")]
struct Args {
    /// Root directory containing already-extracted, readable assets.
    #[arg(long)]
    input: PathBuf,
    /// New JSON manifest path. It must not already exist and must be outside --input.
    #[arg(long)]
    output: PathBuf,
    /// Maximum number of files to inspect.
    #[arg(long, default_value_t = 500_000)]
    max_files: usize,
    /// Maximum size of one file to hash (bytes).
    #[arg(long, default_value_t = 1_073_741_824)]
    max_file_bytes: u64,
}

#[derive(Debug, Serialize)]
struct Manifest {
    schema: &'static str,
    source_root: String,
    policy: Policy,
    totals: Totals,
    assets: Vec<Asset>,
}

#[derive(Debug, Serialize)]
struct Policy {
    originals_are_read_only: bool,
    audio_included: bool,
    encrypted_or_opaque_files_are_decoded: bool,
    note: &'static str,
}

#[derive(Debug, Default, Serialize)]
struct Totals {
    indexed: usize,
    skipped_audio: usize,
    skipped_too_large: usize,
    skipped_unsupported_file_type: usize,
}

#[derive(Debug, Serialize)]
struct Asset {
    relative_path: String,
    size_bytes: u64,
    sha256: String,
    kind: &'static str,
    extension: Option<String>,
    suggested_working_format: &'static str,
}

fn classify(path: &Path) -> (&'static str, &'static str, bool) {
    let ext = path.extension().and_then(|v| v.to_str()).unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "wav" | "mp3" | "ogg" | "flac" | "wem" | "awc" | "bnk" | "ivaud" => ("audio", "excluded", true),
        "png" | "jpg" | "jpeg" | "tga" | "dds" | "bmp" | "webp" | "ktx" | "ktx2" => ("texture", "png-or-exr", false),
        "wtd" => ("rockstar_texture_dictionary", "png-or-exr", false),
        "glb" | "gltf" | "obj" | "fbx" | "dae" | "wdr" | "wdd" | "wft" => ("model", "glb", false),
        "col" | "collision" => ("collision", "json-or-glb", false),
        "dat" | "xml" | "json" | "ini" | "meta" | "ymt" | "ymap" | "ytyp" => ("structured_data", "json-or-xml", false),
        "rpf" | "img" => ("archive_or_container", "extract-before-ai-processing", false),
        "bin" | "raw" => ("opaque_binary", "identify-before-conversion", false),
        _ => ("unknown", "identify-before-conversion", false),
    }
}

fn hash_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 { break; }
        hasher.update(&buffer[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn visit(
    root: &Path,
    dir: &Path,
    args: &Args,
    assets: &mut Vec<Asset>,
    totals: &mut Totals,
) -> io::Result<()> {
    let mut entries = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() { continue; }
        if metadata.is_dir() {
            visit(root, &path, args, assets, totals)?;
            continue;
        }
        if !metadata.is_file() { continue; }
        if assets.len() + totals.skipped_audio + totals.skipped_too_large >= args.max_files {
            return Err(io::Error::new(io::ErrorKind::Other, "file limit reached; increase --max-files"));
        }
        let (kind, suggested_working_format, audio) = classify(&path);
        if audio {
            totals.skipped_audio += 1;
            continue;
        }
        if metadata.len() > args.max_file_bytes {
            totals.skipped_too_large += 1;
            continue;
        }
        let relative = path.strip_prefix(root).unwrap_or(&path);
        let relative_path = relative.to_string_lossy().replace('\\', "/");
        let extension = path.extension().and_then(|v| v.to_str()).map(str::to_ascii_lowercase);
        assets.push(Asset {
            relative_path,
            size_bytes: metadata.len(),
            sha256: hash_file(&path)?,
            kind,
            extension,
            suggested_working_format,
        });
        if kind == "unknown" { totals.skipped_unsupported_file_type += 1; }
    }
    Ok(())
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let root = fs::canonicalize(&args.input)?;
    if !root.is_dir() { return Err("--input must be a directory".into()); }
    if args.max_files == 0 || args.max_file_bytes == 0 {
        return Err("--max-files and --max-file-bytes must be greater than zero".into());
    }
    let output_parent = args.output.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(output_parent)?;
    let output_parent = fs::canonicalize(output_parent)?;
    let output = output_parent.join(args.output.file_name().ok_or("--output must name a file")?);
    if output.starts_with(&root) {
        return Err("--output must be outside --input so the manifest is not indexed as an asset".into());
    }
    let mut assets = Vec::new();
    let mut totals = Totals::default();
    visit(&root, &root, &args, &mut assets, &mut totals)?;
    assets.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    totals.indexed = assets.len();
    let manifest = Manifest {
        schema: "remakers.asset-handoff.v1",
        source_root: root.to_string_lossy().into_owned(),
        policy: Policy {
            originals_are_read_only: true,
            audio_included: false,
            encrypted_or_opaque_files_are_decoded: false,
            note: "This is an inventory handoff, not a decryptor. Only feed the worker files that RemakeRS has lawfully extracted and decoded.",
        },
        totals,
        assets,
    };
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&output)?;
    use std::io::Write;
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    println!("Wrote {} assets to {}", manifest.totals.indexed, output.display());
    println!("Skipped audio: {}; oversized: {}; unknown types: {}",
        manifest.totals.skipped_audio,
        manifest.totals.skipped_too_large,
        manifest.totals.skipped_unsupported_file_type);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_is_excluded_from_the_visual_asset_pipeline() {
        for name in ["radio.awc", "speech.wav", "music.ogg", "sound.wem"] {
            assert!(classify(Path::new(name)).2, "{name}");
        }
    }

    #[test]
    fn classifies_gta4_visual_and_collision_assets() {
        assert_eq!(classify(Path::new("car.wtd")).0, "rockstar_texture_dictionary");
        assert_eq!(classify(Path::new("car.wdr")).0, "model");
        assert_eq!(classify(Path::new("road.col")).0, "collision");
        assert_eq!(classify(Path::new("building.png")).0, "texture");
    }

    #[test]
    fn unknown_formats_are_not_guessed() {
        let (kind, suggestion, audio) = classify(Path::new("mystery.payload"));
        assert_eq!(kind, "unknown");
        assert_eq!(suggestion, "identify-before-conversion");
        assert!(!audio);
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("asset handoff failed: {error}");
            ExitCode::FAILURE
        }
    }
}
