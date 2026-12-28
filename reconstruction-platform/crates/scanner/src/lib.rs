//! Safe, bounded game-installation discovery and file inventory.
//! The scanner never follows symbolic links and hashes files incrementally.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, env, fs, io::{self, Read}, path::{Path, PathBuf}};
use thiserror::Error;

const HASH_BUFFER_SIZE: usize = 1024 * 1024;
const DEFAULT_MAX_FILES: usize = 1_000_000;
const DEFAULT_MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InstallSource { Steam, Epic, Gog, Standalone, UserSelected }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GameCandidate {
    pub source: InstallSource,
    pub name: String,
    pub install_path: PathBuf,
    pub platform_id: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanOptions { pub max_files: usize, pub max_depth: usize }

impl Default for ScanOptions {
    fn default() -> Self { Self { max_files: DEFAULT_MAX_FILES, max_depth: DEFAULT_MAX_DEPTH } }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileSignature {
    UnityFs, GodotPck, RageRpf2, RageRpf3, RageRpf7, Gta4ImgV3, ValveVpk, BethesdaBsa, BethesdaBa2, QuakePack, Wad,
    Zip, SevenZip, Rar, Gzip, Zstandard, Sqlite, Pe, Elf, MachO, JavaClass,
    WebAssembly, Png, Jpeg, Gif, Bmp, Tiff, Dds, Glb, Mp4, Flac, Fsb, Ogg, Riff,
    Unknown,
}

fn detect_signature(header: &[u8]) -> FileSignature {
    if header.starts_with(b"UnityFS") || header.starts_with(b"UnityWeb") || header.starts_with(b"UnityRaw") {
        FileSignature::UnityFs
    } else if header.starts_with(b"GDPC") {
        FileSignature::GodotPck
    } else if header.starts_with(b"RPF2") {
        FileSignature::RageRpf2
    } else if header.starts_with(b"RPF3") {
        FileSignature::RageRpf3
    } else if header.starts_with(b"RPF7") {
        FileSignature::RageRpf7
    } else if header.starts_with(&[0x52, 0x2A, 0x4E, 0xA9]) {
        FileSignature::Gta4ImgV3
    } else if header.starts_with(&[0x34, 0x12, 0xAA, 0x55]) {
        FileSignature::ValveVpk
    } else if header.starts_with(b"BSA\0") {
        FileSignature::BethesdaBsa
    } else if header.starts_with(b"BTDX") {
        FileSignature::BethesdaBa2
    } else if header.starts_with(b"PACK") {
        FileSignature::QuakePack
    } else if header.starts_with(b"IWAD") || header.starts_with(b"PWAD") {
        FileSignature::Wad
    } else if header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06") || header.starts_with(b"PK\x07\x08") {
        FileSignature::Zip
    } else if header.starts_with(b"7z\xBC\xAF\x27\x1C") {
        FileSignature::SevenZip
    } else if header.starts_with(b"Rar!\x1A\x07") {
        FileSignature::Rar
    } else if header.starts_with(b"\x1F\x8B") {
        FileSignature::Gzip
    } else if header.starts_with(b"\x28\xB5\x2F\xFD") {
        FileSignature::Zstandard
    } else if header.starts_with(b"SQLite format 3\0") {
        FileSignature::Sqlite
    } else if header.starts_with(b"MZ") {
        FileSignature::Pe
    } else if header.starts_with(b"\x7FELF") {
        FileSignature::Elf
    } else if header.starts_with(b"\xFE\xED\xFA\xCE") || header.starts_with(b"\xFE\xED\xFA\xCF")
        || header.starts_with(b"\xCE\xFA\xED\xFE") || header.starts_with(b"\xCF\xFA\xED\xFE") {
        FileSignature::MachO
    } else if header.starts_with(b"\xCA\xFE\xBA\xBE") {
        FileSignature::JavaClass
    } else if header.starts_with(b"\0asm") {
        FileSignature::WebAssembly
    } else if header.starts_with(b"\x89PNG\r\n\x1A\n") {
        FileSignature::Png
    } else if header.starts_with(b"\xFF\xD8\xFF") {
        FileSignature::Jpeg
    } else if header.starts_with(b"GIF87a") || header.starts_with(b"GIF89a") {
        FileSignature::Gif
    } else if header.starts_with(b"BM") {
        FileSignature::Bmp
    } else if header.starts_with(b"II*\0") || header.starts_with(b"MM\0*") {
        FileSignature::Tiff
    } else if header.starts_with(b"DDS ") {
        FileSignature::Dds
    } else if header.starts_with(b"glTF") {
        FileSignature::Glb
    } else if header.len() >= 8 && &header[4..8] == b"ftyp" {
        FileSignature::Mp4
    } else if header.starts_with(b"fLaC") {
        FileSignature::Flac
    } else if header.starts_with(b"FSB5") {
        FileSignature::Fsb
    } else if header.starts_with(b"OggS") {
        FileSignature::Ogg
    } else if header.starts_with(b"RIFF") {
        FileSignature::Riff
    } else {
        FileSignature::Unknown
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileKind { Executable, Archive, Asset, Script, Configuration, Save, Unknown }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InventoryEntry {
    /// Slash-separated path relative to the selected installation root.
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub kind: FileKind,
    /// Format identified from the first bytes, independent of the file extension.
    pub signature: FileSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanWarning { pub path: String, pub message: String }

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InventoryReport {
    pub root: PathBuf,
    pub files_scanned: usize,
    pub total_bytes: u64,
    pub entries: Vec<InventoryEntry>,
    pub warnings: Vec<ScanWarning>,
}

#[derive(Debug, Error)]
pub enum ScannerError {
    #[error("installation path does not exist: {0}")]
    MissingRoot(PathBuf),
    #[error("installation root is not a directory: {0}")]
    NotDirectory(PathBuf),
    #[error("maximum file count reached ({0}); inventory is incomplete")]
    FileLimit(usize),
    #[error("I/O error at {path}: {source}")]
    Io { path: PathBuf, #[source] source: io::Error },
    #[error("failed to serialize discovery result: {0}")]
    Json(#[from] serde_json::Error),
}

fn io_error(path: &Path, source: io::Error) -> ScannerError {
    ScannerError::Io { path: path.to_path_buf(), source }
}

fn normalized_relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).unwrap_or(path).components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>().join("/")
}

fn classify(path: &Path) -> FileKind {
    let extension = path.extension().and_then(|v| v.to_str()).unwrap_or("").to_ascii_lowercase();
    match extension.as_str() {
        "exe" | "dll" | "so" | "dylib" | "bin" => FileKind::Executable,
        "zip" | "7z" | "rar" | "pak" | "pck" | "rpf" | "img" | "bundle" | "assets" | "arc" | "dat" | "wad" | "vpk" | "ba2" | "bsa" => FileKind::Archive,
        "png" | "jpg" | "jpeg" | "dds" | "ktx" | "ktx2" | "tga" | "bmp" | "webp" | "fbx" | "obj" | "gltf" | "glb" | "mesh" | "wav" | "ogg" | "mp3" | "bank" | "wem" => FileKind::Asset,
        "lua" | "py" | "js" | "ts" | "cs" | "cpp" | "c" | "h" | "rs" | "nut" | "as" => FileKind::Script,
        "ini" | "cfg" | "conf" | "toml" | "json" | "xml" | "yaml" | "yml" | "vdf" => FileKind::Configuration,
        "sav" | "save" | "profile" => FileKind::Save,
        _ => FileKind::Unknown,
    }
}

fn hash_file(path: &Path) -> Result<(u64, String, FileSignature), ScannerError> {
    let mut file = fs::File::open(path).map_err(|e| io_error(path, e))?;
    let mut hasher = Sha256::new();
    let mut header = [0_u8; 16];
    let header_len = file.read(&mut header).map_err(|e| io_error(path, e))?;
    let signature = detect_signature(&header[..header_len]);
    hasher.update(&header[..header_len]);
    let mut buffer = vec![0_u8; HASH_BUFFER_SIZE];
    let mut size = header_len as u64;
    loop {
        let read = file.read(&mut buffer).map_err(|e| io_error(path, e))?;
        if read == 0 { break; }
        size = size.saturating_add(read as u64);
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok((size, hex, signature))
}

/// Inventory a game directory without following symbolic links.
/// Unreadable entries become warnings. Hitting the file limit is a hard error.
pub fn scan_installation(root: impl AsRef<Path>, options: &ScanOptions) -> Result<InventoryReport, ScannerError> {
    let requested_root = root.as_ref();
    if !requested_root.exists() { return Err(ScannerError::MissingRoot(requested_root.to_path_buf())); }
    let root = fs::canonicalize(requested_root).map_err(|e| io_error(requested_root, e))?;
    let root_metadata = fs::symlink_metadata(&root).map_err(|e| io_error(&root, e))?;
    if !root_metadata.is_dir() { return Err(ScannerError::NotDirectory(root)); }

    let mut report = InventoryReport { root: root.clone(), files_scanned: 0, total_bytes: 0, entries: Vec::new(), warnings: Vec::new() };
    let mut pending = vec![(root.clone(), 0_usize)];
    let mut files_seen = 0_usize;
    while let Some((directory, depth)) = pending.pop() {
        let read_dir = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) => {
                report.warnings.push(ScanWarning { path: normalized_relative(&root, &directory), message: error.to_string() });
                continue;
            }
        };
        let mut children = Vec::new();
        for entry in read_dir {
            match entry {
                Ok(entry) => children.push(entry.path()),
                Err(error) => report.warnings.push(ScanWarning { path: normalized_relative(&root, &directory), message: error.to_string() }),
            }
        }
        children.sort();
        for path in children.into_iter().rev() {
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) => {
                    report.warnings.push(ScanWarning { path: normalized_relative(&root, &path), message: error.to_string() });
                    continue;
                }
            };
            if metadata.file_type().is_symlink() { continue; }
            if metadata.is_dir() {
                if depth < options.max_depth { pending.push((path, depth + 1)); }
                else { report.warnings.push(ScanWarning { path: normalized_relative(&root, &path), message: format!("maximum traversal depth ({}) reached", options.max_depth) }); }
                continue;
            }
            if !metadata.is_file() { continue; }
            // Count encountered regular files before opening them: unreadable files
            // must not let a hostile or damaged tree bypass the configured limit.
            files_seen = files_seen.saturating_add(1);
            if files_seen > options.max_files {
                return Err(ScannerError::FileLimit(options.max_files));
            }
            match hash_file(&path) {
                Ok((size_bytes, sha256, signature)) => {
                    report.files_scanned += 1;
                    report.total_bytes = report.total_bytes.saturating_add(size_bytes);
                    report.entries.push(InventoryEntry { relative_path: normalized_relative(&root, &path), size_bytes, sha256, kind: classify(&path), signature });
                }
                Err(error) => report.warnings.push(ScanWarning { path: normalized_relative(&root, &path), message: error.to_string() }),
            }
        }
    }
    report.entries.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(report)
}

fn env_path(variable: &str) -> Option<PathBuf> {
    env::var_os(variable).map(PathBuf::from).filter(|path| path.is_dir())
}
fn home_dir() -> Option<PathBuf> { env_path(if cfg!(windows) { "USERPROFILE" } else { "HOME" }) }
fn push_existing_unique(paths: &mut BTreeSet<PathBuf>, path: PathBuf) {
    if path.is_dir() { if let Ok(canonical) = fs::canonicalize(path) { paths.insert(canonical); } }
}

fn steam_roots() -> BTreeSet<PathBuf> {
    let mut roots = BTreeSet::new();
    #[cfg(windows)] {
        if let Some(p) = env_path("PROGRAMFILES(X86)") { push_existing_unique(&mut roots, p.join("Steam")); }
        if let Some(p) = env_path("PROGRAMFILES") { push_existing_unique(&mut roots, p.join("Steam")); }
    }
    #[cfg(target_os = "linux")] if let Some(home) = home_dir() {
        push_existing_unique(&mut roots, home.join(".steam/steam"));
        push_existing_unique(&mut roots, home.join(".local/share/Steam"));
    }
    #[cfg(target_os = "macos")] if let Some(home) = home_dir() {
        push_existing_unique(&mut roots, home.join("Library/Application Support/Steam"));
    }
    roots
}

fn steam_library_paths(steam_root: &Path) -> BTreeSet<PathBuf> {
    let mut libraries = BTreeSet::new();
    push_existing_unique(&mut libraries, steam_root.to_path_buf());
    let config = steam_root.join("steamapps/libraryfolders.vdf");
    let Ok(text) = fs::read_to_string(config) else { return libraries; };
    for line in text.lines() {
        if !line.contains("\"path\"") { continue; }
        let Some((_, value)) = line.split_once("\"path\"") else { continue; };
        let Some(start) = value.find('"') else { continue; };
        let remainder = &value[start + 1..];
        let Some(end) = remainder.find('"') else { continue; };
        push_existing_unique(&mut libraries, PathBuf::from(&remainder[..end]));
    }
    libraries
}

fn quoted_value(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        if !line.contains(&format!("\"{key}\"")) { continue; }
        let (_, value) = line.split_once(&format!("\"{key}\""))?;
        let start = value.find('"')?;
        let remainder = &value[start + 1..];
        let end = remainder.find('"')?;
        return Some(remainder[..end].to_string());
    }
    None
}

fn discover_steam(candidates: &mut Vec<GameCandidate>) {
    for steam_root in steam_roots() {
        for library in steam_library_paths(&steam_root) {
            let steamapps = library.join("steamapps");
            let Ok(entries) = fs::read_dir(&steamapps) else { continue; };
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(file_name) = path.file_name().and_then(|v| v.to_str()) else { continue; };
                if !file_name.starts_with("appmanifest_") || path.extension().and_then(|e| e.to_str()) != Some("acf") { continue; }
                let Ok(text) = fs::read_to_string(&path) else { continue; };
                let Some(app_id) = quoted_value(&text, "appid") else { continue; };
                let name = quoted_value(&text, "name").unwrap_or_else(|| format!("Steam App {app_id}"));
                let install_dir = quoted_value(&text, "installdir").unwrap_or_else(|| name.clone());
                let install_path = steamapps.join("common").join(install_dir);
                if install_path.is_dir() {
                    candidates.push(GameCandidate { source: InstallSource::Steam, name, install_path, platform_id: Some(app_id), version: quoted_value(&text, "buildid") });
                }
            }
        }
    }
}

fn discover_epic(candidates: &mut Vec<GameCandidate>) {
    let mut roots = BTreeSet::new();
    #[cfg(windows)] if let Some(data) = env_path("PROGRAMDATA") {
        push_existing_unique(&mut roots, data.join("Epic/EpicGamesLauncher/Data/Manifests"));
    }
    #[cfg(target_os = "linux")] if let Some(home) = home_dir() {
        push_existing_unique(&mut roots, home.join(".config/heroic/legendaryConfig/metadata"));
    }
    for root in roots {
        let Ok(entries) = fs::read_dir(root) else { continue; };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("item") { continue; }
            let Ok(text) = fs::read_to_string(&path) else { continue; };
            let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else { continue; };
            let install_path = json.get("InstallLocation").and_then(serde_json::Value::as_str).map(PathBuf::from);
            let Some(install_path) = install_path.filter(|p| p.is_dir()) else { continue; };
            let name = json.get("DisplayName").and_then(serde_json::Value::as_str)
                .or_else(|| json.get("AppName").and_then(serde_json::Value::as_str)).unwrap_or("Epic Games title").to_string();
            candidates.push(GameCandidate {
                source: InstallSource::Epic, name, install_path,
                platform_id: json.get("AppName").and_then(serde_json::Value::as_str).map(str::to_string),
                version: json.get("AppVersion").and_then(serde_json::Value::as_str).map(str::to_string),
            });
        }
    }
}

fn discover_gog(candidates: &mut Vec<GameCandidate>) {
    let mut roots = BTreeSet::new();
    #[cfg(windows)] {
        if let Some(p) = env_path("PROGRAMFILES(X86)") { push_existing_unique(&mut roots, p.join("GOG Galaxy/Games")); }
        if let Some(p) = env_path("PROGRAMFILES") { push_existing_unique(&mut roots, p.join("GOG Galaxy/Games")); }
        if let Some(p) = env_path("PROGRAMDATA") { push_existing_unique(&mut roots, p.join("GOG.com/Games")); }
    }
    if let Some(home) = home_dir() {
        push_existing_unique(&mut roots, home.join("GOG Games"));
        push_existing_unique(&mut roots, home.join("Games/GOG"));
    }
    for root in roots {
        let Ok(entries) = fs::read_dir(&root) else { continue; };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() { continue; }
            let has_executable = fs::read_dir(&path).ok().into_iter().flatten().flatten().any(|child| {
                child.path().extension().is_some_and(|ext| ext.to_string_lossy().eq_ignore_ascii_case("exe") || ext.to_string_lossy().eq_ignore_ascii_case("sh"))
            });
            if has_executable {
                candidates.push(GameCandidate { source: InstallSource::Gog, name: path.file_name().unwrap_or_default().to_string_lossy().into_owned(), install_path: path, platform_id: None, version: None });
            }
        }
    }
}

/// Best-effort discovery from local platform manifests. Manual folder selection
/// remains available through scan_installation for standalone installations.
pub fn discover_installations() -> Vec<GameCandidate> {
    let mut candidates = Vec::new();
    discover_steam(&mut candidates);
    discover_epic(&mut candidates);
    discover_gog(&mut candidates);
    let mut seen = BTreeSet::new();
    candidates.retain(|candidate| {
        let path = fs::canonicalize(&candidate.install_path).unwrap_or_else(|_| candidate.install_path.clone());
        seen.insert(path)
    });
    candidates.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn classifies_common_game_file_types() {
        assert_eq!(classify(Path::new("Data/texture.DDS")), FileKind::Asset);
        assert_eq!(classify(Path::new("bin/game.exe")), FileKind::Executable);
        assert_eq!(classify(Path::new("Data/archive.pak")), FileKind::Archive);
        assert_eq!(classify(Path::new("scripts/main.lua")), FileKind::Script);
    }
    #[test]
    fn detects_container_and_asset_signatures_without_trusting_extensions() {
        let cases: &[(&[u8], FileSignature)] = &[
            (b"UnityFS\0", FileSignature::UnityFs),
            (b"GDPC\0", FileSignature::GodotPck),
            (b"RPF7", FileSignature::RageRpf7),
            (&[0x34, 0x12, 0xAA, 0x55], FileSignature::ValveVpk),
            (b"BSA\0", FileSignature::BethesdaBsa),
            (b"BTDX", FileSignature::BethesdaBa2),
            (b"PACK", FileSignature::QuakePack),
            (b"PWAD", FileSignature::Wad),
            (b"PK\x03\x04", FileSignature::Zip),
            (b"7z\xBC\xAF\x27\x1C", FileSignature::SevenZip),
            (b"Rar!\x1A\x07", FileSignature::Rar),
            (b"\x1F\x8B", FileSignature::Gzip),
            (b"\x28\xB5\x2F\xFD", FileSignature::Zstandard),
            (b"SQLite format 3\0", FileSignature::Sqlite),
            (b"MZ", FileSignature::Pe),
            (b"\x7FELF", FileSignature::Elf),
            (b"\xCA\xFE\xBA\xBE", FileSignature::JavaClass),
            (b"\0asm", FileSignature::WebAssembly),
            (b"\x89PNG\r\n\x1A\n", FileSignature::Png),
            (b"\xFF\xD8\xFF", FileSignature::Jpeg),
            (b"GIF89a", FileSignature::Gif),
            (b"BM", FileSignature::Bmp),
            (b"II*\0", FileSignature::Tiff),
            (b"DDS ", FileSignature::Dds),
            (b"glTF", FileSignature::Glb),
            (b"\0\0\0\x18ftyp", FileSignature::Mp4),
            (b"fLaC", FileSignature::Flac),
            (b"FSB5", FileSignature::Fsb),
            (b"OggS", FileSignature::Ogg),
            (b"RIFF", FileSignature::Riff),
        ];
        for (bytes, expected) in cases {
            assert_eq!(detect_signature(bytes), *expected, "signature for {bytes:?}");
        }
        assert_eq!(detect_signature(b"not a known file format"), FileSignature::Unknown);
    }

    #[test]
    fn detects_rockstar_rpf7_signature_independently_of_extension() {
        assert_eq!(detect_signature(b"RPF2"), FileSignature::RageRpf2);
        assert_eq!(detect_signature(b"RPF3"), FileSignature::RageRpf3);
        assert_eq!(detect_signature(b"RPF7"), FileSignature::RageRpf7);
        assert_eq!(detect_signature(&[0x52, 0x2A, 0x4E, 0xA9]), FileSignature::Gta4ImgV3);
        assert_eq!(classify(Path::new("pc/models/cdimages/vehicles.img")), FileKind::Archive);
        assert_eq!(detect_signature(b"not an rpf archive"), FileSignature::Unknown);
        assert_eq!(classify(Path::new("data/common.rpf")), FileKind::Archive);
    }

    #[test] fn relative_paths_use_forward_slashes() {
        let root = Path::new("C:/Games/Test");
        let file = Path::new("C:/Games/Test/Data/file.pak");
        assert_eq!(normalized_relative(root, file), "Data/file.pak");
    }
    #[test] fn default_scan_limits_are_bounded() {
        let options = ScanOptions::default();
        assert_eq!(options.max_files, DEFAULT_MAX_FILES);
        assert_eq!(options.max_depth, DEFAULT_MAX_DEPTH);
    }
    #[test]
    fn inventory_hashes_files_and_respects_limits() {
        use std::fs;

        let root = std::env::temp_dir().join(format!(
            "reconstruction-scanner-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("Data")).unwrap();
        fs::write(root.join("Data/readme.txt"), b"abc").unwrap();

        let report = scan_installation(&root, &ScanOptions::default()).unwrap();
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.total_bytes, 3);
        assert_eq!(report.entries[0].relative_path, "Data/readme.txt");
        assert_eq!(
            report.entries[0].sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let limited = ScanOptions { max_files: 0, max_depth: DEFAULT_MAX_DEPTH };
        assert!(matches!(scan_installation(&root, &limited), Err(ScannerError::FileLimit(0))));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn inventory_does_not_follow_symbolic_links() {
        use std::{fs, os::unix::fs::symlink};

        let root = std::env::temp_dir().join(format!(
            "reconstruction-scanner-symlink-test-{}",
            std::process::id()
        ));
        let outside = root.with_extension("outside");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_file(&outside);
        fs::create_dir_all(&root).unwrap();
        fs::write(&outside, b"outside").unwrap();
        symlink(&outside, root.join("linked-file")).unwrap();

        let report = scan_installation(&root, &ScanOptions::default()).unwrap();
        assert_eq!(report.files_scanned, 0);
        fs::remove_dir_all(root).unwrap();
        fs::remove_file(outside).unwrap();
    }

}
