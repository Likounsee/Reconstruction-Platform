use clap::{Parser, Subcommand};
use reconstruction_binary_inspection::{inspect_binary, BinaryInspection, MAX_BINARY_SIZE};
use reconstruction_disassembly::disassemble_binary_with_dwarf_files;
use reconstruction_gta4_profile::identify_gta4_executable;
use reconstruction_ghidra_bridge::{decompile_with_ghidra, decompile_with_ghidra_batch, GhidraBatchConfig, GhidraConfig};
use reconstruction_analysis::{analyze_installation, build_unity_asset_graph, AnalysisReport, UnityResourceNode};
use reconstruction_footprints::{decode_playbook, SourceFootprint, TargetFootprint};
use reconstruction_formats::{decode_unity_mesh_serialized_object_with_vertex_data, encode_unity_mesh_gltf, encode_unity_mesh_gltf_with_skin, extract_godot_pck, extract_unityfs, extract_unreal_pak, inspect_container, inspect_unreal_pak_footer, inspect_unreal_pak_index, inspect_unreal_iostore_toc, extract_unreal_iostore_chunk, extract_unreal_iostore_chunk_from_report, inspect_unreal_iostore_container_header, inspect_unreal_zen_package_summary, read_unreal_zen_export_payload, read_unreal_zen_cell_export_payload, extract_gta4_img, inspect_rockstar_archive, inspect_unreal_script_objects, inspect_unity_serialized_file, read_unity_serialized_objects, read_unity_serialized_object_payload, scan_unity_object_references, ExtractionOptions, FormatInspection, UnityGltfJoint, UnityGltfNodeTransform, UnityGltfSkin};
use reconstruction_scanner::{discover_installations, scan_installation, FileSignature, InventoryReport, ScanOptions};
use std::{collections::{BTreeMap, BTreeSet, HashMap, HashSet}, fs, io::{Read, Seek, SeekFrom, Write}, path::{Component, Path, PathBuf}, process::ExitCode};

#[derive(Parser)]
#[command(name = "reconstruction-cli", version, about = "Reconstruction Platform tooling")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate a source or target Footprint TOML file.
    ValidateFootprint { path: PathBuf },
    /// Validate a binary Playbook.
    ValidatePlaybook { path: PathBuf },
    /// Inspect a PE, ELF or Mach-O executable without executing it.
    InspectBinary {
        #[arg(long)]
        path: PathBuf,
    },
    /// Identify a known GTA IV executable build and emit a read-only PE inspection report.
    IdentifyGta4 {
        #[arg(long)]
        path: PathBuf,
    },
    /// Decompile functions through a locally installed Ghidra headless analyzer.
    DecompileGhidra {
        #[arg(long)]
        path: PathBuf,
        /// Path to analyzeHeadless, analyzeHeadless.bat, or its platform executable.
        #[arg(long)]
        ghidra: PathBuf,
        /// Ghidra project directory used for the analysis.
        #[arg(long)]
        project_dir: PathBuf,
        /// New JSON output file; existing files are never overwritten.
        #[arg(long)]
        output: PathBuf,
        /// Ghidra project name.
        #[arg(long, default_value = "reconstruction")]
        project_name: String,
        /// Maximum total Ghidra process duration.
        #[arg(long, default_value_t = 3600)]
        timeout_seconds: u64,
        /// Maximum decompilation time for each function.
        #[arg(long, default_value_t = 60)]
        function_timeout_seconds: u32,
    },
    /// Scan a complete game installation, inspect every discovered executable, and decompile each supported binary with local Ghidra.
    DecompileInstallation {
        /// Root directory of the game installation.
        #[arg(long)]
        path: PathBuf,
        /// Path to Ghidra analyzeHeadless / analyzeHeadless.bat.
        #[arg(long)]
        ghidra: PathBuf,
        /// New output directory; must not already exist.
        #[arg(long)]
        output: PathBuf,
        /// Maximum Ghidra runtime for each binary.
        #[arg(long, default_value_t = 3600)]
        timeout_seconds: u64,
        /// Maximum decompilation time for each function.
        #[arg(long, default_value_t = 60)]
        function_timeout_seconds: u32,
        /// Maximum number of files to inventory.
        #[arg(long, default_value_t = 1_000_000)]
        max_files: usize,
        /// Maximum directory depth.
        #[arg(long, default_value_t = 64)]
        max_depth: usize,
    },
    /// Build a local function index, inferred call graph and reconstruction quality report from a Ghidra JSON export.
    AnalyzeGhidraExport {
        /// Local Ghidra JSON export; the file is read but never modified or uploaded.
        #[arg(long)]
        path: PathBuf,
    },
    /// Disassemble x86/x86-64 functions from a PE, ELF or Mach-O executable.
    DisassembleBinary {
        #[arg(long)]
        path: PathBuf,
        /// Optional matching DWARF split companion (.dwo or .dwp).
        #[arg(long)]
        dwarf_companion: Option<PathBuf>,
        /// Optional supplementary DWARF object linked by .debug_sup or .gnu_debugaltlink.
        #[arg(long)]
        dwarf_supplementary: Option<PathBuf>,
        /// Maximum number of decoded instructions in the report.
        #[arg(long, default_value_t = 100_000)]
        max_instructions: usize,
    },
    /// Inspect a supported game container header without extracting or decrypting it.
    InspectFormat {
        #[arg(long)]
        path: PathBuf,
    },
    /// Inspect GTA IV-era IMG V3 and Rockstar RPF archive headers with strict bounds checks.
    InspectRockstarArchive {
        #[arg(long)]
        path: PathBuf,
    },
    /// Extract ordinary, non-RSC files from an unencrypted GTA IV IMG V3 archive.
    /// The output directory must not already exist.
    ExtractGta4Img {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Inspect and validate the common footer metadata of an Unreal Engine PAK.
    InspectUnrealPak {
        #[arg(long)]
        path: PathBuf,
    },
    /// Decode and validate the classic unencrypted Unreal PAK index (versions 1–9).
    InspectUnrealPakIndex {
        #[arg(long)]
        path: PathBuf,
    },
    /// Extract stored, non-encrypted entries from a classic Unreal PAK v1–v9.
    ExtractUnrealPak {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Inspect an Unreal IoStore TOC and validate its chunk-to-UCAS map.
    InspectUnrealIoStore {
        #[arg(long)]
        path: PathBuf,
    },
    /// Extract one unencrypted IoStore chunk from its .utoc/.ucas pair by zero-based TOC index.
    ExtractUnrealIoStoreChunk {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        chunk_index: usize,
        #[arg(long)]
        output: PathBuf,
    },
    /// Extract a UE5 IoStore ContainerHeader and its base Zen packages, then emit a dependency manifest.
    AnalyzeUnrealIoStore {
        #[arg(long)]
        path: PathBuf,
        /// Additional .utoc files that may contain imported packages; repeat as needed.
        #[arg(long = "related-container")]
        related_containers: Vec<PathBuf>,
        /// New output directory; must not already exist.
        #[arg(long)]
        output: PathBuf,
    },
    /// Inspect Zen package summary, import/export maps and dependency bundles from an extracted package chunk.
    InspectUnrealZenPackage {
        #[arg(long)]
        path: PathBuf,
        /// EIoContainerHeaderVersion from the matching IoStore ContainerHeader (0–5).
        #[arg(long)]
        container_header_version: u32,
    },
    /// Extract one bounded serialized payload from a Zen regular export.
    ExtractUnrealZenExport {
        #[arg(long)] path: PathBuf,
        #[arg(long)] container_header_version: u32,
        #[arg(long)] export_index: u32,
        /// New output file; existing files are never overwritten.
        #[arg(long)] output: PathBuf,
    },
    /// Extract one bounded serialized payload from a UE 5.6 Verse Cell export.
    ExtractUnrealZenCellExport {
        #[arg(long)] path: PathBuf,
        /// EIoContainerHeaderVersion from the matching IoStore ContainerHeader (0–5).
        #[arg(long)] container_header_version: u32,
        #[arg(long)] export_index: u32,
        /// New output file; existing files are never overwritten.
        #[arg(long)] output: PathBuf,
    },
    /// Inspect an already extracted Unreal IoStore ContainerHeader chunk (versions 3–5).
    InspectUnrealContainerHeader {
        #[arg(long)]
        path: PathBuf,
    },
    /// Inspect a Unity SerializedFile header and metadata prefix.
    InspectUnitySerialized {
        #[arg(long)]
        path: PathBuf,
    },
    /// Parse Unity SerializedFile type records and object payload index (format versions 19–26).
    InspectUnityObjects {
        #[arg(long)]
        path: PathBuf,
    },
    /// Scan Unity object payloads for PPtr references using inline TypeTrees.
    InspectUnityReferences {
        #[arg(long)]
        path: PathBuf,
    },
    /// Extract one raw Unity object payload selected by PathID (maximum 256 MiB).
    ExtractUnityObject {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        path_id: i64,
        #[arg(long)]
        output: PathBuf,
    },
    /// Extract a non-encrypted Godot PCK into a new staging directory.
    ExtractFormat {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Index Unity SerializedFiles, objects and external file dependencies in an installation.
    IndexUnity {
        #[arg(long)]
        path: PathBuf,
    },
    /// Export raw serialized Unity resource objects and a JSON dependency manifest.
    ExportUnityResources {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Convert supported Unity Mesh objects directly to glTF 2.0 plus one binary buffer per Mesh.
    ExportUnityMeshes {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Export Unity Materials as normalized PBR records and link MeshRenderer assignments.
    ExportUnityMaterials {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Export normalized Unity scene hierarchies, component data and resource links as JSON.
    ExportUnityScenes {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Export bounded Unity Texture2D/AudioClip external stream payloads without decoding them.
    ExportUnityStreams {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Decode supported Unity Texture2D external streams to portable TGA images.
    ConvertUnityTextures {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Convert uncompressed PCM Unity AudioClip external streams to WAV.
    ConvertUnityAudio {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Discover locally installed games from supported platform manifests.
    Discover,
    /// Analyze a game directory, inventory its files and rank likely engine families.
    Analyze {
        /// Root directory of the original game installation.
        #[arg(long)]
        path: PathBuf,
        /// Maximum number of files to hash (safety limit).
        #[arg(long, default_value_t = 1_000_000)]
        max_files: usize,
        /// Maximum directory traversal depth (safety limit).
        #[arg(long, default_value_t = 64)]
        max_depth: usize,
    },
    /// Scan a game directory and emit a deterministic SHA-256 inventory as JSON.
    Scan {
        /// Root directory of the original game installation.
        #[arg(long)]
        path: PathBuf,
        /// Maximum number of files to hash (safety limit).
        #[arg(long, default_value_t = 1_000_000)]
        max_files: usize,
        /// Maximum directory traversal depth (safety limit).
        #[arg(long, default_value_t = 64)]
        max_depth: usize,
    },
}

#[derive(serde::Serialize)]
struct InstallationAnalysis {
    inventory: InventoryReport,
    analysis: AnalysisReport,
    binary_inspections: Vec<BinaryInspectionResult>,
}

#[derive(serde::Serialize)]
struct BinaryInspectionResult {
    relative_path: String,
    inspection: Option<BinaryInspection>,
    error: Option<String>,
}

const MAX_BINARIES_PER_INSTALLATION: usize = 128;
const MAX_TOTAL_BINARY_BYTES: u64 = 1024 * 1024 * 1024;

fn inspect_installation_binaries(inventory: &InventoryReport) -> Vec<BinaryInspectionResult> {
    let mut results = Vec::new();
    let mut total_bytes = 0_u64;

    for entry in &inventory.entries {
        if !matches!(
            entry.signature,
            FileSignature::Pe | FileSignature::Elf | FileSignature::MachO
        ) {
            continue;
        }

        if results.len() >= MAX_BINARIES_PER_INSTALLATION {
            results.push(BinaryInspectionResult {
                relative_path: entry.relative_path.clone(),
                inspection: None,
                error: Some(format!(
                    "binary inspection cap ({MAX_BINARIES_PER_INSTALLATION}) reached"
                )),
            });
            break;
        }

        if entry.size_bytes > MAX_BINARY_SIZE {
            results.push(BinaryInspectionResult {
                relative_path: entry.relative_path.clone(),
                inspection: None,
                error: Some(format!(
                    "binary exceeds per-file limit ({MAX_BINARY_SIZE} bytes)"
                )),
            });
            continue;
        }

        if total_bytes.saturating_add(entry.size_bytes) > MAX_TOTAL_BINARY_BYTES {
            results.push(BinaryInspectionResult {
                relative_path: entry.relative_path.clone(),
                inspection: None,
                error: Some(format!(
                    "installation binary-analysis budget ({MAX_TOTAL_BINARY_BYTES} bytes) reached"
                )),
            });
            break;
        }

        total_bytes = total_bytes.saturating_add(entry.size_bytes);
        let path = inventory.root.join(&entry.relative_path);
        match inspect_binary(&path) {
            Ok(mut inspection) => {
                inspection.path = entry.relative_path.clone();
                results.push(BinaryInspectionResult {
                    relative_path: entry.relative_path.clone(),
                    inspection: Some(inspection),
                    error: None,
                });
            }
            Err(error) => results.push(BinaryInspectionResult {
                relative_path: entry.relative_path.clone(),
                inspection: None,
                error: Some(error.to_string()),
            }),
        }
    }

    results
}

#[derive(serde::Serialize)]
struct InstallationDecompilationItem {
    relative_path: String,
    pseudocode_file: Option<String>,
    functions_decompiled: usize,
    functions_failed: usize,
    elapsed_ms: Option<u128>,
    error: Option<String>,
}

fn decompile_installation(
    root: &Path,
    ghidra: &Path,
    output: &Path,
    timeout_seconds: u64,
    function_timeout_seconds: u32,
    max_files: usize,
    max_depth: usize,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    const GHIDRA_BATCH_SIZE: usize = 4;
    if output.exists() {
        return Err(format!("output directory already exists: {}", output.display()).into());
    }
    if !ghidra.is_file() {
        return Err(format!("Ghidra headless executable does not exist: {}", ghidra.display()).into());
    }

    let inventory = scan_installation(root, &ScanOptions { max_files, max_depth })?;
    let analysis = analyze_installation(&inventory);
    let binary_inspections = inspect_installation_binaries(&inventory);
    let mut binaries = inventory.entries.iter()
        .filter(|entry| matches!(entry.signature, FileSignature::Pe | FileSignature::Elf | FileSignature::MachO))
        .collect::<Vec<_>>();
    // Prioritize the game's own executable and root-level modules. Hidden
    // vendor runtimes (for example RTX Remix's .trex directory) come last.
    binaries.sort_by_key(|entry| {
        let path = Path::new(&entry.relative_path);
        let name = path.file_name().and_then(|value| value.to_str()).unwrap_or_default();
        let lower_name = name.to_ascii_lowercase();
        let depth = path.components().count();
        let is_trex = path.components().any(|component|
            component.as_os_str().to_string_lossy().eq_ignore_ascii_case(".trex"));
        let rank = if lower_name == "gtaiv.exe" {
            0_u8
        } else if lower_name == "launchgtaiv.exe" {
            1
        } else if depth <= 1 && lower_name.ends_with(".exe") {
            2
        } else if depth <= 1 && lower_name.ends_with(".dll") {
            3
        } else if depth <= 1 && lower_name.ends_with(".asi") {
            4
        } else if is_trex {
            6
        } else {
            5
        };
        (rank, depth, entry.relative_path.to_ascii_lowercase())
    });

    fs::create_dir_all(output)?;
    let decompiled_dir = output.join("decompiled");
    let project_dir = output.join("ghidra-projects");
    fs::create_dir(&decompiled_dir)?;
    fs::create_dir(&project_dir)?;

    let mut items: Vec<Option<InstallationDecompilationItem>> =
        std::iter::repeat_with(|| None).take(binaries.len()).collect();
    let mut eligible = Vec::new();
    let mut total_bytes = 0_u64;
    let mut skipped_by_count = 0_usize;

    for (index, entry) in binaries.iter().enumerate() {
        if index >= MAX_BINARIES_PER_INSTALLATION {
            skipped_by_count = binaries.len().saturating_sub(index);
            break;
        }
        if entry.size_bytes > MAX_BINARY_SIZE {
            items[index] = Some(InstallationDecompilationItem {
                relative_path: entry.relative_path.clone(), pseudocode_file: None,
                functions_decompiled: 0, functions_failed: 0, elapsed_ms: None,
                error: Some(format!("binary exceeds per-file limit ({MAX_BINARY_SIZE} bytes)")),
            });
            continue;
        }
        if total_bytes.saturating_add(entry.size_bytes) > MAX_TOTAL_BINARY_BYTES {
            items[index] = Some(InstallationDecompilationItem {
                relative_path: entry.relative_path.clone(), pseudocode_file: None,
                functions_decompiled: 0, functions_failed: 0, elapsed_ms: None,
                error: Some(format!("aggregate binary-analysis budget ({MAX_TOTAL_BINARY_BYTES} bytes) reached")),
            });
            skipped_by_count = binaries.len().saturating_sub(index + 1);
            break;
        }
        total_bytes = total_bytes.saturating_add(entry.size_bytes);
        eligible.push((index, inventory.root.join(&entry.relative_path)));
    }

    let mut batch_errors = HashMap::<usize, String>::new();
    for (batch_index, batch) in eligible.chunks(GHIDRA_BATCH_SIZE).enumerate() {
        let batch_paths = batch.iter().map(|(_, path)| path.clone()).collect::<Vec<_>>();
        let batch_timeout = timeout_seconds
            .saturating_mul(batch.len() as u64)
            .clamp(1, 86_400);
        let log_path = decompiled_dir.join(format!("ghidra-batch-{batch_index:03}.log"));
        let result = decompile_with_ghidra_batch(GhidraBatchConfig {
            binaries: batch_paths,
            analyze_headless: ghidra.to_path_buf(),
            project_dir: project_dir.clone(),
            project_name: format!("remakers_batch_{batch_index:03}"),
            output_dir: decompiled_dir.clone(),
            log_file: log_path.clone(),
            timeout_seconds: batch_timeout,
            function_timeout_seconds,
        });
        if let Err(error) = result {
            for (index, _) in batch {
                batch_errors.insert(*index, format!("{error}; Ghidra log: {}", log_path.display()));
            }
        }
    }

    // The post-script writes one JSON per imported program. Resolve the original
    // input path from the JSON rather than guessing from a potentially duplicate
    // executable filename.
    let mut exported = HashMap::<String, (String, usize, usize, Option<u128>)>::new();
    for entry in fs::read_dir(&decompiled_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") { continue; }
        let file = match fs::File::open(&path) { Ok(file) => file, Err(_) => continue };
        let report: serde_json::Value = match serde_json::from_reader(file) { Ok(value) => value, Err(_) => continue };
        let source_path = match report.get("source_path").and_then(serde_json::Value::as_str) {
            Some(value) => value,
            None => continue,
        };
        let source_key = fs::canonicalize(source_path).unwrap_or_else(|_| PathBuf::from(source_path))
            .to_string_lossy().to_string();
        let function_count = report.get("function_count").and_then(serde_json::Value::as_u64).unwrap_or(0) as usize;
        let failed_count = report.get("failed_functions").and_then(serde_json::Value::as_u64).unwrap_or(0) as usize;
        let elapsed = report.get("elapsed_ms").and_then(serde_json::Value::as_u64).map(u128::from);
        let file_name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default().to_owned();
        exported.insert(source_key, (file_name, function_count, failed_count, elapsed));
    }

    for (index, binary_path) in &eligible {
        let source_key = fs::canonicalize(binary_path).unwrap_or_else(|_| binary_path.clone())
            .to_string_lossy().to_string();
        if let Some((file_name, function_count, failed_count, elapsed_ms)) = exported.get(&source_key) {
            items[*index] = Some(InstallationDecompilationItem {
                relative_path: binaries[*index].relative_path.clone(),
                pseudocode_file: Some(format!("decompiled/{file_name}")),
                functions_decompiled: function_count.saturating_sub(*failed_count),
                functions_failed: *failed_count,
                elapsed_ms: *elapsed_ms,
                error: None,
            });
        } else {
            items[*index] = Some(InstallationDecompilationItem {
                relative_path: binaries[*index].relative_path.clone(), pseudocode_file: None,
                functions_decompiled: 0, functions_failed: 0, elapsed_ms: None,
                error: Some(batch_errors.get(index).cloned().unwrap_or_else(||
                    "Ghidra finished without exporting a JSON report for this binary".to_owned())),
            });
        }
    }

    let items = items.into_iter().flatten().collect::<Vec<_>>();
    let successful = items.iter().filter(|item| item.pseudocode_file.is_some()).count();
    let report = serde_json::json!({
        "schema_version": 1,
        "root": inventory.root,
        "engine_analysis": analysis,
        "inventory": inventory,
        "binary_inspections": binary_inspections,
        "decompilation": {
            "backend": "Ghidra headless (batched imports)",
            "binary_priority": "GTAIV.exe, root executables and modules first; nested vendor runtimes last",
            "batch_size": GHIDRA_BATCH_SIZE,
            "batch_count": eligible.len().div_ceil(GHIDRA_BATCH_SIZE),
            "diagnostic_logs": (0..eligible.len().div_ceil(GHIDRA_BATCH_SIZE)).map(|index| format!("decompiled/ghidra-batch-{index:03}.log")).collect::<Vec<_>>(),
            "binary_count_discovered": binaries.len(),
            "binary_count_attempted": eligible.len(),
            "binary_count_succeeded": successful,
            "binary_count_skipped_by_safety_caps": skipped_by_count,
            "total_binary_bytes_submitted": total_bytes,
            "items": items,
            "output_directory": output,
            "limitations": [
                "Ghidra emits approximate C-like pseudocode, not the original source code.",
                "Stripped symbols, optimized code, indirect calls and compiler transformations can prevent exact recovery.",
                "Encrypted, packed, unsupported or malformed binaries may not decompile successfully.",
                "Only executable files recognized as PE, ELF or Mach-O are submitted; game data archives are not source code.",
                "Ghidra diagnostics from malformed or unsupported instructions may still appear; per-function failures are isolated and recorded."
            ]
        }
    });
    let report_path = output.join("report.json");
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&report_path)?;
    serde_json::to_writer_pretty(&mut file, &report)?;
    file.write_all(b"\n")?;
    file.flush()?;
    Ok(report)
}
fn print_json<T: serde::Serialize>(value: &T) -> Result<(), Box<dyn std::error::Error>> {
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    serde_json::to_writer_pretty(&mut output, value)?;
    use std::io::Write;
    writeln!(output)?;
    Ok(())
}


#[derive(Debug, Clone)]
struct ParsedZenExportIdentity {
    index: u32,
    kind: &'static str,
    public_export_hash: u64,
    name: Option<String>,
    segment_index: Option<u16>,
}

#[derive(Debug, Clone)]
struct ParsedZenPackageLink {
    package_id: u64,
    imported_package_ids: Vec<u64>,
    imports: Vec<u64>,
    cell_imports: Vec<u64>,
    imported_hashes: Vec<u64>,
    exports: Vec<ParsedZenExportIdentity>,
}

/// Resolve regular and Verse Cell import-map entries against the package IDs
/// and public export hashes declared by the source package. Matching is
/// unique-only; an absent or ambiguous target is never guessed.
fn resolve_known_verse_script_cell(raw: u64) -> Option<(&'static str, &'static str)> {
    // These are the native Verse VM intrinsics documented by retoc's
    // ZenScriptCellsStore. Unknown script-cell hashes remain unresolved.
    const KNOWN_CELLS: [(&str, &str); 4] = [
        ("(/Verse.org/Verse/(/Verse.org/Verse:)Abs:)Native", "Abs"),
        ("(/Verse.org/Verse/(/Verse.org/Verse:)Ceil:)Native", "Ceil"),
        ("(/Verse.org/Verse/(/Verse.org/Verse:)Floor:)Native", "Floor"),
        ("(/Verse.org/Verse/(/Verse.org/Verse:)ConcatenateMaps:)Native", "ConcatenateMaps"),
    ];
    KNOWN_CELLS.iter().copied().find(|(verse_path, _)| {
        let hash: u64 = cityhasher::hash(verse_path.as_bytes());
        let expected = (1_u64 << 62) | (hash & ((1_u64 << 62) - 1));
        expected == raw
    })
}

struct ZenImportResolver<'a> {
    script_objects: HashMap<u64, Vec<&'a str>>,
    package_ids: HashSet<u64>,
    optional_segment_package_ids: HashSet<u64>,
    exports_by_package_hash: HashMap<(u64, u64), Vec<&'a ParsedZenExportIdentity>>,
}

impl<'a> ZenImportResolver<'a> {
    fn new(packages: &'a [ParsedZenPackageLink], script_objects: &'a [(u64, String)]) -> Self {
        Self::new_with_optional_segments(packages, script_objects, &[])
    }

    fn new_with_optional_segments(
        packages: &'a [ParsedZenPackageLink],
        script_objects: &'a [(u64, String)],
        optional_segment_package_ids: &[u64],
    ) -> Self {
        let mut script_object_index = HashMap::<u64, Vec<&str>>::new();
        for (identity, name) in script_objects {
            script_object_index.entry(*identity).or_default().push(name.as_str());
        }
        let mut package_ids = HashSet::with_capacity(packages.len());
        let mut exports_by_package_hash = HashMap::<(u64, u64), Vec<&ParsedZenExportIdentity>>::new();
        for package in packages {
            package_ids.insert(package.package_id);
            for export in &package.exports {
                exports_by_package_hash
                    .entry((package.package_id, export.public_export_hash))
                    .or_default()
                    .push(export);
            }
        }
        Self {
            script_objects: script_object_index,
            package_ids,
            optional_segment_package_ids: optional_segment_package_ids.iter().copied().collect(),
            exports_by_package_hash,
        }
    }

    fn resolve(
        &self,
        imports: &[u64],
        map_kind: &str,
        imported_package_ids: &[u64],
        imported_hashes: &[u64],
    ) -> Vec<serde_json::Value> {
        imports.iter().copied().enumerate().map(|(import_index, raw)| {
            let kind = raw >> 62;
            let object_id = raw & ((1_u64 << 62) - 1);
            match kind {
                1 if map_kind == "cell_import" => {
                    if let Some((verse_path, object_name)) = resolve_known_verse_script_cell(raw) {
                        serde_json::json!({
                            "import_index": import_index, "map_kind": map_kind,
                            "kind": "script_cell_import", "raw": format!("{raw:016x}"),
                            "resolved": true, "associated_package_name": "/Script/CoreUObject",
                            "verse_path": verse_path, "object_name": object_name,
                            "resolution_source": "known_native_verse_intrinsic"
                        })
                    } else {
                        serde_json::json!({
                            "import_index": import_index, "map_kind": map_kind,
                            "kind": "script_cell_import", "raw": format!("{raw:016x}"),
                            "resolved": false,
                            "reason": "Verse ScriptCell hash is not in the known native intrinsic catalog; package-specific ScriptCells metadata is unavailable"
                        })
                    }
                },
                1 => {
                    let matches = self.script_objects.get(&raw).map(Vec::as_slice).unwrap_or(&[]);
                    if let [object_name] = matches {
                        serde_json::json!({
                            "import_index": import_index, "map_kind": map_kind,
                            "kind": "script_import", "raw": format!("{raw:016x}"),
                            "resolved": true, "object_name": object_name
                        })
                    } else {
                        serde_json::json!({
                            "import_index": import_index, "map_kind": map_kind,
                            "kind": "script_import", "raw": format!("{raw:016x}"),
                            "resolved": false,
                            "reason": if matches.is_empty() {
                                "global ScriptObjects entry not found"
                            } else {
                                "duplicate global ScriptObjects identity"
                            }
                        })
                    }
                }
                2 => {
                    // FPackageImportReference packs the imported-package index in
                    // the high 30 bits and public-export-hash index in the low 32.
                    let package_index = ((object_id >> 32) & 0x3fff_ffff) as usize;
                    let hash_index = object_id as u32 as usize;
                    let target_package_id = imported_package_ids.get(package_index).copied();
                    let public_hash = imported_hashes.get(hash_index).copied();
                    let hash_matches = match (target_package_id, public_hash) {
                        (Some(package_id), Some(hash)) => self.exports_by_package_hash
                            .get(&(package_id, hash)).map(Vec::as_slice).unwrap_or(&[]),
                        _ => &[],
                    };
                    if let (Some(target_id), [target_export]) = (target_package_id, hash_matches) {
                        serde_json::json!({
                            "import_index": import_index, "map_kind": map_kind,
                            "kind": "package_import", "raw": format!("{raw:016x}"),
                            "imported_package_index": package_index,
                            "imported_package_id": target_package_id.map(|value| format!("{value:016x}")),
                            "imported_public_export_hash_index": hash_index,
                            "public_export_hash": public_hash.map(|value| format!("{value:016x}")),
                            "resolved": true, "target_package_id": format!("{target_id:016x}"),
                            "target_export_kind": target_export.kind,
                            "target_export_index": target_export.index,
                            "target_export_name": target_export.name,
                            "target_segment_index": target_export.segment_index
                        })
                    } else {
                        let reason = if target_package_id.is_none() {
                            "package-import package index is outside the ContainerHeader imported-package list"
                        } else if public_hash.is_none() {
                            "public-export-hash index is outside the package hash table"
                        } else if target_package_id.is_some_and(|id| self.optional_segment_package_ids.contains(&id)) {
                            "target package is listed in the ContainerHeader optional-segment table, but no unique parsed optional-segment export matches the public hash"
                        } else if !target_package_id.is_some_and(|id| self.package_ids.contains(&id)) {
                            "target package is not present or could not be parsed in the analyzed container"
                        } else if hash_matches.is_empty() {
                            "no target export or cell export matches the public hash"
                        } else {
                            "public hash resolves to multiple package exports or cell exports"
                        };
                        serde_json::json!({
                            "import_index": import_index, "map_kind": map_kind,
                            "kind": "package_import", "raw": format!("{raw:016x}"),
                            "imported_package_index": package_index,
                            "imported_package_id": target_package_id.map(|value| format!("{value:016x}")),
                            "imported_public_export_hash_index": hash_index,
                            "public_export_hash": public_hash.map(|value| format!("{value:016x}")),
                            "resolved": false, "reason": reason
                        })
                    }
                }
                0 => serde_json::json!({
                    "import_index": import_index, "map_kind": map_kind,
                    "kind": "export", "raw": format!("{raw:016x}"),
                    "resolved": false, "reason": "package-local export references are not import-map targets"
                }),
                _ => serde_json::json!({
                    "import_index": import_index, "map_kind": map_kind,
                    "kind": "null", "raw": format!("{raw:016x}"),
                    "resolved": false, "reason": "null object reference"
                }),
            }
        }).collect()
    }
}

fn resolve_zen_imports(
    imports: &[u64],
    map_kind: &str,
    imported_package_ids: &[u64],
    imported_hashes: &[u64],
    packages: &[ParsedZenPackageLink],
    script_objects: &[(u64, String)],
) -> Vec<serde_json::Value> {
    ZenImportResolver::new(packages, script_objects)
        .resolve(imports, map_kind, imported_package_ids, imported_hashes)
}

fn resolve_zen_dependency_edges(
    edges: &[serde_json::Value],
    resolved_imports: &[serde_json::Value],
    resolved_cell_imports: &[serde_json::Value],
) -> Vec<serde_json::Value> {
    edges.iter().map(|edge| {
        let target_kind = edge["target_kind"].as_str().unwrap_or_default();
        let target_index = edge["target_index"].as_u64().and_then(|value| usize::try_from(value).ok());
        let resolution = match (target_kind, target_index) {
            ("import", Some(index)) => resolved_imports.get(index),
            ("cell_import", Some(index)) => resolved_cell_imports.get(index),
            _ => None,
        };
        let mut enriched = edge.clone();
        if let Some(resolution) = resolution {
            enriched["target_resolution"] = resolution.clone();
        }
        enriched
    }).collect()
}

const MAX_CONTAINER_DEPENDENCY_GRAPH_EDGES: usize = 4_000_000;

fn zen_load_node_id(
    package_id: &str,
    segment_index: Option<u64>,
    export_kind: &str,
    export_index: u64,
    command: &str,
) -> String {
    match segment_index {
        Some(segment) => format!("{package_id}:segment-{segment}:{export_kind}:{export_index}:{command}"),
        None => format!("{package_id}:{export_kind}:{export_index}:{command}"),
    }
}

/// Build one deterministic Create/Serialize DAG for every successfully parsed
/// package in the selected container. Unknown external targets are counted and
/// excluded from ordering; they never become fabricated nodes.
fn build_container_dependency_load_order(
    packages: &[serde_json::Value],
    missing_package_chunk_count: usize,
    max_nodes: usize,
) -> serde_json::Value {
    let package_count = packages.len() as u64;
    let unparsed_package_count = packages.iter()
        .filter(|package| package["zen"]["parsed"] != true)
        .count() as u64;
    // Preflight the node budget before allocating graph nodes or dependency arcs.
    let mut total_node_count = 0_u64;
    for package in packages {
        if package["zen"]["parsed"] != true { continue; }
        let exports = package["zen"]["export_count"].as_u64().unwrap_or(0);
        let cells = package["zen"]["cell_export_count"].as_u64().unwrap_or(0);
        let Some(package_nodes) = exports.checked_add(cells).and_then(|count| count.checked_mul(2)) else {
            return serde_json::json!({
                "status": "skipped_node_count_overflow",
                "total_node_count": null,
                "ordered_node_ids": [],
                "blocked_node_ids": [],
                "package_count": package_count,
                "unparsed_package_count": unparsed_package_count,
                "missing_package_chunk_count": missing_package_chunk_count
            });
        };
        let Some(next_total) = total_node_count.checked_add(package_nodes) else {
            return serde_json::json!({
                "status": "skipped_node_count_overflow",
                "total_node_count": null,
                "ordered_node_ids": [],
                "blocked_node_ids": []
            });
        };
        total_node_count = next_total;
    }
    if total_node_count > max_nodes as u64 {
        return serde_json::json!({
            "status": "skipped_node_limit",
            "total_node_count": total_node_count,
            "node_limit": max_nodes,
            "ordered_node_ids": [],
            "blocked_node_ids": [],
            "dependency_edge_count": 0,
            "resolved_external_dependency_count": 0,
            "unresolved_dependency_count": 0,
            "script_import_dependency_count": 0,
            "package_count": package_count,
            "unparsed_package_count": unparsed_package_count,
            "missing_package_chunk_count": missing_package_chunk_count
        });
    }

    let mut node_ids = BTreeSet::<String>::new();
    let mut arcs = Vec::<(String, String)>::new();
    let mut unresolved_dependency_count = 0_u64;
    let mut resolved_external_dependency_count = 0_u64;
    let mut script_import_dependency_count = 0_u64;

    for package in packages {
        if package["zen"]["parsed"] != true { continue; }
        let Some(package_id) = package["package_id"].as_str() else { continue };
        let export_count = package["zen"]["export_count"].as_u64().unwrap_or(0);
        let cell_export_count = package["zen"]["cell_export_count"].as_u64().unwrap_or(0);
        let total_exports = export_count + cell_export_count;
        for index in 0..export_count {
            for command in ["create", "serialize"] {
                node_ids.insert(zen_load_node_id(package_id, package["segment_index"].as_u64(), "export", index, command));
            }
        }
        for index in 0..cell_export_count {
            for command in ["create", "serialize"] {
                node_ids.insert(zen_load_node_id(package_id, package["segment_index"].as_u64(), "cell_export", index, command));
            }
        }
        for index in 0..total_exports {
            let (kind, local_index) = if index < export_count {
                ("export", index)
            } else {
                ("cell_export", index - export_count)
            };
            arcs.push((
                zen_load_node_id(package_id, package["segment_index"].as_u64(), kind, local_index, "serialize"),
                zen_load_node_id(package_id, package["segment_index"].as_u64(), kind, local_index, "create"),
            ));
        }

        let Some(edges) = package["zen"]["resolved_dependency_edges"].as_array() else { continue };
        for edge in edges {
            if arcs.len() >= MAX_CONTAINER_DEPENDENCY_GRAPH_EDGES {
                return serde_json::json!({
                    "status": "skipped_edge_limit",
                    "total_node_count": total_node_count,
                    "edge_limit": MAX_CONTAINER_DEPENDENCY_GRAPH_EDGES,
                    "ordered_node_ids": [],
                    "blocked_node_ids": [],
                    "dependency_edge_count": arcs.len(),
                    "resolved_external_dependency_count": resolved_external_dependency_count,
                    "unresolved_dependency_count": unresolved_dependency_count,
                    "script_import_dependency_count": script_import_dependency_count
                });
            }
            let Some(source_command) = edge["source_command_type"].as_str() else { continue };
            let Some(dependency_command) = edge["dependency_command_type"].as_str() else { continue };
            let Some(source_combined_index) = edge["source_export_index"].as_u64() else { continue };
            let source_kind = edge["source_export_kind"].as_str().unwrap_or("export");
            let (source_kind, source_index) = if source_kind == "cell_export" {
                if source_combined_index < export_count {
                    unresolved_dependency_count = unresolved_dependency_count.saturating_add(1);
                    continue;
                }
                ("cell_export", source_combined_index - export_count)
            } else {
                ("export", source_combined_index)
            };
            let dependent = zen_load_node_id(package_id, package["segment_index"].as_u64(), source_kind, source_index, source_command);
            let target_kind = edge["target_kind"].as_str().unwrap_or_default();
            let target_index = edge["target_index"].as_u64();
            let prerequisite = match (target_kind, target_index) {
                ("export", Some(index)) if index < export_count => {
                    Some(zen_load_node_id(package_id, package["segment_index"].as_u64(), "export", index, dependency_command))
                }
                ("cell_export", Some(index)) if index < cell_export_count => {
                    Some(zen_load_node_id(package_id, package["segment_index"].as_u64(), "cell_export", index, dependency_command))
                }
                ("import" | "cell_import", _) => {
                    let resolution = &edge["target_resolution"];
                    if resolution["resolved"] == true && resolution["kind"] == "package_import" {
                        let target_package = resolution["target_package_id"].as_str();
                        let target_kind = resolution["target_export_kind"].as_str();
                        let target_index = resolution["target_export_index"].as_u64();
                        match (target_package, target_kind, target_index) {
                            (Some(target_package), Some("export"), Some(index)) => {
                                resolved_external_dependency_count = resolved_external_dependency_count.saturating_add(1);
                                Some(zen_load_node_id(target_package, resolution["target_segment_index"].as_u64(), "export", index, dependency_command))
                            }
                            (Some(target_package), Some("cell_export"), Some(index)) => {
                                resolved_external_dependency_count = resolved_external_dependency_count.saturating_add(1);
                                Some(zen_load_node_id(target_package, resolution["target_segment_index"].as_u64(), "cell_export", index, dependency_command))
                            }
                            _ => {
                                unresolved_dependency_count = unresolved_dependency_count.saturating_add(1);
                                None
                            }
                        }
                    } else if resolution["kind"] == "script_import"
                        || (resolution["kind"] == "script_cell_import" && resolution["resolved"] == true)
                    {
                        script_import_dependency_count = script_import_dependency_count.saturating_add(1);
                        None
                    } else {
                        // Unknown Verse ScriptCell hashes remain an explicit incompleteness.
                        unresolved_dependency_count = unresolved_dependency_count.saturating_add(1);
                        None
                    }
                }
                ("null", _) => None,
                _ => {
                    unresolved_dependency_count = unresolved_dependency_count.saturating_add(1);
                    None
                }
            };
            if let Some(prerequisite) = prerequisite {
                arcs.push((dependent, prerequisite));
            }
        }
    }

    let ordered_ids = node_ids.into_iter().collect::<Vec<_>>();
    let index_by_id = ordered_ids.iter().enumerate()
        .map(|(index, id)| (id.clone(), index))
        .collect::<BTreeMap<_, _>>();
    let mut indegree = vec![0_u32; ordered_ids.len()];
    let mut dependants = vec![Vec::<usize>::new(); ordered_ids.len()];
    let mut unique_arcs = BTreeSet::<(usize, usize)>::new();
    for (dependent_id, prerequisite_id) in arcs {
        let (Some(&dependent), Some(&prerequisite)) =
            (index_by_id.get(&dependent_id), index_by_id.get(&prerequisite_id))
        else {
            unresolved_dependency_count = unresolved_dependency_count.saturating_add(1);
            continue;
        };
        if unique_arcs.insert((dependent, prerequisite)) {
            indegree[dependent] = indegree[dependent].saturating_add(1);
            dependants[prerequisite].push(dependent);
        }
    }

    let mut ready = BTreeSet::<usize>::new();
    for (index, count) in indegree.iter().enumerate() {
        if *count == 0 { ready.insert(index); }
    }
    let mut ordered_indices = Vec::with_capacity(ordered_ids.len());
    while let Some(index) = ready.pop_first() {
        ordered_indices.push(index);
        for &dependent in &dependants[index] {
            indegree[dependent] -= 1;
            if indegree[dependent] == 0 { ready.insert(dependent); }
        }
    }
    let blocked_indices = indegree.iter().enumerate()
        .filter_map(|(index, count)| (*count > 0).then_some(index))
        .collect::<Vec<_>>();
    let ordered_node_ids = ordered_indices.iter().map(|index| ordered_ids[*index].clone()).collect::<Vec<_>>();
    let blocked_node_ids = blocked_indices.iter().map(|index| ordered_ids[*index].clone()).collect::<Vec<_>>();
    let status = if !blocked_node_ids.is_empty() {
        "cycle_detected"
    } else if unparsed_package_count > 0 || missing_package_chunk_count > 0 {
        "incomplete_package_coverage"
    } else if unresolved_dependency_count > 0 {
        "incomplete_external_dependencies"
    } else {
        "complete"
    };
    serde_json::json!({
        "status": status,
        "total_node_count": total_node_count,
        "ordered_node_ids": ordered_node_ids,
        "blocked_node_ids": blocked_node_ids,
        "dependency_edge_count": unique_arcs.len(),
        "resolved_external_dependency_count": resolved_external_dependency_count,
        "unresolved_dependency_count": unresolved_dependency_count,
        "script_import_dependency_count": script_import_dependency_count,
        "package_count": package_count,
        "parsed_package_count": package_count.saturating_sub(unparsed_package_count),
        "unparsed_package_count": unparsed_package_count,
        "missing_package_chunk_count": missing_package_chunk_count
    })
}


fn optional_segment_chunk_candidates(
    chunks: &[reconstruction_formats::IoStoreChunkId],
    package_id: u64,
) -> Vec<(usize, u16)> {
    chunks.iter().enumerate()
        .filter(|(_, chunk)| chunk.id == package_id && chunk.chunk_type == 1 && chunk.index != 0)
        .map(|(index, chunk)| (index, chunk.index))
        .collect()
}

/// Index package exports from explicitly related IoStore containers. Their
/// package imports are not recursively expanded; they are dependency targets only.
fn index_related_iostore_container(
    toc_path: &Path,
    output_dir: &Path,
    options: &ExtractionOptions,
    total_bytes: &mut u64,
    seen_container_ids: &mut HashSet<u64>,
    seen_package_ids: &mut HashSet<u64>,
) -> Result<(Vec<ParsedZenPackageLink>, serde_json::Value), Box<dyn std::error::Error>> {
    const EXPORT_BUNDLE_DATA: u8 = 1;
    const CONTAINER_HEADER: u8 = 6;
    let toc = inspect_unreal_iostore_toc(toc_path)?;
    if toc.encrypted { return Err(format!("related IoStore container is encrypted: {}", toc_path.display()).into()); }
    if toc.chunks.len() != toc.chunk_locations.len() { return Err("related IoStore chunk and location tables differ".into()); }
    if !seen_container_ids.insert(toc.container_id) {
        return Err(format!("duplicate IoStore container ID {:#018x}", toc.container_id).into());
    }
    let headers = toc.chunks.iter().enumerate()
        .filter(|(_, id)| id.id == toc.container_id && id.index == 0 && id.chunk_type == CONTAINER_HEADER)
        .map(|(index, _)| index).collect::<Vec<_>>();
    let [header_index] = headers.as_slice() else {
        return Err(format!("related container must contain exactly one UE5 ContainerHeader (found {})", headers.len()).into());
    };
    let header_size = toc.chunk_locations[*header_index].length;
    if header_size > options.max_file_bytes { return Err("related ContainerHeader exceeds per-file limit".into()); }
    *total_bytes = total_bytes.checked_add(header_size).ok_or("related extraction byte total overflows")?;
    if *total_bytes > options.max_total_bytes { return Err("related containers exceed aggregate extraction limit".into()); }
    let container_dir = output_dir.join(format!("container-{:016x}", toc.container_id));
    fs::create_dir(&container_dir)?;
    let header_path = container_dir.join("ContainerHeader.bin");
    extract_unreal_iostore_chunk_from_report(&toc, *header_index, &header_path, options)?;
    let header = inspect_unreal_iostore_container_header(&header_path)?;
    if header.container_id != toc.container_id { return Err("related ContainerHeader ID does not match TOC".into()); }
    if header.package_count as usize > options.max_files { return Err("related package count exceeds file limit".into()); }
    let mut lookup = HashMap::<(u64, u16, u8), usize>::with_capacity(toc.chunks.len());
    for (index, id) in toc.chunks.iter().enumerate() {
        if lookup.insert((id.id, id.index, id.chunk_type), index).is_some() {
            return Err(format!("duplicate related chunk identity: {:#018x}/{}:{}", id.id, id.index, id.chunk_type).into());
        }
    }
    let packages_dir = container_dir.join("packages");
    fs::create_dir(&packages_dir)?;
    let mut links = Vec::new();
    let mut parsed_count = 0usize;
    let mut missing = Vec::new();
    let mut unparsed = Vec::new();
    for package in &header.packages {
        if !seen_package_ids.insert(package.package_id) {
            return Err(format!("package ID {:#018x} appears in multiple containers", package.package_id).into());
        }
        let Some(&chunk_index) = lookup.get(&(package.package_id, 0, EXPORT_BUNDLE_DATA)) else {
            missing.push(format!("{:016x}", package.package_id));
            continue;
        };
        let length = toc.chunk_locations[chunk_index].length;
        if length > options.max_file_bytes { return Err("related Zen package exceeds per-file limit".into()); }
        *total_bytes = total_bytes.checked_add(length).ok_or("related extraction byte total overflows")?;
        if *total_bytes > options.max_total_bytes { return Err("related containers exceed aggregate extraction limit".into()); }
        let package_path = packages_dir.join(format!("package-{:016x}.zen", package.package_id));
        extract_unreal_iostore_chunk_from_report(&toc, chunk_index, &package_path, options)?;
        match inspect_unreal_zen_package_summary(&package_path, header.version) {
            Ok(summary) => {
                let mut exports = summary.exports.iter().enumerate().map(|(index, export)| ParsedZenExportIdentity {
                    index: index as u32, kind: "export", public_export_hash: export.public_export_hash,
                    name: export.object_name.clone(), segment_index: None,
                }).collect::<Vec<_>>();
                exports.extend(summary.cell_exports.iter().enumerate().map(|(index, export)| ParsedZenExportIdentity {
                    index: index as u32, kind: "cell_export", public_export_hash: export.public_export_hash, name: None, segment_index: None,
                }));
                links.push(ParsedZenPackageLink {
                    package_id: package.package_id,
                    imported_package_ids: package.imported_package_ids.clone(),
                    imports: summary.imports_raw,
                    cell_imports: summary.cell_imports_raw,
                    imported_hashes: summary.imported_public_export_hashes,
                    exports,
                });
                parsed_count += 1;
            }
            Err(error) => unparsed.push(serde_json::json!({
                "package_id": format!("{:016x}", package.package_id),
                "error": error.to_string(),
            })),
        }
    }
    Ok((links, serde_json::json!({
        "source_toc": toc_path.file_name().unwrap_or_default().to_string_lossy(),
        "container_id": format!("{:016x}", toc.container_id),
        "container_header_version": header.version,
        "package_count": header.package_count,
        "parsed_package_count": parsed_count,
        "missing_base_package_chunks": missing,
        "unparsed_package_ids": unparsed,
        "optional_segment_package_count": header.optional_segment_package_count
    })))
}

fn analyze_unreal_iostore(
    toc_path: &Path,
    related_toc_paths: &[PathBuf],
    output_dir: &Path,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    const UE5_EXPORT_BUNDLE_DATA: u8 = 1;
    const UE5_CONTAINER_HEADER: u8 = 6;
    let toc = inspect_unreal_iostore_toc(toc_path)?;
    if toc.encrypted {
        return Err("encrypted IoStore container: automatic extraction is refused".into());
    }
    if toc.chunks.len() != toc.chunk_locations.len() {
        return Err("IoStore chunk and location tables have different lengths".into());
    }
    let header_matches: Vec<usize> = toc.chunks.iter().enumerate()
        .filter(|(_, id)| id.id == toc.container_id && id.index == 0 && id.chunk_type == UE5_CONTAINER_HEADER)
        .map(|(index, _)| index).collect();
    if header_matches.len() != 1 {
        let legacy_header_present = toc.chunks.iter().any(|id| id.id == toc.container_id && id.index == 0 && id.chunk_type == 10);
        let reason = if legacy_header_present {
            "legacy UE4 ContainerHeader chunk type 10 was found; this automatic pipeline currently supports UE5 chunk type 6 and ContainerHeader versions 3–5"
        } else {
            "could not find exactly one UE5 ContainerHeader chunk (container ID, index 0, type 6)"
        };
        return Err(reason.into());
    }
    if output_dir.exists() {
        return Err(format!("output directory already exists: {}", output_dir.display()).into());
    }
    fs::create_dir(output_dir)?;
    let result = (|| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let options = ExtractionOptions::default();
        if related_toc_paths.len() > 32 { return Err("at most 32 related IoStore containers may be supplied".into()); }
        let primary_canonical = fs::canonicalize(toc_path)?;
        let related_dir = output_dir.join("related-containers");
        let mut related_package_ids = HashSet::new();
        let mut seen_container_ids = HashSet::from([toc.container_id]);
        let mut related_package_links = Vec::new();
        let mut related_container_reports = Vec::new();
        let mut related_total_bytes = 0_u64;
        for related_path in related_toc_paths {
            if fs::canonicalize(related_path)? == primary_canonical {
                return Err("primary IoStore TOC cannot also be a related container".into());
            }
            if !related_dir.exists() { fs::create_dir(&related_dir)?; }
            let (links, report) = index_related_iostore_container(
                related_path, &related_dir, &options, &mut related_total_bytes,
                &mut seen_container_ids, &mut related_package_ids,
            )?;
            related_package_links.extend(links);
            related_container_reports.push(report);
        }
        let mut global_script_objects_data: Vec<(u64, String)> = Vec::new();
        let mut global_script_objects_bytes_extracted = 0_u64;
        let mut global_script_objects_report = serde_json::json!({
            "available": false,
            "reason": "global.utoc was not found beside the selected container"
        });
        let global_toc_path = toc_path.with_file_name("global.utoc");
        let global_toc_path = if global_toc_path.exists() { global_toc_path } else { toc_path.to_path_buf() };
        if global_toc_path.exists() {
            if let Ok(global_toc) = inspect_unreal_iostore_toc(&global_toc_path) {
                if global_toc.encrypted {
                    global_script_objects_report = serde_json::json!({
                        "available": false,
                        "reason": "global IoStore container is encrypted"
                    });
                } else {
                    let script_chunks: Vec<usize> = global_toc.chunks.iter().enumerate()
                        .filter(|(_, id)| id.chunk_type == 5)
                        .map(|(index, _)| index).collect();
                    if script_chunks.len() == 1 {
                        let script_path = output_dir.join("global-script-objects.bin");
                        match extract_unreal_iostore_chunk_from_report(
                            &global_toc, script_chunks[0], &script_path, &options
                        ) {
                            Ok(extracted) => {
                                global_script_objects_bytes_extracted = extracted.bytes_extracted;
                                match inspect_unreal_script_objects(&script_path) {
                                Ok(script_objects) => {
                                    global_script_objects_data = script_objects.script_objects.iter()
                                        .map(|object| (object.global_index_raw, object.object_name.clone()))
                                        .collect();
                                    global_script_objects_report = serde_json::json!({
                                        "available": true,
                                        "source_toc": global_toc_path.file_name().unwrap_or_default().to_string_lossy(),
                                        "chunk_index": script_chunks[0],
                                        "file": "global-script-objects.bin",
                                        "bytes_extracted": extracted.bytes_extracted,
                                        "blocks_read": extracted.blocks_read,
                                        "name_count": script_objects.global_name_map.len(),
                                        "script_object_count": script_objects.script_objects.len(),
                                        "script_objects": script_objects.script_objects,
                                        "warnings": script_objects.warnings,
                                    });
                                }
                                Err(error) => {
                                    global_script_objects_report = serde_json::json!({
                                        "available": false,
                                        "file": "global-script-objects.bin",
                                        "error": error.to_string()
                                    });
                                }
                                }
                            },
                            Err(error) => {
                                global_script_objects_report = serde_json::json!({
                                    "available": false,
                                    "reason": format!("ScriptObjects chunk extraction failed: {error}")
                                });
                            }
                        }
                    } else {
                        global_script_objects_report = serde_json::json!({
                            "available": false,
                            "reason": format!("expected exactly one ScriptObjects chunk (type 5), found {}", script_chunks.len())
                        });
                    }
                }
            } else {
                global_script_objects_report = serde_json::json!({
                    "available": false,
                    "reason": "global IoStore TOC could not be inspected"
                });
            }
        }
        let header_path = output_dir.join("ContainerHeader.bin");
        let header_chunk_index = header_matches[0];
        let header_location = &toc.chunk_locations[header_chunk_index];
        if header_location.length > options.max_file_bytes {
            return Err(format!("ContainerHeader chunk exceeds per-file limit: {} bytes", header_location.length).into());
        }
        extract_unreal_iostore_chunk_from_report(&toc, header_chunk_index, &header_path, &options)?;
        let header = inspect_unreal_iostore_container_header(&header_path)?;
        if header.container_id != toc.container_id {
            return Err(format!("ContainerHeader container ID {:#018x} does not match TOC ID {:#018x}", header.container_id, toc.container_id).into());
        }
        if header.packages.iter().any(|package| related_package_ids.contains(&package.package_id)) {
            return Err("a package ID is declared by both the primary and a related IoStore container".into());
        }
        if header.package_count as usize > options.max_files {
            return Err(format!("ContainerHeader package count {} exceeds extraction file limit {}", header.package_count, options.max_files).into());
        }

        let mut chunk_lookup = HashMap::<(u64, u16, u8), usize>::with_capacity(toc.chunks.len());
        for (index, id) in toc.chunks.iter().enumerate() {
            if chunk_lookup.insert((id.id, id.index, id.chunk_type), index).is_some() {
                return Err(format!("duplicate IoStore chunk identity: id={:#018x}, index={}, type={}", id.id, id.index, id.chunk_type).into());
            }
        }
        let mut known_package_ids: HashSet<u64> = header.packages.iter().map(|package| package.package_id).collect();
        known_package_ids.extend(related_package_ids.iter().copied());
        let optional_segment_package_ids: HashSet<u64> = header.optional_segment_packages
            .iter().map(|package| package.package_id).collect();
        let aggregate_file_count = header.packages.len()
            .checked_add(related_package_ids.len())
            .and_then(|count| count.checked_add(header.optional_segment_packages.len()))
            .and_then(|count| count.checked_add(if global_script_objects_bytes_extracted > 0 { 1 } else { 0 }))
            .ok_or("IoStore aggregate file count overflows")?;
        if aggregate_file_count > options.max_files {
            return Err(format!("primary, related and optional package count {aggregate_file_count} exceeds file limit {}", options.max_files).into());
        }
        let mut planned = Vec::with_capacity(header.packages.len());
        let mut total_bytes = header_location.length.checked_add(related_total_bytes)
            .and_then(|bytes| bytes.checked_add(global_script_objects_bytes_extracted))
            .ok_or("IoStore aggregate extraction byte total overflows")?;
        if total_bytes > options.max_total_bytes {
            return Err("primary and related IoStore containers exceed the aggregate extraction byte limit".into());
        }
        let mut missing_chunks = Vec::new();
        for package in &header.packages {
            if let Some(&chunk_index) = chunk_lookup.get(&(package.package_id, 0, UE5_EXPORT_BUNDLE_DATA)) {
                let length = toc.chunk_locations[chunk_index].length;
                total_bytes = total_bytes.checked_add(length).ok_or("IoStore package byte total overflows")?;
                if total_bytes > options.max_total_bytes {
                    return Err(format!("ContainerHeader plus base packages exceed total extraction budget of {} bytes", options.max_total_bytes).into());
                }
                planned.push((package.package_id, chunk_index, package.imported_package_ids.clone()));
            } else {
                missing_chunks.push(format!("{:016x}", package.package_id));
            }
        }

        let packages_dir = output_dir.join("packages");
        fs::create_dir(&packages_dir)?;
        let mut package_reports = Vec::with_capacity(planned.len());
        let mut parsed_package_links: Vec<ParsedZenPackageLink> = related_package_links;
        let mut warnings = Vec::new();
        if !missing_chunks.is_empty() {
            warnings.push(format!("{} package IDs have no matching UE5 ExportBundleData chunk (type 1, index 0)", missing_chunks.len()));
        }
        if header.optional_segment_package_count > 0 {
            warnings.push(format!("{} optional-segment package entries were found but are not extracted by this base-package pass", header.optional_segment_package_count));
        }
        for (package_id, chunk_index, imported_ids) in planned {
            let filename = format!("package-{package_id:016x}.zen");
            let package_path = packages_dir.join(&filename);
            let extracted = extract_unreal_iostore_chunk_from_report(&toc, chunk_index, &package_path, &options)?;
            let zen = match inspect_unreal_zen_package_summary(&package_path, header.version) {
                Ok(summary) => {
                    let mut export_identities = summary.exports.iter().enumerate()
                        .map(|(index, export)| ParsedZenExportIdentity {
                            index: index as u32,
                            kind: "export",
                            public_export_hash: export.public_export_hash,
                            name: export.object_name.clone(),
                            segment_index: None,
                        })
                        .collect::<Vec<_>>();
                    export_identities.extend(summary.cell_exports.iter().enumerate()
                        .map(|(index, export)| ParsedZenExportIdentity {
                            index: index as u32,
                            kind: "cell_export",
                            public_export_hash: export.public_export_hash,
                            name: None,
                            segment_index: None,
                        }));
                    parsed_package_links.push(ParsedZenPackageLink {
                        package_id,
                        imported_package_ids: imported_ids.clone(),
                        imports: summary.imports_raw.clone(),
                        cell_imports: summary.cell_imports_raw.clone(),
                        imported_hashes: summary.imported_public_export_hashes.clone(),
                        exports: export_identities,
                    });
                    let unresolved_imports: Vec<String> = imported_ids.iter()
                        .filter(|id| !known_package_ids.contains(id) && !optional_segment_package_ids.contains(id))
                        .map(|id| format!("{id:016x}")).collect();
                    let optional_segment_imports: Vec<String> = imported_ids.iter()
                        .filter(|id| optional_segment_package_ids.contains(id))
                        .map(|id| format!("{id:016x}")).collect();
                    serde_json::json!({
                        "parsed": true,
                        "container_header_version": summary.container_header_version,
                        "summary_size": summary.summary_size,
                        "import_count": summary.import_count,
                        "export_count": summary.export_count,
                        "export_bundle_entry_count": summary.export_bundle_entry_count,
                        "dependency_bundle_header_count": summary.dependency_bundle_header_count,
                        "dependency_entry_count": summary.dependency_entry_count,
                        "dependency_edge_count": summary.dependency_edges.len(),
                        "dependency_edges": summary.dependency_edges,
                        "dependency_load_order": summary.dependency_load_order,
                        "versioning_info": summary.versioning_info,
                        "imported_public_export_hashes": summary.imported_public_export_hashes,
                        "package_name": summary.package_name,
                        "name_map_count": summary.name_map.len(),
                        "cell_import_count": summary.cell_imports_raw.len(),
                        "cell_export_count": summary.cell_exports.len(),
                        "cell_exports": summary.cell_exports,
                        "warnings": summary.warnings,
                        "unresolved_container_imports": unresolved_imports,
                        "optional_segment_container_imports": optional_segment_imports,
                    })
                }
                Err(error) => {
                    warnings.push(format!("package {package_id:016x}: extracted, but Zen summary parsing failed: {error}"));
                    serde_json::json!({ "parsed": false, "error": error.to_string() })
                }
            };
            package_reports.push(serde_json::json!({
                "package_id": format!("{package_id:016x}"),
                "chunk_index": chunk_index,
                "file": format!("packages/{filename}"),
                "bytes_extracted": extracted.bytes_extracted,
                "blocks_read": extracted.blocks_read,
                "imported_package_ids": imported_ids.iter().map(|id| format!("{id:016x}")).collect::<Vec<_>>(),
                "zen": zen,
            }));
        }

        // Optional-segment package-store entries are separate from base package
        // entries. Non-zero multi-output chunk indices identify optional realms.
        // Index-zero replacement packages need directory/package metadata that
        // this pipeline does not yet decode, so they are reported, not guessed.
        let optional_segments_dir = output_dir.join("optional-segments");
        let mut optional_segment_reports = Vec::with_capacity(header.optional_segment_packages.len());
        let mut optional_segment_chunks_extracted = 0usize;
        for optional_package in &header.optional_segment_packages {
            let candidates = optional_segment_chunk_candidates(
                &toc.chunks, optional_package.package_id
            );
            match candidates.as_slice() {
                [(chunk_index, segment_index)] => {
                    let length = toc.chunk_locations[*chunk_index].length;
                    if length > options.max_file_bytes {
                        return Err(format!("optional segment {:#018x} exceeds per-file extraction limit", optional_package.package_id).into());
                    }
                    total_bytes = total_bytes.checked_add(length)
                        .ok_or("optional-segment byte total overflows")?;
                    if total_bytes > options.max_total_bytes {
                        return Err(format!("base, related and optional segments exceed aggregate extraction limit of {} bytes", options.max_total_bytes).into());
                    }
                    if !optional_segments_dir.exists() {
                        fs::create_dir(&optional_segments_dir)?;
                    }
                    let filename = format!("package-{:016x}-segment-{}.zen", optional_package.package_id, segment_index);
                    let segment_path = optional_segments_dir.join(&filename);
                    let extracted = extract_unreal_iostore_chunk_from_report(
                        &toc, *chunk_index, &segment_path, &options
                    )?;
                    let summary = match inspect_unreal_zen_package_summary(&segment_path, header.version) {
                        Ok(summary) => {
                            // Optional segments can contribute additional public exports
                            // for the same package identity. Index them as resolution
                            // targets, while keeping them out of the base package load graph.
                            let mut exports = summary.exports.iter().enumerate()
                                .map(|(index, export)| ParsedZenExportIdentity {
                                    index: index as u32,
                                    kind: "export",
                                    public_export_hash: export.public_export_hash,
                                    name: export.object_name.clone(),
                                    segment_index: Some(*segment_index),
                                })
                                .collect::<Vec<_>>();
                            exports.extend(summary.cell_exports.iter().enumerate()
                                .map(|(index, export)| ParsedZenExportIdentity {
                                    index: index as u32,
                                    kind: "cell_export",
                                    public_export_hash: export.public_export_hash,
                                    name: None,
                                    segment_index: Some(*segment_index),
                                }));
                            let import_count = summary.import_count;
                            let export_count = summary.export_count;
                            let cell_export_count = summary.cell_exports.len();
                            let cell_import_count = summary.cell_imports_raw.len();
                            let dependency_edges = summary.dependency_edges.clone();
                            let dependency_load_order = summary.dependency_load_order.clone();
                            let summary_size = summary.summary_size;
                            let warnings = summary.warnings.clone();
                            parsed_package_links.push(ParsedZenPackageLink {
                                package_id: optional_package.package_id,
                                imported_package_ids: optional_package.imported_package_ids.clone(),
                                imports: summary.imports_raw,
                                cell_imports: summary.cell_imports_raw,
                                imported_hashes: summary.imported_public_export_hashes.clone(),
                                exports,
                            });
                            serde_json::json!({
                                "parsed": true,
                                "summary_size": summary_size,
                                "import_count": import_count,
                                "export_count": export_count,
                                "cell_import_count": cell_import_count,
                                "cell_export_count": cell_export_count,
                                "dependency_edges": dependency_edges,
                                "dependency_edge_count": dependency_edges.len(),
                                "dependency_load_order": dependency_load_order,
                                "imported_public_export_hashes": summary.imported_public_export_hashes,
                                "indexed_as_import_target": true,
                                "warnings": warnings,
                            })
                        }
                        Err(error) => serde_json::json!({
                            "parsed": false,
                            "error": error.to_string(),
                        }),
                    };
                    optional_segment_chunks_extracted += 1;
                    optional_segment_reports.push(serde_json::json!({
                        "package_id": format!("{:016x}", optional_package.package_id),
                        "segment_index": segment_index,
                        "chunk_index": segment_index,
                        "toc_chunk_index": chunk_index,
                        "file": format!("optional-segments/{filename}"),
                        "bytes_extracted": extracted.bytes_extracted,
                        "blocks_read": extracted.blocks_read,
                        "zen": summary,
                    }));
                }
                [] => {
                    let has_index_zero = chunk_lookup.contains_key(&(
                        optional_package.package_id, 0, UE5_EXPORT_BUNDLE_DATA
                    ));
                    optional_segment_reports.push(serde_json::json!({
                        "package_id": format!("{:016x}", optional_package.package_id),
                        "extracted": false,
                        "reason": if has_index_zero {
                            "only an index-zero package chunk is present; optional replacement identity requires directory/package metadata"
                        } else {
                            "no non-zero ExportBundleData chunk was found for this optional-segment package ID"
                        },
                    }));
                }
                _ => {
                    optional_segment_reports.push(serde_json::json!({
                        "package_id": format!("{:016x}", optional_package.package_id),
                        "extracted": false,
                        "candidate_chunk_indices": candidates.iter().map(|(_, index)| *index).collect::<Vec<_>>(),
                        "reason": "multiple non-zero ExportBundleData chunks match this package ID; segment selection is ambiguous",
                    }));
                }
            }
        }
        if optional_segment_chunks_extracted > 0 {
            warnings.push(format!(
                "extracted {optional_segment_chunks_extracted} optional-segment package chunks with unambiguous non-zero chunk indices"
            ));
        }
        if optional_segment_chunks_extracted < header.optional_segment_package_count as usize {
            warnings.push(format!(
                "{} optional-segment package entries remain unextracted or ambiguous",
                header.optional_segment_package_count as usize - optional_segment_chunks_extracted
            ));
        }

        // Resolve both regular imports and UE5.6 Verse Cell imports. A cell
        // import's package/hash identity is the same packed FPackageImportReference,
        // but ScriptCell imports remain explicitly unresolved until global ScriptCells
        // metadata is decoded.
        let import_resolver = ZenImportResolver::new_with_optional_segments(
            &parsed_package_links,
            &global_script_objects_data,
            &header.optional_segment_packages.iter()
                .map(|package| package.package_id)
                .collect::<Vec<_>>(),
        );
        for package_report in &mut package_reports {
            let source_id = package_report["package_id"].as_str()
                .and_then(|value| u64::from_str_radix(value, 16).ok());
            let Some(source) = parsed_package_links.iter()
                .find(|package| Some(package.package_id) == source_id && package.exports.iter().all(|export| export.segment_index.is_none()))
            else {
                continue;
            };
            let resolved = import_resolver.resolve(
                &source.imports, "import",
                &source.imported_package_ids, &source.imported_hashes,
            );
            let resolved_cells = import_resolver.resolve(
                &source.cell_imports, "cell_import",
                &source.imported_package_ids, &source.imported_hashes,
            );
            let resolved_count = resolved.iter()
                .chain(resolved_cells.iter())
                .filter(|item| item["resolved"] == true).count();
            let dependency_edges = package_report["zen"]["dependency_edges"].as_array()
                .cloned().unwrap_or_default();
            let resolved_edges = resolve_zen_dependency_edges(
                &dependency_edges, &resolved, &resolved_cells,
            );
            package_report["zen"]["resolved_imports"] = serde_json::Value::Array(resolved);
            package_report["zen"]["resolved_cell_imports"] = serde_json::Value::Array(resolved_cells);
            package_report["zen"]["resolved_import_count"] = serde_json::json!(resolved_count);
            package_report["zen"]["resolved_dependency_edges"] = serde_json::Value::Array(resolved_edges);
        }

        // Resolve imports originating inside parsed optional segments as well.
        // These packages are graph sources, not merely external export targets.
        let mut graph_packages = package_reports.clone();
        for optional_report in &mut optional_segment_reports {
            let Some(segment_index) = optional_report["segment_index"].as_u64() else { continue };
            let Some(package_id_text) = optional_report["package_id"].as_str().map(str::to_owned) else { continue };
            let Ok(package_id) = u64::from_str_radix(&package_id_text, 16) else { continue };
            let Some(source) = parsed_package_links.iter().find(|package| {
                package.package_id == package_id
                    && package.exports.iter().any(|export| export.segment_index == Some(segment_index as u16))
            }) else { continue };
            if optional_report["zen"]["parsed"] != true { continue; }
            let resolved = import_resolver.resolve(
                &source.imports, "import",
                &source.imported_package_ids, &source.imported_hashes,
            );
            let resolved_cells = import_resolver.resolve(
                &source.cell_imports, "cell_import",
                &source.imported_package_ids, &source.imported_hashes,
            );
            let resolved_count = resolved.iter()
                .chain(resolved_cells.iter())
                .filter(|item| item["resolved"] == true).count();
            let dependency_edges = optional_report["zen"]["dependency_edges"].as_array()
                .cloned().unwrap_or_default();
            let resolved_edges = resolve_zen_dependency_edges(
                &dependency_edges, &resolved, &resolved_cells,
            );
            optional_report["zen"]["resolved_imports"] = serde_json::Value::Array(resolved);
            optional_report["zen"]["resolved_cell_imports"] = serde_json::Value::Array(resolved_cells);
            optional_report["zen"]["resolved_import_count"] = serde_json::json!(resolved_count);
            optional_report["zen"]["resolved_dependency_edges"] = serde_json::Value::Array(resolved_edges);
            graph_packages.push(serde_json::json!({
                "package_id": package_id_text,
                "segment_index": segment_index,
                "zen": optional_report["zen"].clone(),
            }));
        }

        // Publish cross-package arcs from base packages and optional segments.
        // Every arc carries both command phases and exact package/export identities.
        let mut container_dependency_edges = Vec::new();
        for package_report in &graph_packages {
            let source_package_id = package_report["package_id"].clone();
            if let Some(edges) = package_report["zen"]["resolved_dependency_edges"].as_array() {
                for edge in edges {
                    if edge["target_resolution"]["resolved"] == true
                        && edge["target_resolution"]["kind"] == "package_import"
                    {
                        container_dependency_edges.push(serde_json::json!({
                            "source_package_id": source_package_id,
                            "source_segment_index": package_report["segment_index"],
                            "source_export_index": edge["source_export_index"],
                            "source_export_kind": edge["source_export_kind"],
                            "source_command_type": edge["source_command_type"],
                            "dependency_command_type": edge["dependency_command_type"],
                            "target_package_id": edge["target_resolution"]["target_package_id"],
                            "target_segment_index": edge["target_resolution"]["target_segment_index"],
                            "target_export_kind": edge["target_resolution"]["target_export_kind"],
                            "target_export_index": edge["target_resolution"]["target_export_index"],
                            "target_export_name": edge["target_resolution"]["target_export_name"],
                            "source_import_map_kind": edge["target_kind"],
                            "source_import_index": edge["target_index"],
                        }));
                    }
                }
            }
        }

        let related_container_count = related_container_reports.len();
        let optional_segment_parse_failures = optional_segment_reports.iter()
            .filter(|segment| segment["zen"]["parsed"] != true)
            .count();
        let incomplete_package_chunk_count = missing_chunks.len()
            .saturating_add(optional_segment_parse_failures);
        let report = serde_json::json!({
            "format": "Unreal Engine 5 IoStore automatic analysis",
            "toc_version": toc.version,
            "container_id": format!("{:016x}", toc.container_id),
            "container_header": {
                "file": "ContainerHeader.bin",
                "version": header.version,
                "package_count": header.package_count,
                "optional_segment_package_count": header.optional_segment_package_count,
                "optional_segment_packages": header.optional_segment_packages.iter().map(|package| serde_json::json!({
                    "package_id": format!("{:016x}", package.package_id),
                    "imported_package_ids": package.imported_package_ids.iter()
                        .map(|id| format!("{id:016x}")).collect::<Vec<_>>(),
                    "shader_map_hash_count": package.shader_map_hashes.len(),
                    "base_export_bundle_chunk_present": chunk_lookup.contains_key(&(package.package_id, 0, UE5_EXPORT_BUNDLE_DATA)),
                })).collect::<Vec<_>>(),
                "redirect_name_count": header.redirect_names.len(),
                "localized_package_count": header.localized_packages.len(),
                "package_redirect_count": header.package_redirects.len(),
                "soft_package_reference_count": header.soft_package_ids.len(),
            },
            "global_script_objects": global_script_objects_report,
            "global_script_objects_bytes_extracted": global_script_objects_bytes_extracted,
            "related_containers": related_container_reports,
            "related_container_count": related_container_count,
            "base_packages_extracted": package_reports.len(),
            "optional_segment_chunks_extracted": optional_segment_chunks_extracted,
            "load_graph_package_count": graph_packages.len(),
            "optional_segments": optional_segment_reports,
            "base_package_chunks_missing": missing_chunks,
            "packages": package_reports,
            "container_dependency_edge_count": container_dependency_edges.len(),
            "container_dependency_edges": container_dependency_edges,
            "container_dependency_load_order": build_container_dependency_load_order(&graph_packages, incomplete_package_chunk_count, 1_000_000),
            "optional_segment_parse_failures": optional_segment_parse_failures,
            "warnings": warnings,
            "limitations": [
                "UE4 legacy ContainerHeader chunk type 10 is not handled by this UE5 pipeline",
                "ContainerHeader versions 3–5 only",
                "optional-segment chunks with non-zero indices are extracted when uniquely matched; index-zero replacement packages and ambiguous multi-segment matches remain unsupported",
                "encrypted containers and Oodle compression are unsupported",
                "related-container analysis is explicit: only supplied TOCs are indexed, and their packages are dependency targets rather than recursively analyzed source packages",
                "global ScriptObjects are parsed only when a sibling global.utoc (or the selected TOC itself) contains exactly one unencrypted type-5 chunk; four known native Verse VM intrinsics are resolved by exact CityHash identity, while unknown ScriptCell hashes remain unresolved; cross-container package targets require explicit --related-container inputs, and related targets are not included in the global load-order graph",
                "UObject property serialization, unversioned property mappings and bulk-data payload semantics are not yet decoded",
                "the public-key signature over the TOC is not verified",
            ],
        });
        let manifest_path = output_dir.join("analysis.json");
        let mut manifest = fs::OpenOptions::new().write(true).create_new(true).open(&manifest_path)?;
        manifest.write_all(&serde_json::to_vec_pretty(&report)?)?;
        manifest.write_all(b"\n")?;
        manifest.sync_all()?;
        Ok(report)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(output_dir);
    }
    result
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().cmd {
        Command::ValidateFootprint { path } => {
            let source = fs::read_to_string(path)?;
            let value: toml::Value = toml::from_str(&source)?;
            if value.get("engine").is_some() {
                let footprint = SourceFootprint::from_toml(&source)?;
                println!("valid source footprint: {}", footprint.id);
            } else {
                let footprint = TargetFootprint::from_toml(&source)?;
                println!("valid target footprint: {}", footprint.id);
            }
        }
        Command::ValidatePlaybook { path } => {
            let bytes = fs::read(path)?;
            let playbook = decode_playbook(&bytes)?;
            println!("valid Playbook: {}", playbook.id);
        }
        Command::InspectBinary { path } => {
            let inspection = inspect_binary(path)?;
            print_json(&inspection)?;
        }
        Command::IdentifyGta4 { path } => {
            let report = identify_gta4_executable(path)?;
            print_json(&report)?;
        }
        Command::DecompileGhidra { path, ghidra, project_dir, output, project_name, timeout_seconds, function_timeout_seconds } => {
            let report = decompile_with_ghidra(GhidraConfig {
                binary: path,
                analyze_headless: ghidra,
                project_dir,
                project_name,
                output,
                timeout_seconds,
                function_timeout_seconds,
            })?;
            print_json(&report)?;
        }
        Command::DecompileInstallation { path, ghidra, output, timeout_seconds, function_timeout_seconds, max_files, max_depth } => {
            let report = decompile_installation(
                &path, &ghidra, &output, timeout_seconds, function_timeout_seconds, max_files, max_depth
            )?;
            print_json(&report)?;
        }
        Command::AnalyzeGhidraExport { path } => {
            let report = reconstruction_ghidra_analysis::analyze_ghidra_export(path)?;
            print_json(&report)?;
        }
        Command::DisassembleBinary { path, dwarf_companion, dwarf_supplementary, max_instructions } => {
            let report = disassemble_binary_with_dwarf_files(
                path,
                dwarf_companion.as_deref(),
                dwarf_supplementary.as_deref(),
                max_instructions,
            )?;
            print_json(&report)?;
        }
        Command::InspectFormat { path } => {
            let inspection = inspect_container(path)?;
            print_json(&inspection)?;
        }
        Command::InspectRockstarArchive { path } => {
            let report = inspect_rockstar_archive(path)?;
            print_json(&report)?;
        }
        Command::ExtractGta4Img { path, output } => {
            let report = extract_gta4_img(path, output)?;
            print_json(&report)?;
        }
        Command::InspectUnrealPak { path } => {
            let footer = inspect_unreal_pak_footer(path)?;
            print_json(&footer)?;
        }
        Command::InspectUnrealPakIndex { path } => {
            let index = inspect_unreal_pak_index(path)?;
            print_json(&index)?;
        }
        Command::ExtractUnrealPak { path, output } => {
            let report = extract_unreal_pak(path, output, &ExtractionOptions::default())?;
            print_json(&report)?;
        }
        Command::InspectUnrealIoStore { path } => {
            let report = inspect_unreal_iostore_toc(path)?;
            print_json(&report)?;
        }
        Command::ExtractUnrealIoStoreChunk { path, chunk_index, output } => {
            let report = extract_unreal_iostore_chunk(path, chunk_index, output, &ExtractionOptions::default())?;
            print_json(&report)?;
        }
        Command::AnalyzeUnrealIoStore { path, related_containers, output } => {
            let report = analyze_unreal_iostore(&path, &related_containers, &output)?;
            print_json(&report)?;
        }
        Command::InspectUnrealZenPackage { path, container_header_version } => {
            let report = inspect_unreal_zen_package_summary(path, container_header_version)?;
            print_json(&report)?;
        }
        Command::ExtractUnrealZenExport { path, container_header_version, export_index, output } => {
            let report = inspect_unreal_zen_package_summary(&path, container_header_version)?;
            let payload = read_unreal_zen_export_payload(&path, &report, export_index)?;
            let mut destination = fs::OpenOptions::new().write(true).create_new(true).open(&output)?;
            destination.write_all(&payload)?;
            println!("extracted Zen export {export_index}: {} bytes -> {}", payload.len(), output.display());
        }
        Command::ExtractUnrealZenCellExport { path, container_header_version, export_index, output } => {
            let report = inspect_unreal_zen_package_summary(&path, container_header_version)?;
            let payload = read_unreal_zen_cell_export_payload(&path, &report, export_index)?;
            let mut destination = fs::OpenOptions::new().write(true).create_new(true).open(&output)?;
            destination.write_all(&payload)?;
            println!("extracted Zen Verse Cell export {export_index}: {} bytes -> {}", payload.len(), output.display());
        }
        Command::InspectUnrealContainerHeader { path } => {
            let report = inspect_unreal_iostore_container_header(path)?;
            print_json(&report)?;
        }
        Command::InspectUnitySerialized { path } => {
            let inspection = inspect_unity_serialized_file(path)?;
            print_json(&inspection)?;
        }
        Command::InspectUnityObjects { path } => {
            let objects = read_unity_serialized_objects(path)?;
            print_json(&objects)?;
        }
        Command::InspectUnityReferences { path } => {
            let references = scan_unity_object_references(path)?;
            print_json(&references)?;
        }
        Command::ExtractUnityObject { path, path_id, output } => {
            let payload = read_unity_serialized_object_payload(path, path_id)?;
            use std::io::Write;
            let mut destination = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&output)?;
            destination.write_all(&payload)?;
            println!("extracted PathID {path_id}: {} bytes -> {}", payload.len(), output.display());
        }
        Command::ExtractFormat { path, output } => {
            let inspection = inspect_container(&path)?;
            let report = match inspection {
                FormatInspection::GodotPck(_) => extract_godot_pck(path, output, &ExtractionOptions::default())?,
                FormatInspection::UnityFs(_) => extract_unityfs(path, output, &ExtractionOptions::default())?,
            };
            print_json(&report)?;
        }
        Command::IndexUnity { path } => {
            let inventory = scan_installation(
                path,
                &ScanOptions { max_files: 1_000_000, max_depth: 64 },
            )?;
            let graph = build_unity_asset_graph(&inventory);
            print_json(&graph)?;
        }
        Command::ExportUnityResources { path, output } => {
            let inventory = scan_installation(
                &path,
                &ScanOptions { max_files: 1_000_000, max_depth: 64 },
            )?;
            let graph = build_unity_asset_graph(&inventory);
            fs::create_dir_all(&output)?;
            #[derive(serde::Serialize)]
            struct ExportedResource<'a> {
                resource: &'a UnityResourceNode,
                exported_payload: Option<String>,
                error: Option<String>,
            }
            let mut manifest = Vec::with_capacity(graph.resources.len());
            for resource in &graph.resources {
                let source = inventory.root.join(&resource.file_path);
                let payload = match read_unity_serialized_object_payload(&source, resource.path_id) {
                    Ok(payload) => payload,
                    Err(error) => {
                        manifest.push(ExportedResource {
                            resource, exported_payload: None, error: Some(error.to_string()),
                        });
                        continue;
                    }
                };
                let resource_path = PathBuf::from(&resource.file_path);
                let basename = resource_path
                    .file_name().and_then(|name| name.to_str()).unwrap_or("unity-assets");
                let filename = format!("{}-{}-{:?}.unityobj", basename, resource.path_id, resource.kind)
                    .replace(':', "_");
                let destination = output.join(&filename);
                let write_result = (|| -> Result<(), Box<dyn std::error::Error>> {
                    use std::io::Write;
                    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&destination)?;
                    file.write_all(&payload)?;
                    Ok(())
                })();
                match write_result {
                    Ok(()) => manifest.push(ExportedResource {
                        resource, exported_payload: Some(filename), error: None,
                    }),
                    Err(error) => manifest.push(ExportedResource {
                        resource, exported_payload: None, error: Some(error.to_string()),
                    }),
                }
            }
            let manifest_path = output.join("unity-resource-manifest.json");
            let bytes = serde_json::to_vec_pretty(&manifest)?;
            use std::io::Write;
            let mut manifest_file = fs::OpenOptions::new().write(true).create_new(true).open(&manifest_path)?;
            manifest_file.write_all(&bytes)?;
            println!("exported {} resource records; manifest: {}", manifest.len(), manifest_path.display());
        }
        Command::ExportUnityMeshes { path, output } => {
            let inventory = scan_installation(
                &path,
                &ScanOptions { max_files: 1_000_000, max_depth: 64 },
            )?;
            let graph = build_unity_asset_graph(&inventory);
            let scene_export = build_unity_scene_export(&graph);
            let root = fs::canonicalize(&inventory.root)?;
            fs::create_dir_all(&output)?;
            #[derive(serde::Serialize)]
            struct MeshExport<'a> {
                file_path: &'a str,
                path_id: i64,
                output_directory: Option<String>,
                vertex_count: Option<usize>,
                primitive_count: Option<usize>,
                has_skinning_attributes: Option<bool>,
                skinned_vertex_count: Option<usize>,
                bind_pose_count: Option<usize>,
                skin_exported: bool,
                skinning_error: Option<String>,
                renderer_path_id: Option<i64>,
                error: Option<String>,
            }
            let mut manifest = Vec::new();
            for resource in &graph.resources {
                if resource.kind != reconstruction_analysis::UnityResourceKind::Mesh {
                    continue;
                }
                let mut record = MeshExport {
                    file_path: &resource.file_path,
                    path_id: resource.path_id,
                    output_directory: None,
                    vertex_count: None,
                    primitive_count: None,
                    has_skinning_attributes: None,
                    skinned_vertex_count: None,
                    bind_pose_count: None,
                    skin_exported: false,
                    skinning_error: None,
                    renderer_path_id: None,
                    error: None,
                };
                let source = root.join(&resource.file_path);
                let canonical_source = match fs::canonicalize(&source) {
                    Ok(value) if value.starts_with(&root) => value,
                    Ok(_) => {
                        record.error = Some("Mesh source resolves outside the game installation".into());
                        manifest.push(record);
                        continue;
                    }
                    Err(error) => {
                        record.error = Some(format!("cannot resolve Mesh source: {error}"));
                        manifest.push(record);
                        continue;
                    }
                };
                let external_vertex_data = match read_unity_mesh_external_vertex_stream(
                    &root,
                    &resource.file_path,
                    resource,
                ) {
                    Ok(value) => value,
                    Err(error) => {
                        record.error = Some(error);
                        manifest.push(record);
                        continue;
                    }
                };
                let decoded = match decode_unity_mesh_serialized_object_with_vertex_data(
                    &canonical_source,
                    resource.path_id,
                    external_vertex_data.as_deref(),
                ) {
                    Ok(value) => value,
                    Err(error) => {
                        record.error = Some(error.to_string());
                        manifest.push(record);
                        continue;
                    }
                };
                // A shared Unity Mesh can be instantiated by several renderers,
                // each with its own skeleton. Export one glTF per renderer.
                let mut renderer_matches = Vec::<(serde_json::Value, Vec<serde_json::Value>)>::new();
                for scene in scene_export["scenes"].as_array().into_iter().flatten() {
                    let scene_objects = scene["game_objects"].as_array().cloned().unwrap_or_default();
                    for game_object in &scene_objects {
                        for component in game_object["components"].as_array().into_iter().flatten() {
                            if component["kind"] != "SkinnedMeshRenderer" { continue; }
                            let references_mesh = component["references"].as_array().into_iter().flatten().any(|edge| {
                                edge["property_path"] == "m_Mesh"
                                    && edge["target_path_id"].as_i64() == Some(resource.path_id)
                                    && edge["target_file_path"].as_str().is_some_and(|file| {
                                        file.replace('\\', "/").eq_ignore_ascii_case(&resource.file_path.replace('\\', "/"))
                                    })
                            });
                            if references_mesh {
                                renderer_matches.push((component.clone(), scene_objects.clone()));
                            }
                        }
                    }
                }
                let variants = if decoded.joints0.is_some() && decoded.weights0.is_some() && !decoded.bind_poses.is_empty() {
                    if renderer_matches.is_empty() {
                        vec![(None, None, Some("no SkinnedMeshRenderer references this skinned Mesh".to_owned()))]
                    } else {
                        renderer_matches.iter().map(|(component, objects)| {
                            let renderer_id = component["path_id"].as_i64();
                            match build_unity_gltf_skin_for_renderer(component, objects, &decoded.bind_poses) {
                                Ok(skin) => (Some(renderer_id), Some(skin), None),
                                Err(error) => (Some(renderer_id), None, Some(error)),
                            }
                        }).collect::<Vec<_>>()
                    }
                } else {
                    if decoded.joints0.is_some() || !decoded.bind_poses.is_empty() {
                        record.skinning_error = Some("Mesh skin attributes or bind poses are incomplete".into());
                    }
                    vec![(None, None, None)]
                };

                let basename = Path::new(&resource.file_path)
                    .file_name().and_then(|name| name.to_str()).unwrap_or("unity-mesh");
                let safe_basename = basename.chars()
                    .map(|character| if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') { character } else { '_' })
                    .collect::<String>();
                for (renderer_id, skin, skin_error) in variants {
                    let mut variant_record = MeshExport {
                        file_path: record.file_path,
                        path_id: record.path_id,
                        output_directory: None,
                        vertex_count: None,
                        primitive_count: None,
                        has_skinning_attributes: None,
                        skinned_vertex_count: None,
                        bind_pose_count: None,
                        skin_exported: false,
                        skinning_error: skin_error.or_else(|| record.skinning_error.clone()),
                        renderer_path_id: renderer_id.flatten(),
                        error: None,
                    };
                    let asset = match skin.as_ref() {
                        Some(skin) => match encode_unity_mesh_gltf_with_skin(&decoded, skin) {
                            Ok(value) => { variant_record.skin_exported = true; value }
                            Err(error) => {
                                variant_record.skinning_error = Some(error.to_string());
                                match encode_unity_mesh_gltf(&decoded) {
                                    Ok(value) => value,
                                    Err(fallback_error) => {
                                        variant_record.error = Some(fallback_error.to_string());
                                        manifest.push(variant_record);
                                        continue;
                                    }
                                }
                            }
                        },
                        None => match encode_unity_mesh_gltf(&decoded) {
                            Ok(value) => value,
                            Err(error) => {
                                variant_record.error = Some(error.to_string());
                                manifest.push(variant_record);
                                continue;
                            }
                        }
                    };
                    let directory_name = match variant_record.renderer_path_id {
                        Some(renderer_id) => {
                            let renderer_file = renderer_matches.iter()
                                .find(|(component, _)| component["path_id"].as_i64() == Some(renderer_id))
                                .and_then(|(component, _)| component["file_path"].as_str())
                                .and_then(|file| Path::new(file).file_name())
                                .and_then(|name| name.to_str())
                                .unwrap_or("renderer");
                            let safe_renderer_file = renderer_file.chars()
                                .map(|character| if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') { character } else { '_' })
                                .collect::<String>();
                            format!("{safe_basename}-{}-renderer-{safe_renderer_file}-{renderer_id}", resource.path_id)
                        }
                        None => format!("{safe_basename}-{}", resource.path_id),
                    };
                    let mesh_directory = output.join(&directory_name);
                    if let Err(error) = fs::create_dir(&mesh_directory) {
                        variant_record.error = Some(format!("cannot create per-Mesh output directory: {error}"));
                        manifest.push(variant_record);
                        continue;
                    }
                    let write_result = (|| -> Result<(), Box<dyn std::error::Error>> {
                        let mut binary = fs::OpenOptions::new().write(true).create_new(true).open(mesh_directory.join("mesh.bin"))?;
                        binary.write_all(&asset.binary)?;
                        binary.flush()?;
                        let mut document = fs::OpenOptions::new().write(true).create_new(true).open(mesh_directory.join("mesh.gltf"))?;
                        document.write_all(asset.json.as_bytes())?;
                        document.flush()?;
                        Ok(())
                    })();
                    match write_result {
                        Ok(()) => {
                            variant_record.output_directory = Some(directory_name);
                            variant_record.vertex_count = Some(decoded.positions.len());
                            variant_record.primitive_count = Some(decoded.primitives.len());
                            variant_record.has_skinning_attributes = Some(decoded.joints0.is_some() && decoded.weights0.is_some());
                            variant_record.skinned_vertex_count = Some(decoded.joints0.as_ref().map_or(0, Vec::len));
                            variant_record.bind_pose_count = Some(decoded.bind_poses.len());
                        }
                        Err(error) => variant_record.error = Some(error.to_string()),
                    }
                    manifest.push(variant_record);
                }
            }
            let manifest_path = output.join("unity-mesh-conversion.json");
            let bytes = serde_json::to_vec_pretty(&manifest)?;
            let mut manifest_file = fs::OpenOptions::new().write(true).create_new(true).open(&manifest_path)?;
            manifest_file.write_all(&bytes)?;
            manifest_file.flush()?;
            println!("processed {} Unity Mesh resources -> {}", manifest.len(), output.display());
        }
        Command::ExportUnityMaterials { path, output } => {
            let inventory = scan_installation(
                &path,
                &ScanOptions { max_files: 1_000_000, max_depth: 64 },
            )?;
            let graph = build_unity_asset_graph(&inventory);
            let root = fs::canonicalize(&inventory.root)?;
            fs::create_dir_all(&output)?;

            #[derive(serde::Serialize)]
            struct TextureBinding {
                property: String,
                semantic: String,
                file_path: Option<String>,
                path_id: i64,
                resolved: bool,
                gltf_texture: Option<usize>,
            }
            #[derive(serde::Serialize)]
            struct MaterialRecord {
                file_path: String,
                path_id: i64,
                name: Option<String>,
                shader: Option<(String, i64)>,
                base_color: Option<[f64; 4]>,
                metallic: Option<f64>,
                roughness: Option<f64>,
                emission: Option<[f64; 4]>,
                alpha_cutoff: Option<f64>,
                texture_bindings: Vec<TextureBinding>,
                preserved_properties: Vec<reconstruction_formats::UnityObjectProperty>,
                warnings: Vec<String>,
            }
            #[derive(serde::Serialize)]
            struct RendererAssignment {
                renderer_file: String,
                renderer_path_id: i64,
                game_object_file: String,
                game_object_path_id: i64,
                material_slot: usize,
                material_file: Option<String>,
                material_path_id: i64,
                resolved: bool,
            }
            #[derive(serde::Serialize)]
            struct MaterialManifest {
                format: &'static str,
                materials: Vec<MaterialRecord>,
                renderer_assignments: Vec<RendererAssignment>,
                warnings: Vec<String>,
            }

            fn scalar_float(
                properties: &[reconstruction_formats::UnityObjectProperty],
                path: &str,
            ) -> Option<f64> {
                properties.iter().find(|p| p.property_path == path).and_then(|p| match &p.value {
                    reconstruction_formats::UnityScalarValue::Float(v) => Some(*v),
                    reconstruction_formats::UnityScalarValue::Signed(v) => Some(*v as f64),
                    reconstruction_formats::UnityScalarValue::Unsigned(v) => Some(*v as f64),
                    _ => None,
                })
            }
            fn scalar_string(
                properties: &[reconstruction_formats::UnityObjectProperty],
                path: &str,
            ) -> Option<String> {
                properties.iter().find(|p| p.property_path == path).and_then(|p| match &p.value {
                    reconstruction_formats::UnityScalarValue::String(v) => Some(v.clone()),
                    _ => None,
                })
            }
            fn saved_entries(
                properties: &[reconstruction_formats::UnityObjectProperty],
                collection: &str,
            ) -> std::collections::BTreeMap<usize, (String, String)> {
                let prefix = format!("m_SavedProperties.{collection}.Array.data[");
                let mut names = std::collections::BTreeMap::new();
                for property in properties {
                    let Some(rest) = property.property_path.strip_prefix(&prefix) else { continue };
                    let Some((index, suffix)) = rest.split_once(']') else { continue };
                    if suffix != ".first" { continue; }
                    let Ok(index) = index.parse::<usize>() else { continue };
                    if let reconstruction_formats::UnityScalarValue::String(name) = &property.value {
                        names.insert(index, (name.clone(), format!("{prefix}{index}]")));
                    }
                }
                names
            }
            fn color_from_saved(
                properties: &[reconstruction_formats::UnityObjectProperty],
                collection: &str,
                aliases: &[&str],
            ) -> Option<[f64; 4]> {
                let entries = saved_entries(properties, collection);
                let (_, base) = entries.values().find(|(name, _)| aliases.contains(&name.as_str()))?;
                Some([
                    scalar_float(properties, &format!("{base}.second.r"))?,
                    scalar_float(properties, &format!("{base}.second.g"))?,
                    scalar_float(properties, &format!("{base}.second.b"))?,
                    scalar_float(properties, &format!("{base}.second.a")).unwrap_or(1.0),
                ])
            }
            fn float_from_saved(
                properties: &[reconstruction_formats::UnityObjectProperty],
                collection: &str,
                aliases: &[&str],
            ) -> Option<f64> {
                let entries = saved_entries(properties, collection);
                let (_, base) = entries.values().find(|(name, _)| aliases.contains(&name.as_str()))?;
                scalar_float(properties, &format!("{base}.second"))
            }
            fn texture_semantic(name: &str) -> &'static str {
                let lower = name.to_ascii_lowercase();
                if lower.contains("bump") || lower.contains("normal") { "normal" }
                else if lower.contains("metallicgloss") || lower.contains("metallic_roughness") || lower.contains("metallicroughness") { "metallic_roughness" }
                else if lower.contains("metal") { "metallic_source" }
                else if lower.contains("emission") { "emissive" }
                else if lower.contains("occlusion") { "occlusion" }
                else if lower.contains("detail") { "detail" }
                else if lower.contains("maintex") || lower.contains("basemap") || lower.contains("albedo") || lower.contains("basecolor") { "base_color" }
                else { "unknown" }
            }
            fn normalized(path: &str) -> String {
                path.replace('\\', "/").to_ascii_lowercase()
            }

            let materials = graph.resources.iter()
                .filter(|resource| resource.kind == reconstruction_analysis::UnityResourceKind::Material)
                .collect::<Vec<_>>();
            let mut material_records = Vec::with_capacity(materials.len());
            let mut material_keys = std::collections::BTreeSet::new();
            for material in &materials {
                material_keys.insert((normalized(&material.file_path), material.path_id));
            }
            let texture_resources = graph.resources.iter()
                .filter(|resource| resource.kind == reconstruction_analysis::UnityResourceKind::Texture2D)
                .map(|resource| ((normalized(&resource.file_path), resource.path_id), resource))
                .collect::<std::collections::BTreeMap<_, _>>();
            let mut exported_texture_indices = std::collections::BTreeMap::<(String, i64, String), usize>::new();
            let mut gltf_images = Vec::<serde_json::Value>::new();
            let mut gltf_textures = Vec::<serde_json::Value>::new();
            let mut texture_stream_bytes = 0_u64;

            for material in &materials {
                let mut warnings = Vec::new();
                let name = scalar_string(&material.properties, "m_Name");
                let shader_edge = material.references.iter().find(|edge| edge.property_path == "m_Shader");
                let shader = shader_edge.map(|edge| (
                    edge.target_file_path.clone().unwrap_or_else(|| material.file_path.clone()),
                    edge.target_path_id,
                ));
                let base_color = color_from_saved(&material.properties, "m_Colors", &["_BaseColor", "_Color"]);
                let emission = color_from_saved(&material.properties, "m_Colors", &["_EmissionColor"]);
                let metallic = float_from_saved(&material.properties, "m_Floats", &["_Metallic"]);
                let smoothness = float_from_saved(&material.properties, "m_Floats", &["_Smoothness", "_Glossiness"]);
                let roughness = smoothness.map(|value| 1.0 - value.clamp(0.0, 1.0));
                let alpha_cutoff = float_from_saved(&material.properties, "m_Floats", &["_Cutoff"]);
                if shader.is_none() { warnings.push("shader PPtr was not resolved from the material payload".into()); }
                let texture_names = saved_entries(&material.properties, "m_TexEnvs");
                let mut texture_bindings = Vec::new();
                for edge in material.references.iter().filter(|edge| edge.property_path.contains("m_SavedProperties.m_TexEnvs") && edge.property_path.ends_with("m_Texture")) {
                    let index = edge.property_path.split("data[").nth(1)
                        .and_then(|v| v.split(']').next()).and_then(|v| v.parse::<usize>().ok());
                    let property = index.and_then(|i| texture_names.get(&i).map(|v| v.0.clone()))
                        .unwrap_or_else(|| format!("texture@{}", edge.target_path_id));
                    let target_file = edge.target_file_path.clone()
                        .unwrap_or_else(|| material.file_path.clone());
                    let semantic = texture_semantic(&property).to_owned();
                    let texture_key = (normalized(&target_file), edge.target_path_id);
                    let export_key = (texture_key.0.clone(), texture_key.1, semantic.clone());
                    let mut gltf_texture = exported_texture_indices.get(&export_key).copied();
                    if gltf_texture.is_none() && edge.target_resolved {
                        if let Some(texture_resource) = texture_resources.get(&texture_key) {
                            match export_unity_texture_png(
                                texture_resource,
                                &root,
                                &output,
                                &semantic,
                                2 * 1024 * 1024 * 1024 - texture_stream_bytes,
                            ) {
                                Ok((uri, source_bytes)) if texture_stream_bytes
                                    .checked_add(source_bytes).is_some_and(|sum| sum <= 2 * 1024 * 1024 * 1024) => {
                                    texture_stream_bytes += source_bytes;
                                    let texture_index = gltf_textures.len();
                                    gltf_images.push(serde_json::json!({ "uri": uri }));
                                    gltf_textures.push(serde_json::json!({ "source": texture_index }));
                                    exported_texture_indices.insert(export_key, texture_index);
                                    gltf_texture = Some(texture_index);
                                }
                                Ok((_uri, _)) => warnings.push(format!(
                                    "texture {}:{} ({property}) exceeds the aggregate 2 GiB export limit",
                                    target_file, edge.target_path_id
                                )),
                                Err(error) => warnings.push(format!(
                                    "texture {}:{} ({property}) was not exported: {error}",
                                    target_file, edge.target_path_id
                                )),
                            }
                        } else {
                            warnings.push(format!(
                                "texture target {}:{} ({property}) is absent from the indexed resource graph",
                                target_file, edge.target_path_id
                            ));
                        }
                    }
                    texture_bindings.push(TextureBinding {
                        semantic,
                        property,
                        file_path: Some(target_file),
                        path_id: edge.target_path_id,
                        resolved: edge.target_resolved,
                        gltf_texture,
                    });
                }
                texture_bindings.sort_by(|a, b| a.property.cmp(&b.property).then_with(|| a.path_id.cmp(&b.path_id)));
                material_records.push(MaterialRecord {
                    file_path: material.file_path.clone(),
                    path_id: material.path_id,
                    name,
                    shader,
                    base_color,
                    metallic,
                    roughness,
                    emission,
                    alpha_cutoff,
                    texture_bindings,
                    preserved_properties: material.properties.clone(),
                    warnings,
                });
            }

            let mut renderer_assignments = Vec::new();
            for component in graph.components.iter().filter(|component| component.kind == "MeshRenderer" || component.kind == "SkinnedMeshRenderer") {
                for edge in component.references.iter().filter(|edge| edge.property_path.contains("m_Materials") && edge.target_path_id != 0) {
                    let slot = edge.property_path.split("data[").nth(1)
                        .and_then(|v| v.split(']').next()).and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
                    let target_file = edge.target_file_path.clone();
                    let resolved = target_file.as_ref().is_some_and(|file| material_keys.contains(&(normalized(file), edge.target_path_id)));
                    renderer_assignments.push(RendererAssignment {
                        renderer_file: component.file_path.clone(),
                        renderer_path_id: component.path_id,
                        game_object_file: component.owner.file_path.clone(),
                        game_object_path_id: component.owner.path_id,
                        material_slot: slot,
                        material_file: target_file,
                        material_path_id: edge.target_path_id,
                        resolved: resolved && edge.target_resolved,
                    });
                }
            }
            renderer_assignments.sort_by(|a, b| normalized(&a.renderer_file).cmp(&normalized(&b.renderer_file))
                .then_with(|| a.renderer_path_id.cmp(&b.renderer_path_id))
                .then_with(|| a.material_slot.cmp(&b.material_slot)));
            let warnings = graph.warnings.iter().take(10_000).cloned().collect();
            let manifest = MaterialManifest {
                format: "reconstruction-unity-materials-v1",
                materials: material_records,
                renderer_assignments,
                warnings,
            };

            // A glTF material library is valid without meshes or scenes. Texture PPtrs and
            // original Unity values remain in extras until image conversion is available.
            let gltf_materials = manifest.materials.iter().map(|material| {
                let mut pbr = serde_json::json!({
                    "metallicFactor": material.metallic.unwrap_or(0.0).clamp(0.0, 1.0),
                    "roughnessFactor": material.roughness.unwrap_or(1.0).clamp(0.0, 1.0),
                });
                if let Some(color) = material.base_color {
                    pbr["baseColorFactor"] = serde_json::json!(color.map(|v| v.clamp(0.0, 1.0)));
                }
                for binding in &material.texture_bindings {
                    let Some(index) = binding.gltf_texture else { continue };
                    let texture_info = serde_json::json!({ "index": index });
                    match binding.semantic.as_str() {
                        "base_color" => pbr["baseColorTexture"] = texture_info,
                        "metallic_roughness" => pbr["metallicRoughnessTexture"] = texture_info,
                        _ => {}
                    }
                }
                let mut document = serde_json::json!({
                    "name": material.name,
                    "pbrMetallicRoughness": pbr,
                    "extras": {
                        "unity": {
                            "filePath": material.file_path,
                            "pathId": material.path_id,
                            "shader": material.shader,
                            "textureBindings": material.texture_bindings,
                            "properties": material.preserved_properties,
                            "warnings": material.warnings,
                        }
                    }
                });
                for binding in &material.texture_bindings {
                    let Some(index) = binding.gltf_texture else { continue };
                    let texture_info = serde_json::json!({ "index": index });
                    match binding.semantic.as_str() {
                        "normal" => document["normalTexture"] = texture_info,
                        "emissive" => document["emissiveTexture"] = texture_info,
                        "occlusion" => document["occlusionTexture"] = texture_info,
                        _ => {}
                    }
                }
                if let Some(emission) = material.emission {
                    document["emissiveFactor"] = serde_json::json!([
                        emission[0].max(0.0).min(1.0),
                        emission[1].max(0.0).min(1.0),
                        emission[2].max(0.0).min(1.0)
                    ]);
                }
                if let Some(cutoff) = material.alpha_cutoff {
                    document["alphaMode"] = serde_json::json!("MASK");
                    document["alphaCutoff"] = serde_json::json!(cutoff.clamp(0.0, 1.0));
                } else if material.base_color.is_some_and(|color| color[3] < 0.999) {
                    document["alphaMode"] = serde_json::json!("BLEND");
                }
                document
            }).collect::<Vec<_>>();
            let gltf_document = serde_json::json!({
                "asset": { "version": "2.0", "generator": "Reconstruction Platform" },
                "materials": gltf_materials,
                "textures": gltf_textures,
                "images": gltf_images
            });
            let gltf_path = output.join("unity-materials.gltf");
            let gltf_bytes = serde_json::to_vec_pretty(&gltf_document)?;
            let mut gltf_file = fs::OpenOptions::new().write(true).create_new(true).open(&gltf_path)?;
            gltf_file.write_all(&gltf_bytes)?;
            gltf_file.flush()?;

            let manifest_path = output.join("unity-material-reconstruction.json");
            let bytes = serde_json::to_vec_pretty(&manifest)?;
            let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&manifest_path)?;
            file.write_all(&bytes)?;
            file.flush()?;
            println!(
                "exported {} Unity Materials, {} MeshRenderer assignments -> {} and {}",
                manifest.materials.len(), manifest.renderer_assignments.len(),
                gltf_path.display(), manifest_path.display()
            );
        }
        Command::ExportUnityScenes { path, output } => {
            let inventory = scan_installation(
                &path,
                &ScanOptions { max_files: 1_000_000, max_depth: 64 },
            )?;
            let graph = build_unity_asset_graph(&inventory);
            let scene_export = build_unity_scene_export(&graph);
            fs::create_dir_all(&output)?;
            let manifest_path = output.join("unity-scene-reconstruction.json");
            let bytes = serde_json::to_vec_pretty(&scene_export)?;
            let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&manifest_path)?;
            file.write_all(&bytes)?;
            file.flush()?;
            println!(
                "exported {} Unity scene records and {} GameObjects -> {}",
                scene_export["scenes"].as_array().map_or(0, Vec::len),
                scene_export["game_object_count"].as_u64().unwrap_or(0),
                manifest_path.display()
            );
        }
        Command::ExportUnityStreams { path, output } => {
            let inventory = scan_installation(
                &path,
                &ScanOptions { max_files: 1_000_000, max_depth: 64 },
            )?;
            let graph = build_unity_asset_graph(&inventory);
            let root = fs::canonicalize(&inventory.root)?;
            fs::create_dir_all(&output)?;
            #[derive(serde::Serialize)]
            struct StreamExport<'a> {
                file_path: &'a str,
                path_id: i64,
                kind: reconstruction_analysis::UnityResourceKind,
                source_stream: Option<String>,
                offset: Option<u64>,
                size: Option<u64>,
                exported_file: Option<String>,
                error: Option<String>,
            }
            let mut manifest = Vec::new();
            let mut total_exported = 0_u64;
            const MAX_STREAM_BYTES: u64 = 512 * 1024 * 1024;
            const MAX_TOTAL_STREAM_BYTES: u64 = 2 * 1024 * 1024 * 1024;

            for resource in &graph.resources {
                if !matches!(
                    resource.kind,
                    reconstruction_analysis::UnityResourceKind::Texture2D
                        | reconstruction_analysis::UnityResourceKind::AudioClip
                ) {
                    continue;
                }
                let (stream_path, offset, size) = unity_external_stream_metadata(resource);
                let (Some(stream_path_value), Some(offset_value), Some(size_value)) =
                    (stream_path.as_deref(), offset, size)
                else {
                    continue;
                };
                if size_value == 0 {
                    continue;
                }
                let mut record = StreamExport {
                    file_path: &resource.file_path,                    path_id: resource.path_id,                    kind: resource.kind,                    source_stream: Some(stream_path_value.to_owned()),                    offset: Some(offset_value),
                    size: Some(size_value),
                    exported_file: None,
                    error: None,
                };
                let relative = Path::new(stream_path_value);
                if relative.is_absolute()
                    || stream_path_value.contains(':')
                    || relative.components().any(|component| !matches!(component, Component::Normal(_)))
                {
                    record.error = Some("external stream path is not a safe relative filesystem path".into());
                    manifest.push(record);
                    continue;
                }
                if size_value > MAX_STREAM_BYTES
                    || total_exported.checked_add(size_value).is_none_or(|sum| sum > MAX_TOTAL_STREAM_BYTES)
                {
                    record.error = Some("external stream exceeds per-file or total export limit".into());
                    manifest.push(record);
                    continue;
                }

                let asset_parent = Path::new(&resource.file_path).parent().unwrap_or(Path::new(""));
                let candidates = [root.join(relative), root.join(asset_parent).join(relative)];
                let mut source = None;
                for candidate in candidates {
                    let Ok(canonical) = fs::canonicalize(&candidate) else { continue };
                    if !canonical.starts_with(&root) || !canonical.is_file() {
                        continue;
                    }
                    source = Some(canonical);
                    break;
                }
                let Some(source_path) = source else {
                    record.error = Some("external stream file was not found inside the game directory".into());
                    manifest.push(record);
                    continue;
                };

                let export_result = (|| -> Result<String, Box<dyn std::error::Error>> {
                    let mut file = fs::File::open(&source_path)?;
                    let file_size = file.metadata()?.len();
                    let end = offset_value.checked_add(size_value)
                        .ok_or("external stream range overflow")?;
                    if end > file_size {
                        return Err("external stream range exceeds source file".into());
                    }
                    file.seek(SeekFrom::Start(offset_value))?;
                    let output_name = format!(
                        "{}-{}-{:?}-stream.bin",
                        Path::new(&resource.file_path).file_name()
                            .and_then(|name| name.to_str()).unwrap_or("unity"),
                        resource.path_id,
                        resource.kind
                    ).chars().map(|ch| if matches!(ch, '/' | '\\' | ':') { '_' } else { ch }).collect::<String>();
                    let destination = output.join(&output_name);
                    let mut target = fs::OpenOptions::new().write(true).create_new(true).open(&destination)?;
                    let mut limited = file.take(size_value);
                    let copied = std::io::copy(&mut limited, &mut target)?;
                    if copied != size_value {
                        return Err("external stream ended before the declared size".into());
                    }
                    target.flush()?;
                    Ok(output_name)
                })();
                match export_result {
                    Ok(filename) => {
                        total_exported += size_value;
                        record.exported_file = Some(filename);
                    }
                    Err(error) => record.error = Some(error.to_string()),
                }
                manifest.push(record);
            }

            let manifest_path = output.join("unity-external-streams.json");
            let bytes = serde_json::to_vec_pretty(&manifest)?;
            let mut manifest_file = fs::OpenOptions::new().write(true).create_new(true).open(&manifest_path)?;
            manifest_file.write_all(&bytes)?;
            println!(
                "exported {} external stream records ({} bytes); manifest: {}",
                manifest.iter().filter(|entry| entry.exported_file.is_some()).count(),
                total_exported,
                manifest_path.display()
            );
        }
        Command::ConvertUnityTextures { path, output } => {
            let inventory = scan_installation(
                &path,
                &ScanOptions { max_files: 1_000_000, max_depth: 64 },
            )?;
            let graph = build_unity_asset_graph(&inventory);
            let root = fs::canonicalize(&inventory.root)?;
            fs::create_dir_all(&output)?;
            #[derive(serde::Serialize)]
            struct TextureExport<'a> {
                file_path: &'a str,
                path_id: i64,
                width: Option<u32>,
                height: Option<u32>,
                texture_format: Option<i64>,
                source_stream: Option<String>,
                output_file: Option<String>,
                error: Option<String>,
            }
            let mut manifest = Vec::new();
            let mut total_stream_bytes = 0_u64;
            const MAX_STREAM_BYTES: u64 = 512 * 1024 * 1024;
            const MAX_TOTAL_STREAM_BYTES: u64 = 2 * 1024 * 1024 * 1024;

            for resource in &graph.resources {
                if resource.kind != reconstruction_analysis::UnityResourceKind::Texture2D {
                    continue;
                }
                let integer_property = |name: &str| resource.properties.iter()
                    .find(|property| property.property_path == name)
                    .and_then(|property| match &property.value {
                        reconstruction_formats::UnityScalarValue::Signed(value) => Some(*value),
                        reconstruction_formats::UnityScalarValue::Unsigned(value) => i64::try_from(*value).ok(),
                        _ => None,
                    });
                let string_property = |name: &str| resource.properties.iter()
                    .find(|property| property.property_path == name)
                    .and_then(|property| match &property.value {
                        reconstruction_formats::UnityScalarValue::String(value) => Some(value.clone()),
                        _ => None,
                    });
                let width = integer_property("m_Width").and_then(|value| u32::try_from(value).ok());
                let height = integer_property("m_Height").and_then(|value| u32::try_from(value).ok());
                let texture_format = integer_property("m_TextureFormat");
                let stream_path = string_property("m_StreamData.path");
                let mut record = TextureExport {
                    file_path: &resource.file_path,
                    path_id: resource.path_id,
                    width,
                    height,
                    texture_format,
                    source_stream: stream_path.clone(),
                    output_file: None,
                    error: None,
                };

                let (Some(width), Some(height), Some(texture_format), Some(stream_path)) =
                    (width, height, texture_format, stream_path)
                else {
                    record.error = Some("texture metadata is incomplete or unavailable in its TypeTree".into());
                    manifest.push(record);
                    continue;
                };
                if stream_path.is_empty() {
                    record.error = Some("texture data is inline in the SerializedFile; inline image payload decoding is not implemented yet".into());
                    manifest.push(record);
                    continue;
                }
                let relative = Path::new(&stream_path);
                if relative.is_absolute()
                    || stream_path.contains(':')
                    || relative.components().any(|component| !matches!(component, Component::Normal(_)))
                {
                    record.error = Some("external stream path is not a safe relative filesystem path".into());
                    manifest.push(record);
                    continue;
                }
                let offset = integer_property("m_StreamData.offset").and_then(|value| u64::try_from(value).ok());
                let size = integer_property("m_StreamData.size").and_then(|value| u64::try_from(value).ok());
                let (Some(offset), Some(size)) = (offset, size) else {
                    record.error = Some("external stream offset or size is missing".into());
                    manifest.push(record);
                    continue;
                };
                if size == 0 || size > MAX_STREAM_BYTES
                    || total_stream_bytes.checked_add(size).is_none_or(|sum| sum > MAX_TOTAL_STREAM_BYTES)
                {
                    record.error = Some("external stream is empty or exceeds export safety limits".into());
                    manifest.push(record);
                    continue;
                }

                let asset_parent = Path::new(&resource.file_path).parent().unwrap_or(Path::new(""));
                let candidates = [root.join(relative), root.join(asset_parent).join(relative)];
                let mut source_path = None;
                for candidate in candidates {
                    let Ok(canonical) = fs::canonicalize(&candidate) else { continue };
                    if canonical.starts_with(&root) && canonical.is_file() {
                        source_path = Some(canonical);
                        break;
                    }
                }
                let Some(source_path) = source_path else {
                    record.error = Some("external stream file was not found inside the game directory".into());
                    manifest.push(record);
                    continue;
                };

                total_stream_bytes += size;
                let conversion = (|| -> Result<String, Box<dyn std::error::Error>> {
                    let mut source = fs::File::open(&source_path)?;
                    let end = offset.checked_add(size).ok_or("external stream range overflow")?;
                    if end > source.metadata()?.len() {
                        return Err("external stream range exceeds source file".into());
                    }
                    source.seek(SeekFrom::Start(offset))?;
                    let mut limited = source.take(size);
                    let mut encoded = Vec::with_capacity(usize::try_from(size)?);
                    limited.read_to_end(&mut encoded)?;
                    if encoded.len() as u64 != size {
                        return Err("external stream ended before the declared size".into());
                    }
                    let rgba = reconstruction_formats::decode_unity_texture_rgba8(
                        &encoded, width, height, texture_format,
                    )?;
                    let output_name = format!(
                        "{}-{}-{}x{}-{}.tga",
                        resource.file_path.chars()
                            .map(|ch| if matches!(ch, '/' | '\\' | ':') { '_' } else { ch })
                            .collect::<String>(),
                        resource.path_id, width, height, texture_format
                    );
                    write_tga(&output.join(&output_name), width, height, &rgba)?;
                    Ok(output_name)
                })();
                match conversion {
                    Ok(filename) => {
                        record.output_file = Some(filename);
                    }
                    Err(error) => record.error = Some(error.to_string()),
                }
                manifest.push(record);
            }

            let manifest_path = output.join("unity-texture-conversion.json");
            let bytes = serde_json::to_vec_pretty(&manifest)?;
            let mut manifest_file = fs::OpenOptions::new().write(true).create_new(true).open(&manifest_path)?;
            manifest_file.write_all(&bytes)?;
            println!(
                "converted {} Unity textures ({} source bytes); manifest: {}",
                manifest.iter().filter(|entry| entry.output_file.is_some()).count(),
                total_stream_bytes,
                manifest_path.display()
            );
        }

        Command::ConvertUnityAudio { path, output } => {
            let inventory = scan_installation(
                &path,
                &ScanOptions { max_files: 1_000_000, max_depth: 64 },
            )?;
            let graph = build_unity_asset_graph(&inventory);
            let root = fs::canonicalize(&inventory.root)?;
            fs::create_dir_all(&output)?;
            #[derive(serde::Serialize)]
            struct AudioExport<'a> {
                file_path: &'a str,
                path_id: i64,
                channels: Option<u32>,
                sample_rate: Option<u32>,
                bits_per_sample: Option<u16>,
                compression_format: Option<i64>,
                output_file: Option<String>,
                error: Option<String>,
            }
            let mut manifest = Vec::new();
            let mut total_stream_bytes = 0_u64;
            const MAX_STREAM_BYTES: u64 = 512 * 1024 * 1024;
            const MAX_TOTAL_STREAM_BYTES: u64 = 2 * 1024 * 1024 * 1024;

            for resource in &graph.resources {
                if resource.kind != reconstruction_analysis::UnityResourceKind::AudioClip {
                    continue;
                }
                let integer_property = |name: &str| resource.properties.iter()
                    .find(|property| property.property_path == name)
                    .and_then(|property| match &property.value {
                        reconstruction_formats::UnityScalarValue::Signed(value) => Some(*value),
                        reconstruction_formats::UnityScalarValue::Unsigned(value) => i64::try_from(*value).ok(),
                        _ => None,
                    });
                let channels = integer_property("m_Channels").and_then(|v| u32::try_from(v).ok());
                let sample_rate = integer_property("m_Frequency").and_then(|v| u32::try_from(v).ok());
                let bits = integer_property("m_BitsPerSample").and_then(|v| u16::try_from(v).ok());
                let compression = integer_property("m_CompressionFormat");
                let (stream_path, offset, size) = unity_external_stream_metadata(resource);
                let mut record = AudioExport {
                    file_path: &resource.file_path,
                    path_id: resource.path_id,
                    channels,
                    sample_rate,
                    bits_per_sample: bits,
                    compression_format: compression,
                    output_file: None,
                    error: None,
                };
                let (Some(channels), Some(sample_rate), Some(bits), Some(compression),
                    Some(stream_path), Some(offset), Some(size)) =
                    (channels, sample_rate, bits, compression, stream_path, offset, size)
                else {
                    record.error = Some("AudioClip metadata or external stream reference is incomplete".into());
                    manifest.push(record);
                    continue;
                };
                if compression != 0 {
                    record.error = Some(format!("Unity AudioClip compression format {compression} is not PCM; no lossy or proprietary decoder is applied"));
                    manifest.push(record);
                    continue;
                }
                if size == 0 || size > MAX_STREAM_BYTES
                    || total_stream_bytes.checked_add(size).is_none_or(|sum| sum > MAX_TOTAL_STREAM_BYTES)
                {
                    record.error = Some("audio stream is empty or exceeds conversion safety limits".into());
                    manifest.push(record);
                    continue;
                }
                let relative = Path::new(&stream_path);
                if relative.is_absolute() || stream_path.contains(':')
                    || relative.components().any(|component| !matches!(component, Component::Normal(_)))
                {
                    record.error = Some("external audio stream path is not a safe relative filesystem path".into());
                    manifest.push(record);
                    continue;
                }
                let asset_parent = Path::new(&resource.file_path).parent().unwrap_or(Path::new(""));
                let candidates = [root.join(relative), root.join(asset_parent).join(relative)];
                let mut source_path = None;
                for candidate in candidates {
                    let Ok(canonical) = fs::canonicalize(&candidate) else { continue };
                    if canonical.starts_with(&root) && canonical.is_file() {
                        source_path = Some(canonical);
                        break;
                    }
                }
                let Some(source_path) = source_path else {
                    record.error = Some("external audio stream file was not found inside the game directory".into());
                    manifest.push(record);
                    continue;
                };
                let conversion = (|| -> Result<String, Box<dyn std::error::Error>> {
                    let mut source = fs::File::open(&source_path)?;
                    let end = offset.checked_add(size).ok_or("audio stream range overflow")?;
                    if end > source.metadata()?.len() {
                        return Err("audio stream range exceeds source file".into());
                    }
                    source.seek(SeekFrom::Start(offset))?;
                    let mut limited = source.take(size);
                    let mut pcm = Vec::with_capacity(usize::try_from(size)?);
                    limited.read_to_end(&mut pcm)?;
                    if pcm.len() as u64 != size {
                        return Err("audio stream ended before the declared size".into());
                    }
                    let filename = format!(
                        "{}-{}-{}ch-{}hz-{}bit.wav",
                        resource.file_path.chars().map(|ch| if matches!(ch, '/' | '\\' | ':') { '_' } else { ch }).collect::<String>(),
                        resource.path_id, channels, sample_rate, bits
                    );
                    write_pcm_wav(&output.join(&filename), &pcm, channels, sample_rate, bits)?;
                    Ok(filename)
                })();
                match conversion {
                    Ok(filename) => {
                        total_stream_bytes += size;
                        record.output_file = Some(filename);
                    }
                    Err(error) => record.error = Some(error.to_string()),
                }
                manifest.push(record);
            }
            let manifest_path = output.join("unity-audio-conversion.json");
            let bytes = serde_json::to_vec_pretty(&manifest)?;
            let mut manifest_file = fs::OpenOptions::new().write(true).create_new(true).open(&manifest_path)?;
            manifest_file.write_all(&bytes)?;
            println!(
                "converted {} PCM Unity AudioClips ({} source bytes); manifest: {}",
                manifest.iter().filter(|entry| entry.output_file.is_some()).count(),
                total_stream_bytes,
                manifest_path.display()
            );
        }
        Command::Discover => {
            let candidates = discover_installations();
            print_json(&candidates)?;
        }
        Command::Analyze { path, max_files, max_depth } => {
            let inventory = scan_installation(path, &ScanOptions { max_files, max_depth })?;
            let analysis = analyze_installation(&inventory);
            let binary_inspections = inspect_installation_binaries(&inventory);
            print_json(&InstallationAnalysis {
                inventory,
                analysis,
                binary_inspections,
            })?;
        }
        Command::Scan {
            path,
            max_files,
            max_depth,
        } => {
            let options = ScanOptions {
                max_files,
                max_depth,
            };
            let report = scan_installation(path, &options)?;
            print_json(&report)?;
        }
    }
    Ok(())
}




/// Resolve and read an optional external Unity Mesh vertex stream. All paths are
/// constrained to the canonical game root and all ranges are bounded before allocation.
fn read_unity_mesh_external_vertex_stream(
    root: &Path,
    asset_relative: &str,
    resource: &UnityResourceNode,
) -> Result<Option<Vec<u8>>, String> {
    let property = |name: &str| resource.properties.iter()
        .find(|value| value.property_path == name)
        .map(|value| &value.value);
    let stream_path = match property("m_StreamData.path") {
        Some(reconstruction_formats::UnityScalarValue::String(value)) if !value.is_empty() => value,
        _ => return Ok(None),
    };
    let number = |name: &str| -> Option<u64> {
        match property(name)? {
            reconstruction_formats::UnityScalarValue::Unsigned(value) => Some(*value),
            reconstruction_formats::UnityScalarValue::Signed(value) if *value >= 0 => Some(*value as u64),
            _ => None,
        }
    };
    let offset = number("m_StreamData.offset")
        .ok_or_else(|| "external Mesh stream offset is missing or invalid".to_owned())?;
    let size = number("m_StreamData.size")
        .ok_or_else(|| "external Mesh stream size is missing or invalid".to_owned())?;
    if size == 0 { return Ok(None); }
    const MAX_MESH_STREAM_BYTES: u64 = 512 * 1024 * 1024;
    if size > MAX_MESH_STREAM_BYTES {
        return Err("external Mesh vertex stream exceeds the 512 MiB limit".into());
    }
    let relative = Path::new(stream_path);
    if relative.is_absolute() || stream_path.contains(':')
        || relative.components().any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err("external Mesh stream path is not a safe relative path".into());
    }
    let asset_parent = Path::new(asset_relative).parent().unwrap_or(Path::new(""));
    let candidates = [root.join(relative), root.join(asset_parent).join(relative)];
    let mut resolved = None;
    for candidate in candidates {
        let Ok(canonical) = fs::canonicalize(&candidate) else { continue };
        if canonical.starts_with(root) && canonical.is_file() {
            resolved = Some(canonical);
            break;
        }
    }
    let source = resolved.ok_or_else(|| "external Mesh stream was not found inside the game directory".to_owned())?;
    let mut file = fs::File::open(&source).map_err(|error| format!("cannot open external Mesh stream: {error}"))?;
    let file_size = file.metadata().map_err(|error| format!("cannot inspect external Mesh stream: {error}"))?.len();
    let end = offset.checked_add(size).ok_or_else(|| "external Mesh stream range overflow".to_owned())?;
    if end > file_size { return Err("external Mesh stream range exceeds source file".into()); }
    let length = usize::try_from(size).map_err(|_| "external Mesh stream size does not fit memory".to_owned())?;
    let mut bytes = vec![0_u8; length];
    file.seek(SeekFrom::Start(offset)).map_err(|error| format!("cannot seek external Mesh stream: {error}"))?;
    file.read_exact(&mut bytes).map_err(|error| format!("cannot read external Mesh stream: {error}"))?;
    Ok(Some(bytes))
}

/// Unity Texture2D commonly stores external data in m_StreamData, while AudioClip
/// uses the AudioResource fields m_Source/m_Offset/m_Size in many serialized versions.
/// Keep the legacy stream fields as a fallback for version-specific layouts.
fn unity_external_stream_metadata(
    resource: &UnityResourceNode,
) -> (Option<String>, Option<u64>, Option<u64>) {
    let string_property = |name: &str| resource.properties.iter()
        .find(|property| property.property_path == name)
        .and_then(|property| match &property.value {
            reconstruction_formats::UnityScalarValue::String(value) if !value.is_empty() => Some(value.clone()),
            _ => None,
        });
    let integer_property = |name: &str| resource.properties.iter()
        .find(|property| property.property_path == name)
        .and_then(|property| match &property.value {
            reconstruction_formats::UnityScalarValue::Signed(value) if *value >= 0 => Some(*value as u64),
            reconstruction_formats::UnityScalarValue::Unsigned(value) => Some(*value),
            _ => None,
        });

    let primary = if resource.kind == reconstruction_analysis::UnityResourceKind::AudioClip {
        ("m_Resource.m_Source", "m_Resource.m_Offset", "m_Resource.m_Size")
    } else {
        ("m_StreamData.path", "m_StreamData.offset", "m_StreamData.size")
    };
    let fallback = ("m_StreamData.path", "m_StreamData.offset", "m_StreamData.size");
    (
        string_property(primary.0).or_else(|| string_property(fallback.0)),
        integer_property(primary.1).or_else(|| integer_property(fallback.1)),
        integer_property(primary.2).or_else(|| integer_property(fallback.2)),
    )
}


/// Convert the indexed Unity object graph into a deterministic, scene-scoped
/// interchange manifest. Unknown component payloads and unresolved PPtrs are retained.
/// Build a per-instance copy of the affected component properties. Source graph
/// nodes are never mutated: each PrefabInstance receives its own overlay payload.
/// Analyze a PrefabInstance's source asset for Unity Prefab Variant inheritance.
/// A root PrefabInstance inside a .prefab asset (no Transform parent) is treated
/// as a variant link only when that asset has exactly one such root candidate.
/// This is intentionally analysis-only: variant overrides are not flattened here.
/// Compose one Prefab Variant level's object identities through every
/// derived variant and finally into the concrete scene PrefabInstance.
/// The returned intermediate key is always the object in this variant asset,
/// matching the instance_snapshot emitted by build_unity_prefab_instance_export.
fn compose_unity_prefab_variant_scene_mapping(
    scene_instance: &reconstruction_analysis::UnityPrefabInstanceNode,
    inheritance_chain: &[serde_json::Value],
    level_index: usize,
    all_prefabs: &[reconstruction_analysis::UnityPrefabInstanceNode],
    prefab_mappings: &[reconstruction_analysis::UnityPrefabObjectMapping],
) -> serde_json::Value {
    use std::collections::BTreeSet;

    let normalize = |path: &str| path.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase();
    let same_ref = |left: &reconstruction_analysis::UnityAssetObjectReference,
                    right: &reconstruction_analysis::UnityAssetObjectReference| {
        left.path_id == right.path_id && normalize(&left.file_path) == normalize(&right.file_path)
    };
    let root_ref = |entry: &serde_json::Value| -> Option<reconstruction_analysis::UnityAssetObjectReference> {
        Some(reconstruction_analysis::UnityAssetObjectReference {
            file_path: entry["root_prefab_instance"]["file_path"].as_str()?.to_owned(),
            path_id: entry["root_prefab_instance"]["path_id"].as_i64()?,
        })
    };
    let Some(level) = inheritance_chain.get(level_index) else {
        return serde_json::json!({"fully_composed":false,"mappings":[],"unresolved_mappings":[{"reason":"variant chain level is missing"}]});
    };
    let Some(level_root) = root_ref(level) else {
        return serde_json::json!({"fully_composed":false,"mappings":[],"unresolved_mappings":[{"reason":"variant root PrefabInstance reference is incomplete"}]});
    };
    let Some(level_node) = all_prefabs.iter().find(|candidate| {
        same_ref(
            &reconstruction_analysis::UnityAssetObjectReference {
                file_path: candidate.file_path.clone(), path_id: candidate.path_id
            },
            &level_root
        )
    }) else {
        return serde_json::json!({"fully_composed":false,"mappings":[],"unresolved_mappings":[{"root_prefab_instance":level_root,"reason":"variant root PrefabInstance is absent from the asset graph"}]});
    };

    let level_mappings = prefab_mappings.iter().filter(|mapping| {
        same_ref(&mapping.prefab_instance, &level_root)
    }).collect::<Vec<_>>();
    let mut mappings = Vec::new();
    let mut unresolved = Vec::new();
    let mut seen_intermediate = BTreeSet::new();

    let mut intermediate_mapping_counts = std::collections::BTreeMap::<(String, i64), usize>::new();
    for mapping in &level_mappings {
        *intermediate_mapping_counts.entry((
            normalize(&mapping.instance_object.file_path),
            mapping.instance_object.path_id
        )).or_default() += 1;
    }
    let mut source_objects = level_mappings.iter()
        .map(|mapping| mapping.instance_object.clone())
        .collect::<Vec<_>>();
    source_objects.extend(level_node.added_game_objects.iter().cloned());
    source_objects.extend(level_node.added_components.iter().cloned());
    source_objects.sort_by(|left, right| {
        (normalize(&left.file_path), left.path_id).cmp(&(normalize(&right.file_path), right.path_id))
    });
    source_objects.dedup_by(|left, right| same_ref(left, right));
    let source_object_count = source_objects.len();
    let mut suppressed = Vec::new();

    for intermediate in source_objects {
        let intermediate_key = (normalize(&intermediate.file_path), intermediate.path_id);
        if intermediate_mapping_counts.get(&intermediate_key).copied().unwrap_or_default() > 1 {
            unresolved.push(serde_json::json!({
                "intermediate_instance_object":intermediate,
                "reason":"variant asset object has multiple source-object mappings"
            }));
            continue;
        }
        if !seen_intermediate.insert(intermediate_key) {
            unresolved.push(serde_json::json!({
                "intermediate_instance_object":intermediate,
                "reason":"variant asset object has duplicate intermediate mappings"
            }));
            continue;
        }
        let mut current = intermediate.clone();
        let mut failed = None;
        let mut suppressed_by = None;

        // Walk from this variant level toward the most-derived variant asset.
        // A missing mapping is not automatically an error: a derived variant may
        // intentionally remove the object, in which case earlier-level changes
        // to that object are superseded and must not be materialized.
        for next_level in inheritance_chain.iter().skip(level_index + 1) {
            let Some(next_root) = root_ref(next_level) else {
                failed = Some("derived variant root reference is incomplete");
                break;
            };
            let Some(next_node) = all_prefabs.iter().find(|candidate| {
                same_ref(
                    &reconstruction_analysis::UnityAssetObjectReference {
                        file_path: candidate.file_path.clone(),
                        path_id: candidate.path_id
                    },
                    &next_root
                )
            }) else {
                failed = Some("derived variant root PrefabInstance is absent from the asset graph");
                break;
            };
            let removed_game_objects = next_node.removed_game_objects.iter()
                .filter(|target| same_ref(target, &current)).count();
            let removed_components = next_node.removed_components.iter()
                .filter(|target| same_ref(target, &current)).count();
            let removal_count = removed_game_objects + removed_components;
            if removal_count > 1 {
                failed = Some("object is ambiguously removed by a derived variant level");
                break;
            }
            if removal_count == 1 {
                suppressed_by = Some(serde_json::json!({
                    "variant_root_prefab_instance": next_root,
                    "operation": if removed_game_objects == 1 { "remove_game_object" } else { "remove_component" },
                    "target": current
                }));
                break;
            }

            let candidates = prefab_mappings.iter().filter(|mapping| {
                same_ref(&mapping.prefab_instance, &next_root)
                    && same_ref(&mapping.source_object, &current)
            }).collect::<Vec<_>>();
            match candidates.as_slice() {
                [mapping] => current = mapping.instance_object.clone(),
                [] => {
                    failed = Some("object has no mapping through a derived variant level and no matching removal operation");
                    break;
                }
                _ => {
                    failed = Some("object has multiple mappings through a derived variant level");
                    break;
                }
            }
        }

        if let Some(suppressed_by) = suppressed_by {
            suppressed.push(serde_json::json!({
                "intermediate_instance_object": intermediate,
                "suppressed_by": suppressed_by,
                "reason": "object is intentionally removed by a more-derived variant; earlier-level state is superseded"
            }));
            continue;
        }

        if let Some(reason) = failed {
            unresolved.push(serde_json::json!({
                "intermediate_instance_object":intermediate,
                "last_resolved_object":current,
                "reason":reason
            }));
            continue;
        }

        let scene_candidates = prefab_mappings.iter().filter(|mapping| {
            same_ref(
                &mapping.prefab_instance,
                &reconstruction_analysis::UnityAssetObjectReference {
                    file_path:scene_instance.file_path.clone(),
                    path_id:scene_instance.path_id
                }
            ) && same_ref(&mapping.source_object, &current)
        }).collect::<Vec<_>>();
        match scene_candidates.as_slice() {
            [mapping] => mappings.push(serde_json::json!({
                "source_object":intermediate,
                "intermediate_instance_object":intermediate,
                "instance_object":mapping.instance_object,
                "class_id":level_mappings.iter().find(|candidate| same_ref(&candidate.instance_object,&intermediate))
                    .and_then(|candidate| candidate.class_id)
                    .or(mapping.class_id),
                "variant_level":level_index
            })),
            [] => unresolved.push(serde_json::json!({
                "intermediate_instance_object":intermediate,
                "last_resolved_object":current,
                "reason":"derived variant object has no mapping into the concrete scene instance"
            })),
            _ => unresolved.push(serde_json::json!({
                "intermediate_instance_object":intermediate,
                "last_resolved_object":current,
                "reason":"derived variant object maps to multiple concrete scene objects"
            }))
        }
    }

    let mapping_count = level_mappings.len();
    let composed_count = mappings.len();
    let suppressed_count = suppressed.len();
    serde_json::json!({
        "format":"unity-prefab-variant-composed-mapping-v1",
        "variant_root_prefab_instance":level_root,
        "mapping_count":mapping_count,
        "source_object_count":source_object_count,
        "composed_count":composed_count,
        "suppressed_count":suppressed_count,
        "unresolved_count":unresolved.len(),
        "fully_composed":unresolved.is_empty()
            && composed_count + suppressed_count == source_object_count,
        "mappings":mappings,
        "suppressed_mappings":suppressed,
        "unresolved_mappings":unresolved,
        "materialized":false
    })
}

fn analyze_unity_prefab_variant_inheritance(
    instance: &reconstruction_analysis::UnityPrefabInstanceNode,
    all_prefabs: &[reconstruction_analysis::UnityPrefabInstanceNode],
) -> serde_json::Value {
    use std::collections::{BTreeMap, BTreeSet};

    let normalize = |path: &str| path.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase();
    let is_prefab_asset = |path: &str| normalize(path).ends_with(".prefab");
    let mut current = instance.source_prefab.clone();
    let mut visited = BTreeSet::new();
    let mut chain = Vec::<serde_json::Value>::new();
    let mut unresolved = Vec::<serde_json::Value>::new();

    while let Some(source_asset) = current {
        if !is_prefab_asset(&source_asset.file_path) {
            break;
        }
        let asset_key = normalize(&source_asset.file_path);
        if !visited.insert(asset_key.clone()) {
            unresolved.push(serde_json::json!({
                "asset":source_asset,
                "reason":"Prefab Variant inheritance cycle detected"
            }));
            break;
        }

        let roots = all_prefabs.iter().filter(|candidate| {
            normalize(&candidate.file_path) == asset_key
                && is_prefab_asset(&candidate.file_path)
                && candidate.transform_parent.is_none()
                && candidate.source_prefab.is_some()
        }).collect::<Vec<_>>();

        if roots.is_empty() {
            break;
        }
        if roots.len() != 1 {
            unresolved.push(serde_json::json!({
                "asset":source_asset,
                "candidate_count":roots.len(),
                "reason":"multiple root PrefabInstances make variant classification ambiguous"
            }));
            break;
        }

        let root = roots[0];
        let mut override_keys = BTreeMap::<(String, i64, String), usize>::new();
        let mut duplicate_overrides = Vec::new();
        for (index, modification) in root.modifications.iter().enumerate() {
            let Some(target) = &modification.target else { continue };
            let Some(property_path) = &modification.property_path else { continue };
            let key = (
                normalize(&target.file_path),
                target.path_id,
                property_path.clone()
            );
            if let Some(previous) = override_keys.insert(key, index) {
                duplicate_overrides.push(serde_json::json!({
                    "previous_index":previous,
                    "overridden_index":index,
                    "target":target,
                    "property_path":property_path,
                    "reason":"same variant level contains repeated overrides; serialized order is retained"
                }));
            }
        }

        chain.push(serde_json::json!({
            "variant_asset":source_asset,
            "root_prefab_instance":{
                "file_path":root.file_path,
                "path_id":root.path_id
            },
            "base_prefab":root.source_prefab,
            "modification_count":root.modifications.len(),
            "added_game_object_count":root.added_game_objects.len(),
            "added_component_count":root.added_components.len(),
            "removed_game_object_count":root.removed_game_objects.len(),
            "removed_component_count":root.removed_components.len(),
            "duplicate_override_keys":duplicate_overrides
        }));
        current = root.source_prefab.clone();
    }

    let is_variant = !chain.is_empty();
    let depth = chain.len();
    chain.reverse(); // base -> derived order
    serde_json::json!({
        "format":"unity-prefab-variant-inheritance-v1",
        "classification":if is_variant {"variant_chain"} else {"regular_prefab_or_unclassified"},
        "is_variant":is_variant,
        "inheritance_depth":depth,
        "base_prefab":chain.first().and_then(|entry|entry["base_prefab"].as_object())
            .map(|_| chain.first().unwrap()["base_prefab"].clone()),
        "chain":chain,
        "unresolved":unresolved,
        "inheritance_chain_resolved":unresolved.is_empty(),
        "overrides_materialized":false,
        "remaining_work":[
            "map each variant level's target PPtrs through stripped-object mappings",
            "merge base, intermediate and derived overrides with per-property precedence",
            "apply variant additions/removals and hierarchy changes to concrete scene copies",
            "validate variant classification against real Unity exports and nested-prefab edge cases"
        ]
    })
}

fn build_unity_prefab_instance_export(
    prefab: &reconstruction_analysis::UnityPrefabInstanceNode,
    components: &[reconstruction_analysis::UnityComponentNode],
    game_objects: &[reconstruction_analysis::UnityGameObjectHierarchyNode],
    objects: &[reconstruction_analysis::UnityAssetObjectNode],
    prefab_mappings: &[reconstruction_analysis::UnityPrefabObjectMapping],
) -> serde_json::Value {
    use std::collections::{BTreeMap, BTreeSet};

    let mut exported = serde_json::to_value(prefab).unwrap_or(serde_json::Value::Null);
    let resolve_reference = |reference: &reconstruction_analysis::UnityAssetObjectReference| {
        objects.iter().find(|object| {
            object.path_id == reference.path_id
                && object.file_path.replace('\\', "/").eq_ignore_ascii_case(
                    &reference.file_path.replace('\\', "/")
                )
        })
    };
    let mut component_overlays = BTreeMap::<(String, i64), serde_json::Value>::new();
    let mut object_overlays = BTreeMap::<(String, i64), serde_json::Value>::new();
    let mut unapplied = Vec::new();

    for modification in &prefab.modifications {
        let (Some(target), Some(property_path)) = (&modification.target, &modification.property_path) else {
            unapplied.push(serde_json::json!({
                "target": modification.target,
                "property_path": modification.property_path,
                "reason": "override is missing its target or property path"
            }));
            continue;
        };
        let mapping = prefab_mappings.iter().find(|mapping| {
            mapping.prefab_instance.path_id == prefab.path_id
                && mapping.prefab_instance.file_path.replace('\\', "/").eq_ignore_ascii_case(
                    &prefab.file_path.replace('\\', "/")
                )
                && mapping.source_object.path_id == target.path_id
                && mapping.source_object.file_path.replace('\\', "/").eq_ignore_ascii_case(
                    &target.file_path.replace('\\', "/")
                )
        });
        let source_is_external = !target.file_path.replace('\\', "/").eq_ignore_ascii_case(
            &prefab.file_path.replace('\\', "/")
        );
        if source_is_external && mapping.is_none() {
            unapplied.push(serde_json::json!({
                "target": target,
                "property_path": property_path,
                "value": modification.value,
                "object_reference": modification.object_reference,
                "reason": "source prefab object has no resolved source-to-instance mapping; shared source data was not modified"
            }));
            continue;
        }
        let instance_target = mapping.map(|mapping| &mapping.instance_object).unwrap_or(target);
        let target_key = instance_target.file_path.replace('\\', "/").to_ascii_lowercase();
        let component = components.iter().find(|component| {
            component.path_id == instance_target.path_id
                && component.file_path.replace('\\', "/").eq_ignore_ascii_case(&target_key)
        });
        if let Some(component) = component {
            let key = (
                instance_target.file_path.replace('\\', "/").to_ascii_lowercase(),
                instance_target.path_id,
            );
            let overlay = component_overlays.entry(key).or_insert_with(|| {
                serde_json::json!({
                    "target": instance_target,
                    "source_target": target,
                    "source_to_instance_mapping": mapping.map(|value| serde_json::to_value(value).unwrap_or(serde_json::Value::Null)),
                    "component": serde_json::to_value(component).unwrap_or(serde_json::Value::Null),
                    "applied_properties": [],
                    "reference_overrides": []
                })
            });
            if let Some(value) = &modification.value {
                let properties = overlay["component"]["properties"].as_array_mut();
                if let Some(properties) = properties {
                    if let Some(existing) = properties.iter_mut().find(|property| {
                        property["property_path"].as_str() == Some(property_path.as_str())
                    }) {
                        existing["value"] = serde_json::to_value(value).unwrap_or(serde_json::Value::Null);
                    } else {
                        properties.push(serde_json::json!({
                            "property_path": property_path,
                            "value": value
                        }));
                    }
                    if property_path == "m_Enabled" {
                        if let reconstruction_formats::UnityScalarValue::Bool(enabled) = value {
                            overlay["component"]["enabled"] = serde_json::json!(enabled);
                        }
                    }
                    overlay["applied_properties"].as_array_mut().unwrap().push(
                        serde_json::json!({"property_path": property_path, "value": value})
                    );
                }
            }
            if let Some(reference) = &modification.object_reference {
                let resolved_object = resolve_reference(reference);
                let mut applied = false;
                if let Some(references) = overlay["component"]["references"].as_array_mut() {
                    if let Some(edge) = references.iter_mut().find(|edge| {
                        edge["property_path"].as_str() == Some(property_path.as_str())
                    }) {
                        if resolved_object.is_some() {
                            edge["target_file_path"] = serde_json::Value::String(reference.file_path.clone());
                            edge["target_path_id"] = serde_json::json!(reference.path_id);
                            edge["target_resolved"] = serde_json::Value::Bool(true);
                            applied = true;
                        } else {
                            edge["target_resolved"] = serde_json::Value::Bool(false);
                        }
                    }
                }
                overlay["reference_overrides"].as_array_mut().unwrap().push(
                    serde_json::json!({
                        "property_path": property_path,
                        "target": reference,
                        "resolved": resolved_object.is_some(),
                        "applied": applied,
                        "target_object": resolved_object.map(|object| serde_json::to_value(object).unwrap_or(serde_json::Value::Null))
                    })
                );
                if applied {
                    overlay["applied_properties"].as_array_mut().unwrap().push(
                        serde_json::json!({"property_path": property_path, "object_reference": reference})
                    );
                } else {
                    unapplied.push(serde_json::json!({
                        "target": target,
                        "property_path": property_path,
                        "object_reference": reference,
                        "reason": "object reference target or matching component PPtr edge is unresolved"
                    }));
                }
            }
            continue;
        }

        // A Prefab modification target may be a source GameObject or Transform,
        // not a component. Build a per-instance state copy and never mutate graph data.
        let game_object_match = game_objects.iter().find_map(|game_object| {
            let object_key = game_object.file_path.replace('\\', "/").to_ascii_lowercase();
            if object_key == target_key && game_object.path_id == instance_target.path_id {
                Some((game_object, false))
            } else if game_object.transform.as_ref().is_some_and(|transform| {
                transform.path_id == instance_target.path_id
                    && transform.file_path.replace('\\', "/").eq_ignore_ascii_case(&target_key)
            }) {
                Some((game_object, true))
            } else {
                None
            }
        });
        let Some((game_object, is_transform)) = game_object_match else {
            unapplied.push(serde_json::json!({
                "target": target,
                "property_path": property_path,
                "value": modification.value,
                "object_reference": modification.object_reference,
                "reason": "target is not an indexed component, GameObject, or Transform"
            }));
            continue;
        };
        let key = (
            instance_target.file_path.replace('\\', "/").to_ascii_lowercase(),
            instance_target.path_id,
        );
        let overlay = object_overlays.entry(key).or_insert_with(|| {
            serde_json::json!({
                "target": instance_target,
                "source_target": target,
                "source_to_instance_mapping": mapping.map(|value| serde_json::to_value(value).unwrap_or(serde_json::Value::Null)),
                "object_kind": if is_transform { "transform" } else { "game_object" },
                "instance_state": serde_json::to_value(game_object).unwrap_or(serde_json::Value::Null),
                "applied_properties": [],
                "reference_overrides": []
            })
        });
        if let Some(reference) = &modification.object_reference {
            let resolved_object = resolve_reference(reference);
            let applied = resolved_object.is_some()
                && apply_unity_object_reference_override(
                    &mut overlay["instance_state"],
                    is_transform,
                    property_path,
                    reference,
                );
            overlay["reference_overrides"].as_array_mut().unwrap().push(serde_json::json!({
                "property_path": property_path,
                "target": reference,
                "resolved": resolved_object.is_some(),
                "applied": applied,
                "target_object": resolved_object.map(|object| serde_json::to_value(object).unwrap_or(serde_json::Value::Null))
            }));
            if applied {
                overlay["applied_properties"].as_array_mut().unwrap().push(
                    serde_json::json!({"property_path": property_path, "object_reference": reference})
                );
            } else {
                unapplied.push(serde_json::json!({
                    "target": target,
                    "property_path": property_path,
                    "object_reference": reference,
                    "reason": "object reference target is unresolved or the GameObject/Transform PPtr path is unsupported"
                }));
            }
        }
        let Some(value) = &modification.value else {
            if modification.object_reference.is_none() {
                unapplied.push(serde_json::json!({
                    "target": target,
                    "property_path": property_path,
                    "reason": "override contains neither a scalar value nor an object reference"
                }));
            }            continue;
        };        let state = &mut overlay["instance_state"];
        let applied = if is_transform {            apply_unity_transform_override(state, property_path, value)
        } else {            apply_unity_game_object_override(state, property_path, value)
        };
        if applied {
            overlay["applied_properties"].as_array_mut().unwrap().push(
                serde_json::json!({"property_path": property_path, "value": value})
            );
        } else {
            unapplied.push(serde_json::json!({
                "target": target,
                "property_path": property_path,
                "value": value,
                "reason": "property path or scalar type is not supported by the current GameObject/Transform overlay"
            }));
        }
    }

    let added_component_nodes = prefab.added_components.iter().map(|reference| {
        let component = components.iter().find(|component| {
            component.path_id == reference.path_id
                && component.file_path.replace(char::from(92), "/").eq_ignore_ascii_case(
                    &reference.file_path.replace(char::from(92), "/")
                )
        });
        serde_json::json!({
            "target": reference,
            "resolved": component.is_some(),
            "component": component.map(|value| serde_json::to_value(value).unwrap_or(serde_json::Value::Null))
        })
    }).collect::<Vec<_>>();
    let added_game_object_nodes = prefab.added_game_objects.iter().map(|reference| {
        let game_object = game_objects.iter().find(|game_object| {
            game_object.path_id == reference.path_id
                && game_object.file_path.replace(char::from(92), "/").eq_ignore_ascii_case(
                    &reference.file_path.replace(char::from(92), "/")
                )
        });
        let value = game_object.map(|game_object| {
            let mut value = serde_json::to_value(game_object).unwrap_or(serde_json::Value::Null);
            let owned_components = components.iter().filter(|component| {
                component.owner.path_id == game_object.path_id
                    && component.owner.file_path.replace(char::from(92), "/").eq_ignore_ascii_case(
                        &game_object.file_path.replace(char::from(92), "/")
                    )
            }).map(|component| serde_json::to_value(component).unwrap_or(serde_json::Value::Null))
                .collect::<Vec<_>>();
            value["components"] = serde_json::Value::Array(owned_components);
            value
        });
        serde_json::json!({"target": reference, "resolved": game_object.is_some(), "game_object": value})
    }).collect::<Vec<_>>();
    let removed_component_targets = prefab.removed_components.iter().map(|reference| {
        serde_json::json!({
            "target": reference,
            "resolved": components.iter().any(|component| component.path_id == reference.path_id
                && component.file_path.replace(char::from(92), "/").eq_ignore_ascii_case(
                    &reference.file_path.replace(char::from(92), "/")
                ))
        })
    }).collect::<Vec<_>>();
    let removed_game_object_targets = prefab.removed_game_objects.iter().map(|reference| {
        serde_json::json!({
            "target": reference,
            "resolved": game_objects.iter().any(|game_object| game_object.path_id == reference.path_id
                && game_object.file_path.replace(char::from(92), "/").eq_ignore_ascii_case(
                    &reference.file_path.replace(char::from(92), "/")
                ))
        })
    }).collect::<Vec<_>>();

    let same_reference = |left: &reconstruction_analysis::UnityAssetObjectReference,
                          right: &reconstruction_analysis::UnityAssetObjectReference| {
        left.path_id == right.path_id
            && left.file_path.replace('\\', "/").eq_ignore_ascii_case(
                &right.file_path.replace('\\', "/")
            )
    };
    let reference_key = |reference: &reconstruction_analysis::UnityAssetObjectReference| {
        (reference.file_path.replace('\\', "/").to_ascii_lowercase(), reference.path_id)
    };
    let mut removed_object_keys = BTreeSet::new();
    for reference in &prefab.removed_components {
        removed_object_keys.insert(reference_key(reference));
    }
    let mut pending_removed_game_objects = prefab.removed_game_objects.clone();
    while let Some(reference) = pending_removed_game_objects.pop() {
        if !removed_object_keys.insert(reference_key(&reference)) {
            continue;
        }
        let Some(game_object) = game_objects.iter().find(|value| {
            value.path_id == reference.path_id
                && value.file_path.replace('\\', "/").eq_ignore_ascii_case(
                    &reference.file_path.replace('\\', "/")
                )
        }) else {
            continue;
        };
        if let Some(transform) = &game_object.transform {
            removed_object_keys.insert(reference_key(transform));
        }
        for component in &game_object.components {
            removed_object_keys.insert(reference_key(component));
        }
        for child_transform in &game_object.children {
            if let Some(child_game_object) = game_objects.iter().find(|value| {
                value.transform.as_ref().is_some_and(|transform| same_reference(transform, child_transform))
            }) {
                pending_removed_game_objects.push(reconstruction_analysis::UnityAssetObjectReference {
                    file_path: child_game_object.file_path.clone(),
                    path_id: child_game_object.path_id,
                });
            }
        }
    }
    let mapped_instance_objects = prefab_mappings.iter()
        .filter(|mapping| same_reference(&mapping.prefab_instance, &reconstruction_analysis::UnityAssetObjectReference {
            file_path: prefab.file_path.clone(), path_id: prefab.path_id,
        }))
        .filter(|mapping| {
            !removed_object_keys.contains(&reference_key(&mapping.source_object))
                && !removed_object_keys.contains(&reference_key(&mapping.instance_object))
        })
        .map(|mapping| {
            let component_overlay = component_overlays.get(&(
                mapping.instance_object.file_path.replace('\\', "/").to_ascii_lowercase(),
                mapping.instance_object.path_id,
            ));
            let object_overlay = object_overlays.get(&(
                mapping.instance_object.file_path.replace('\\', "/").to_ascii_lowercase(),
                mapping.instance_object.path_id,
            ));
            let game_object = game_objects.iter().find(|value| {
                value.path_id == mapping.instance_object.path_id
                    && value.file_path.replace('\\', "/").eq_ignore_ascii_case(
                        &mapping.instance_object.file_path.replace('\\', "/")
                    )
            });
            let component = components.iter().find(|value| {
                value.path_id == mapping.instance_object.path_id
                    && value.file_path.replace('\\', "/").eq_ignore_ascii_case(
                        &mapping.instance_object.file_path.replace('\\', "/")
                    )
            });
            let transform_owner = game_objects.iter().find(|value| {
                value.transform.as_ref().is_some_and(|transform| {
                    same_reference(transform, &mapping.instance_object)
                })
            });
            serde_json::json!({
                "instance_object": mapping.instance_object,
                "source_object": mapping.source_object,
                "class_id": mapping.class_id,
                "indexed_object": resolve_reference(&mapping.instance_object).map(|value| serde_json::to_value(value).unwrap_or(serde_json::Value::Null)),
                "game_object": game_object.map(|value| serde_json::to_value(value).unwrap_or(serde_json::Value::Null)),
                "transform_owner": transform_owner.map(|value| serde_json::to_value(value).unwrap_or(serde_json::Value::Null)),
                "component": component.map(|value| serde_json::to_value(value).unwrap_or(serde_json::Value::Null)),
                "component_overlay": component_overlay,
                "object_overlay": object_overlay
            })
        })
        .collect::<Vec<_>>();
    let unresolved_operation_count = added_component_nodes.iter().filter(|value| value["resolved"] != true).count()
        + added_game_object_nodes.iter().filter(|value| value["resolved"] != true).count()
        + removed_component_targets.iter().filter(|value| value["resolved"] != true).count()
        + removed_game_object_targets.iter().filter(|value| value["resolved"] != true).count()
        + prefab_mappings.iter().filter(|mapping| {
            same_reference(&mapping.prefab_instance, &reconstruction_analysis::UnityAssetObjectReference {
                file_path: prefab.file_path.clone(), path_id: prefab.path_id,
            }) && resolve_reference(&mapping.instance_object).is_none()
        }).count()
        + unapplied.len();
    let component_overlay_values = component_overlays.values().cloned().collect::<Vec<_>>();
    let object_overlay_values = object_overlays.values().cloned().collect::<Vec<_>>();
    let instance_snapshot = serde_json::json!({
        "format": "unity-prefab-instance-snapshot-v1",
        "objects": mapped_instance_objects,
        "added_components": added_component_nodes,
        "added_game_objects": added_game_object_nodes,
        "removed_components": removed_component_targets,
        "removed_game_objects": removed_game_object_targets,
        "component_overlays": component_overlay_values,
        "object_overlays": object_overlay_values,
        "unresolved_operation_count": unresolved_operation_count,
        "operations_resolved": unresolved_operation_count == 0,
        "fully_materialized": false,
        "remaining_work": [
            "merge instance objects into the scene transform hierarchy",
            "materialize nested Prefabs and variants"
        ]
    });

    if let Some(object) = exported.as_object_mut() {
        object.insert("instance_snapshot".into(), instance_snapshot);
        object.insert("component_overlays".into(), serde_json::Value::Array(component_overlays.into_values().collect()));
        object.insert("object_overlays".into(), serde_json::Value::Array(object_overlays.into_values().collect()));
        object.insert("instance_operations".into(), serde_json::json!({
            "added_components": added_component_nodes,
            "added_game_objects": added_game_object_nodes,
            "removed_components": removed_component_targets,
            "removed_game_objects": removed_game_object_targets,
            "source_prefab": prefab.source_prefab.as_ref().map(|reference| serde_json::json!({
                "target": reference,
                "resolved": resolve_reference(reference).is_some()
            })),
            "transform_parent": prefab.transform_parent.as_ref().map(|reference| serde_json::json!({
                "target": reference,
                "resolved": resolve_reference(reference).is_some()
            })),
            "fully_materialized": false
        }));
        object.insert("unapplied_overrides".into(), serde_json::Value::Array(unapplied));
    }
    exported
}

fn apply_unity_object_reference_override(
    state: &mut serde_json::Value,
    is_transform: bool,
    property_path: &str,
    reference: &reconstruction_analysis::UnityAssetObjectReference,
) -> bool {
    let (field, index) = if is_transform {
        if property_path == "m_Father" {
            state["parent"] = serde_json::to_value(reference).unwrap_or(serde_json::Value::Null);
            return true;
        }
        let Some(index) = property_path
            .strip_prefix("m_Children.Array.data[")
            .and_then(|value| value.strip_suffix(']'))
            .and_then(|value| value.parse::<usize>().ok())
        else {
            return false;
        };
        ("children", index)
    } else {
        let Some(index) = property_path
            .strip_prefix("m_Component.Array.data[")
            .and_then(|value| value.split_once(']'))
            .filter(|(_, suffix)| *suffix == ".component")
            .and_then(|(value, _)| value.parse::<usize>().ok())
        else {
            return false;
        };
        ("components", index)
    };
    let Some(values) = state[field].as_array_mut() else { return false };
    let Some(slot) = values.get_mut(index) else { return false };
    *slot = serde_json::to_value(reference).unwrap_or(serde_json::Value::Null);
    true
}

fn apply_unity_game_object_override(
    state: &mut serde_json::Value,
    property_path: &str,
    value: &reconstruction_formats::UnityScalarValue,
) -> bool {
    let (field, json_value) = match (property_path, value) {
        ("m_Name", reconstruction_formats::UnityScalarValue::String(value)) => ("name", serde_json::json!(value)),
        ("m_Layer", reconstruction_formats::UnityScalarValue::Signed(value)) => ("layer", serde_json::json!(value)),
        ("m_Layer", reconstruction_formats::UnityScalarValue::Unsigned(value)) => ("layer", serde_json::json!(value)),
        ("m_TagString", reconstruction_formats::UnityScalarValue::String(value)) => ("tag", serde_json::json!(value)),
        ("m_IsActive", reconstruction_formats::UnityScalarValue::Bool(value)) => ("active", serde_json::json!(value)),
        _ => return false,
    };
    state[field] = json_value;
    true
}

fn apply_unity_transform_override(
    state: &mut serde_json::Value,
    property_path: &str,
    value: &reconstruction_formats::UnityScalarValue,
) -> bool {
    let Some((field, axis)) = property_path.split_once('.') else { return false };
    let (json_field, index) = match (field, axis) {
        ("m_LocalPosition", "x") => ("local_position", 0),
        ("m_LocalPosition", "y") => ("local_position", 1),
        ("m_LocalPosition", "z") => ("local_position", 2),
        ("m_LocalScale", "x") => ("local_scale", 0),
        ("m_LocalScale", "y") => ("local_scale", 1),
        ("m_LocalScale", "z") => ("local_scale", 2),
        ("m_LocalRotation", "x") => ("local_rotation", 0),
        ("m_LocalRotation", "y") => ("local_rotation", 1),
        ("m_LocalRotation", "z") => ("local_rotation", 2),
        ("m_LocalRotation", "w") => ("local_rotation", 3),
        _ => return false,
    };
    let number = match value {
        reconstruction_formats::UnityScalarValue::Float(value) => *value,
        reconstruction_formats::UnityScalarValue::Signed(value) => *value as f64,
        reconstruction_formats::UnityScalarValue::Unsigned(value) => *value as f64,
        _ => return false,
    };
    let Some(values) = state[json_field].as_array_mut() else { return false };
    let Some(slot) = values.get_mut(index) else { return false };
    *slot = serde_json::json!(number);
    true
}

/// Remove hierarchy references to Transforms that were explicitly removed by
/// Prefab operations. The set is keyed by the Transform's serialized file and
/// PathID, never by its owning GameObject identity.
fn prune_unity_removed_transform_links(
    game_objects: &mut [serde_json::Value],
    removed_transforms: &std::collections::BTreeSet<(String, i64)>,
) -> serde_json::Value {
    let key = |file_path: &str, path_id: i64| {
        (file_path.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase(), path_id)
    };
    let mut removed_child_edges = 0usize;
    let mut cleared_parent_edges = 0usize;

    for game_object in game_objects {
        if let Some(children) = game_object["transform"]["children"].as_array_mut() {
            let before = children.len();
            children.retain(|child| {
                let (Some(file_path), Some(path_id)) = (
                    child["file_path"].as_str(), child["path_id"].as_i64()
                ) else { return true };
                !removed_transforms.contains(&key(file_path, path_id))
            });
            removed_child_edges += before - children.len();
        }

        if let (Some(file_path), Some(path_id)) = (
            game_object["transform"]["parent"]["file_path"].as_str(),
            game_object["transform"]["parent"]["path_id"].as_i64()
        ) {
            if removed_transforms.contains(&key(file_path, path_id)) {
                // Keep the original PPtr as deferred metadata. A later derived
                // Prefab operation may reintroduce this exact Transform; dropping
                // the reference here would make that hierarchy impossible to restore.
                game_object["transform"]["removed_parent_reference"] =
                    game_object["transform"]["parent"].clone();
                game_object["transform"]["parent"] = serde_json::Value::Null;
                cleared_parent_edges += 1;
            }
        }
    }

    serde_json::json!({
        "removed_transform_count": removed_transforms.len(),
        "removed_child_edges": removed_child_edges,
        "cleared_parent_edges": cleared_parent_edges
    })
}

/// Restore deferred parent PPtrs after all Prefab additions have been
/// materialized. Only a unique Transform owner is accepted; unresolved and
/// ambiguous references remain detached and are reported, never guessed.
fn restore_unity_removed_parent_links(
    game_objects: &mut [serde_json::Value],
) -> serde_json::Value {
    use std::collections::{BTreeMap, BTreeSet};
    let key = |file_path: &str, path_id: i64| {
        (file_path.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase(), path_id)
    };
    let mut owners = BTreeMap::<(String, i64), Vec<usize>>::new();
    for (index, object) in game_objects.iter().enumerate() {
        let file = object["transform"]["file_path"].as_str()
            .or_else(|| object["file_path"].as_str());
        if let (Some(file), Some(path_id)) = (file, object["transform"]["path_id"].as_i64()) {
            owners.entry(key(file, path_id)).or_default().push(index);
        }
    }

    let mut restored = 0usize;
    let mut unresolved = Vec::new();
    let mut ambiguous = BTreeSet::new();
    for index in 0..game_objects.len() {
        let deferred = game_objects[index]["transform"]["removed_parent_reference"].clone();
        if deferred.is_null() { continue; }
        let (Some(file), Some(path_id)) = (
            deferred["file_path"].as_str(), deferred["path_id"].as_i64()
        ) else {
            unresolved.push(serde_json::json!({
                "game_object_path_id": game_objects[index]["path_id"],
                "reason": "deferred parent reference is malformed",
                "reference": deferred
            }));
            continue;
        };
        let parent_key = key(file, path_id);
        match owners.get(&parent_key).map(Vec::as_slice) {
            Some([_]) => {
                game_objects[index]["transform"]["parent"] = deferred;
                if let Some(transform) = game_objects[index]["transform"].as_object_mut() {
                    transform.remove("removed_parent_reference");
                }
                restored += 1;
            }
            Some(_) => {
                ambiguous.insert(parent_key.clone());
                unresolved.push(serde_json::json!({
                    "game_object_path_id": game_objects[index]["path_id"],
                    "reason": "deferred parent Transform has multiple scene owners",
                    "reference": deferred
                }));
            }
            None => unresolved.push(serde_json::json!({
                "game_object_path_id": game_objects[index]["path_id"],
                "reason": "deferred parent Transform was not reintroduced",
                "reference": deferred
            })),
        }
    }

    serde_json::json!({
        "restored_parent_links": restored,
        "unresolved_parent_link_count": unresolved.len(),
        "ambiguous_parent_transform_count": ambiguous.len(),
        "unresolved_parent_links": unresolved
    })
}

/// Reconcile the exported Transform graph after Prefab overrides. A child's
/// parent pointer is authoritative; child arrays are rebuilt for transforms
/// represented in this scene while references to external files are preserved.
fn reconcile_unity_scene_transform_hierarchy(
    game_objects: &mut Vec<serde_json::Value>,
) -> serde_json::Value {
    use std::collections::{BTreeMap, BTreeSet};

    let key = |file_path: &str, path_id: i64| {
        (file_path.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase(), path_id)
    };
    // Transform PPtrs are scoped to their serialized file, which can differ
    // from the owning GameObject's file when Unity externalizes components.
    let transform_identity = |object: &serde_json::Value| {
        Some(key(
            object["transform"]["file_path"].as_str()
                .or_else(|| object["file_path"].as_str())?,
            object["transform"]["path_id"].as_i64()?,
        ))
    };
    // A Transform should have exactly one GameObject owner. Keep all owners
    // until uniqueness is established; silently overwriting duplicates makes
    // the resulting hierarchy depend on input iteration order.
    let mut owners = BTreeMap::<(String, i64), Vec<usize>>::new();
    for (index, object) in game_objects.iter().enumerate() {
        if let Some(identity) = transform_identity(object) {
            owners.entry(identity).or_default().push(index);
        }
    }
    let unique_owners = owners.iter()
        .filter_map(|(transform, indices)| {
            (indices.len() == 1).then_some((transform.clone(), indices[0]))
        })
        .collect::<BTreeMap<_, _>>();
    let ambiguous_owners = owners.iter()
        .filter(|(_, indices)| indices.len() > 1)
        .collect::<Vec<_>>();
    let mut warnings = ambiguous_owners.iter().map(|((file, path_id), indices)| {
        serde_json::json!({
            "kind": "ambiguous_transform_owner",
            "transform": {"file_path": file, "path_id": path_id},
            "game_objects": indices.iter().map(|index| {
                serde_json::json!({
                    "file_path": game_objects[*index]["file_path"],
                    "path_id": game_objects[*index]["path_id"]
                })
            }).collect::<Vec<_>>()
        })
    }).collect::<Vec<_>>();

    // Record authoritative parent data only when the serialized field exists.
    // Missing parent data is not equivalent to a root Transform: preserve its
    // existing child edges rather than deleting information we cannot verify.
    let mut known_parents = BTreeMap::<(String, i64), Option<(String, i64)>>::new();
    for (transform_key, &owner_index) in &unique_owners {
        let transform = &game_objects[owner_index]["transform"];
        let Some(transform_object) = transform.as_object() else { continue };
        let Some(parent_value) = transform_object.get("parent") else { continue };
        let parent_key = if parent_value.is_null() {
            None
        } else if let (Some(file), Some(path_id)) = (
            parent_value["file_path"].as_str(), parent_value["path_id"].as_i64()
        ) {
            Some(key(file, path_id))
        } else {
            // Malformed parent metadata is unknown, not a root declaration.
            continue;
        };
        known_parents.insert(transform_key.clone(), parent_key);
    }

    // Report contradictory serialized directions before normalizing them.
    // m_Father is authoritative for a child's single parent; m_Children is its
    // reverse index. Keep unknown/external edges, but count and explain proven
    // stale reverse edges rather than silently dropping them.
    let mut stale_child_edge_conflicts = Vec::new();
    for object in game_objects.iter() {
        let Some((parent_file, parent_id)) = (
            object["transform"]["path_id"].as_i64().and_then(|path_id| {
                object["transform"]["file_path"].as_str()
                    .or_else(|| object["file_path"].as_str())
                    .map(|file| (file, path_id))
            })
        ) else { continue };
        let current_parent = key(parent_file, parent_id);
        let Some(children) = object["transform"]["children"].as_array() else { continue };
        for child in children {
            let (Some(file), Some(path_id)) =
                (child["file_path"].as_str(), child["path_id"].as_i64()) else { continue };
            let child_key = key(file, path_id);
            if let Some(Some(expected_parent)) = known_parents.get(&child_key) {
                if expected_parent != &current_parent {
                    stale_child_edge_conflicts.push(serde_json::json!({
                        "kind": "child_parent_conflict",
                        "listed_under": {"file_path": parent_file, "path_id": parent_id},
                        "child_transform": {"file_path": file, "path_id": path_id},
                        "declared_parent": {
                            "file_path": expected_parent.0,
                            "path_id": expected_parent.1
                        }
                    }));
                }
            } else if matches!(known_parents.get(&child_key), Some(None)) {
                stale_child_edge_conflicts.push(serde_json::json!({
                    "kind": "child_listed_under_declared_root",
                    "listed_under": {"file_path": parent_file, "path_id": parent_id},
                    "child_transform": {"file_path": file, "path_id": path_id}
                }));
            }
        }
    }
    let stale_child_edges_removed = stale_child_edge_conflicts.len();
    warnings.extend(stale_child_edge_conflicts);

    // Remove a child edge only when the child's known parent explicitly
    // contradicts the GameObject whose child list currently contains it.
    for object in game_objects.iter_mut() {
        let parent_key = object["transform"]["path_id"].as_i64()
            .and_then(|path_id| {
                object["transform"]["file_path"].as_str()
                    .or_else(|| object["file_path"].as_str())
                    .map(|file| key(file, path_id))
            });
        if let Some(children) = object["transform"]["children"].as_array_mut() {
            children.retain(|child| {
                let (Some(file), Some(path_id)) = (
                    child["file_path"].as_str(), child["path_id"].as_i64()
                ) else { return true };
                let child_key = key(file, path_id);
                match (parent_key.as_ref(), known_parents.get(&child_key)) {
                    (Some(current_parent), Some(expected_parent)) => {
                        expected_parent.as_ref() == Some(current_parent)
                    }
                    // Unknown child ownership/parent data must remain visible.
                    _ => true,
                }
            });
        }
    }

    let mut parent_edges = BTreeMap::<(String, i64), (String, i64)>::new();
    let mut links = Vec::new();
    for child in game_objects.iter() {
        let Some(child_key) = transform_identity(child) else { continue };
        let (Some(parent_file), Some(parent_id)) = (
            child["transform"]["parent"]["file_path"].as_str(),
            child["transform"]["parent"]["path_id"].as_i64(),
        ) else { continue };
        let (child_file, child_id) = (&child_key.0, child_key.1);
        let parent_key = key(parent_file, parent_id);
        if child_key == parent_key {
            warnings.push(serde_json::json!({
                "kind": "self_parent",
                "transform": {"file_path": child_file, "path_id": child_id}
            }));
            continue;
        }
        if !unique_owners.contains_key(&child_key) {
            if owners.contains_key(&child_key) {
                warnings.push(serde_json::json!({
                    "kind": "ambiguous_child_transform_owner",
                    "transform": {"file_path": child_file, "path_id": child_id}
                }));
            }
            continue;
        }
        if owners.get(&parent_key).is_some_and(|indices| indices.len() > 1) {
            warnings.push(serde_json::json!({
                "kind": "ambiguous_parent_transform_owner",
                "child_transform": {"file_path": child_file, "path_id": child_id},
                "parent_transform": {"file_path": parent_file, "path_id": parent_id}
            }));
            continue;
        }
        if unique_owners.contains_key(&parent_key) {
            parent_edges.insert(child_key.clone(), parent_key.clone());
            links.push((child_key, parent_key));
        } else {
            warnings.push(serde_json::json!({
                "kind": "unresolved_parent_transform",
                "child_transform": {"file_path": child_file, "path_id": child_id},
                "parent_transform": {"file_path": parent_file, "path_id": parent_id}
            }));
        }
    }

    // Detect cycles in the reconciled parent graph without recursion.
    let mut globally_seen = BTreeSet::new();
    let mut cyclic_transforms = BTreeSet::new();
    for start in parent_edges.keys() {
        if globally_seen.contains(start) { continue; }
        let mut path = Vec::new();
        let mut local = BTreeMap::<(String, i64), usize>::new();
        let mut cursor = start.clone();
        loop {
            if let Some(&cycle_start) = local.get(&cursor) {
                let cycle_nodes = path[cycle_start..].to_vec();
                cyclic_transforms.extend(cycle_nodes.iter().cloned());
                let cycle = cycle_nodes.iter().map(|(file, id)| {
                    serde_json::json!({"file_path": file, "path_id": id})
                }).collect::<Vec<_>>();
                warnings.push(serde_json::json!({"kind": "transform_parent_cycle", "transforms": cycle}));
                break;
            }
            if globally_seen.contains(&cursor) { break; }
            local.insert(cursor.clone(), path.len());
            path.push(cursor.clone());
            let Some(parent) = parent_edges.get(&cursor) else { break };
            cursor = parent.clone();
        }
        globally_seen.extend(path);
    }

    // Never materialize parent/child edges that participate in a cycle.
    // Keep the serialized parent PPtrs as evidence, but omit cyclic edges from
    // the reconstructed child lists and expose the cycle in diagnostics.
    links.retain(|(child, _)| !cyclic_transforms.contains(child));
    for object in game_objects.iter_mut() {
        if let Some(children) = object["transform"]["children"].as_array_mut() {
            children.retain(|child| {
                let (Some(file), Some(path_id)) = (
                    child["file_path"].as_str(), child["path_id"].as_i64()
                ) else { return true };
                !cyclic_transforms.contains(&key(file, path_id))
            });
        }
    }

    for (child_key, parent_key) in &links {
        let Some(&parent_index) = unique_owners.get(parent_key) else { continue };
        let Some(&child_index) = unique_owners.get(child_key) else { continue };
        let Some((child_file, child_id)) = transform_identity(&game_objects[child_index]) else { continue };
        // Parent PPtrs are authoritative for this edge. If an export omitted
        // m_Children entirely, derive the reverse edge instead of losing a
        // uniquely resolved relationship.
        if !game_objects[parent_index]["transform"]["children"].is_array() {
            game_objects[parent_index]["transform"]["children"] = serde_json::json!([]);
        }
        if let Some(children) = game_objects[parent_index]["transform"]["children"].as_array_mut() {
            if !children.iter().any(|entry| {
                entry["path_id"].as_i64() == Some(child_id)
                    && entry["file_path"].as_str().is_some_and(|file| {
                        key(file, child_id).0 == child_key.0
                    })
            }) {
                children.push(serde_json::json!({"file_path": child_file, "path_id": child_id}));
            }
        }
    }

    serde_json::json!({
        "reconciled": true,
        "scene_transform_count": owners.len(),
        "unique_transform_owner_count": unique_owners.len(),
        "ambiguous_transform_owner_count": ambiguous_owners.len(),
        "parent_child_links_rebuilt": links.len(),
        "stale_child_edges_removed": stale_child_edges_removed,
        "cyclic_transform_count": cyclic_transforms.len(),
        "warnings": warnings
    })
}


/// Export exact SkinnedMeshRenderer bone PPtrs and resolve their owning GameObjects
/// against the final scene copy. Unresolved and ambiguous targets remain explicit.
fn build_unity_skinned_mesh_bindings(
    component: &serde_json::Value,
    game_objects: &[serde_json::Value],
) -> serde_json::Value {
    let normalized = |path: &str| path.replace('\\', "/").to_ascii_lowercase();
    let references = component["references"].as_array().cloned().unwrap_or_default();
    let reference = |edge: &serde_json::Value| {
        let target_file = edge["target_file_path"].as_str();
        let target_path_id = edge["target_path_id"].as_i64().unwrap_or_default();
        let resolved = edge["target_resolved"] == true;
        let owners = if resolved {
            target_file.map(|file| game_objects.iter().filter(|game_object| {
                normalized(game_object["transform"]["file_path"].as_str().unwrap_or("")) == normalized(file)
                    && game_object["transform"]["path_id"].as_i64() == Some(target_path_id)
            }).collect::<Vec<_>>()).unwrap_or_default()
        } else {
            Vec::new()
        };
        let owner = if owners.len() == 1 {
            serde_json::json!({
                "file_path": owners[0]["file_path"],
                "path_id": owners[0]["path_id"],
                "name": owners[0]["name"]
            })
        } else {
            serde_json::Value::Null
        };
        serde_json::json!({
            "transform": { "file_path": target_file, "path_id": target_path_id },
            "resolved": resolved,
            "game_object": owner,
            "game_object_resolution": if !resolved {
                "unresolved"
            } else {
                match owners.len() {
                    1 => "unique",
                    0 => "not_found",
                    _ => "ambiguous",
                }
            }
        })
    };
    let root_bone = references.iter()
        .find(|edge| edge["property_path"] == "m_RootBone")
        .map(reference);
    let mut bones = references.iter()
        .filter(|edge| edge["property_path"].as_str().is_some_and(|path| path.starts_with("m_Bones")))
        .map(|edge| {
            let path = edge["property_path"].as_str().unwrap_or("");
            let index = path.split("data[").nth(1)
                .and_then(|value| value.split(']').next())
                .and_then(|value| value.parse::<usize>().ok());
            let mut value = reference(edge);
            value["index"] = serde_json::json!(index);
            value
        })
        .collect::<Vec<_>>();
    bones.sort_by_key(|bone| bone["index"].as_u64().unwrap_or(u64::MAX));
    let mesh = references.iter()
        .find(|edge| edge["property_path"] == "m_Mesh")
        .map(|edge| serde_json::json!({
            "file_path": edge["target_file_path"],
            "path_id": edge["target_path_id"],
            "resolved": edge["target_resolved"]
        }));
    serde_json::json!({
        "renderer_file": component["file_path"],
        "renderer_path_id": component["path_id"],
        "mesh": mesh,
        "root_bone": root_bone,
        "bones": bones
    })
}



/// Build the glTF skin for one renderer from the final, Prefab-merged scene.
/// The m_Bones array order is authoritative: it must match bind-pose and
/// JOINTS_0 indices exactly. Missing or ambiguous transforms are hard errors.
fn build_unity_gltf_skin_for_renderer(
    component: &serde_json::Value,
    game_objects: &[serde_json::Value],
    bind_poses: &[[f32; 16]],
) -> Result<UnityGltfSkin, String> {
    let normalized = |path: &str| path.replace('\\', "/").to_ascii_lowercase();
    let mut bone_refs = component["references"].as_array().into_iter().flatten()
        .filter(|edge| edge["property_path"].as_str().is_some_and(|path| path.starts_with("m_Bones")))
        .filter_map(|edge| {
            let path = edge["property_path"].as_str()?;
            let index = path.split("data[").nth(1)?.split(']').next()?.parse::<usize>().ok()?;
            Some((index, edge))
        }).collect::<Vec<_>>();
    bone_refs.sort_by_key(|(index, _)| *index);
    if bone_refs.is_empty() {
        return Err("SkinnedMeshRenderer has no m_Bones entries".into());
    }
    if bone_refs.len() != bind_poses.len() {
        return Err(format!("m_Bones count ({}) does not match m_BindPose count ({})", bone_refs.len(), bind_poses.len()));
    }
    for (expected, (actual, _)) in bone_refs.iter().enumerate() {
        if *actual != expected {
            return Err(format!("m_Bones indices are not contiguous: expected {expected}, found {actual}"));
        }
    }

    let mut owners = Vec::with_capacity(bone_refs.len());
    let mut bone_indices = std::collections::BTreeMap::<(String, i64), usize>::new();
    for (index, edge) in &bone_refs {
        if edge["target_resolved"] != true {
            return Err(format!("bone {index} PPtr is unresolved"));
        }
        let file = edge["target_file_path"].as_str()
            .ok_or_else(|| format!("bone {index} has no resolved file path"))?;
        let path_id = edge["target_path_id"].as_i64()
            .ok_or_else(|| format!("bone {index} has no valid PathID"))?;
        let matches = game_objects.iter().filter(|game_object| {
            normalized(game_object["transform"]["file_path"].as_str().unwrap_or("")) == normalized(file)
                && game_object["transform"]["path_id"].as_i64() == Some(path_id)
        }).collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(format!("bone {index} Transform owner resolution is {}", if matches.is_empty() { "missing" } else { "ambiguous" }));
        }
        let key = (normalized(file), path_id);
        if bone_indices.insert(key, *index).is_some() {
            return Err(format!("multiple m_Bones entries resolve to the same Transform at index {index}"));
        }
        owners.push(matches[0]);
    }

    let vector3 = |value: &serde_json::Value, label: &str| -> Result<[f32; 3], String> {
        let values = value.as_array().ok_or_else(|| format!("{label} is missing"))?;
        if values.len() != 3 { return Err(format!("{label} must contain three values")); }
        let mut result = [0.0; 3];
        for (index, value) in values.iter().enumerate() {
            result[index] = value.as_f64().ok_or_else(|| format!("{label}[{index}] is not numeric"))? as f32;
            if !result[index].is_finite() { return Err(format!("{label}[{index}] is not finite")); }
        }
        Ok(result)
    };
    let vector4 = |value: &serde_json::Value, label: &str| -> Result<[f32; 4], String> {
        let values = value.as_array().ok_or_else(|| format!("{label} is missing"))?;
        if values.len() != 4 { return Err(format!("{label} must contain four values")); }
        let mut result = [0.0; 4];
        for (index, value) in values.iter().enumerate() {
            result[index] = value.as_f64().ok_or_else(|| format!("{label}[{index}] is not numeric"))? as f32;
            if !result[index].is_finite() { return Err(format!("{label}[{index}] is not finite")); }
        }
        Ok(result)
    };

    let mut joints = Vec::with_capacity(owners.len());
    for (index, owner) in owners.iter().enumerate() {
        let transform = &owner["transform"];
        let translation = vector3(&transform["local_position"], &format!("bone {index} local position"))?;
        let rotation = vector4(&transform["local_rotation"], &format!("bone {index} local rotation"))?;
        let scale = vector3(&transform["local_scale"], &format!("bone {index} local scale"))?;
        let mut parent = None;
        let mut intermediates = Vec::new();
        let mut cursor = transform["parent"].as_object().map(|_| &transform["parent"]);
        let mut visited = std::collections::BTreeSet::<(String, i64)>::new();
        while let Some(reference) = cursor {
            let file = reference["file_path"].as_str()
                .ok_or_else(|| format!("bone {index} ancestor has no file path"))?;
            let path_id = reference["path_id"].as_i64()
                .ok_or_else(|| format!("bone {index} ancestor has no valid PathID"))?;
            let key = (normalized(file), path_id);
            if !visited.insert(key.clone()) {
                return Err(format!("bone {index} Transform ancestry contains a cycle"));
            }
            if let Some(ancestor_joint) = bone_indices.get(&key) {
                parent = Some(*ancestor_joint);
                break;
            }
            let matches = game_objects.iter().filter(|game_object| {
                normalized(game_object["transform"]["file_path"].as_str().unwrap_or("")) == key.0
                    && game_object["transform"]["path_id"].as_i64() == Some(path_id)
            }).collect::<Vec<_>>();
            if matches.len() != 1 {
                return Err(format!(
                    "bone {index} intermediate Transform {path_id} resolution is {}",
                    if matches.is_empty() { "missing" } else { "ambiguous" }
                ));
            }
            let ancestor = matches[0];
            let ancestor_transform = &ancestor["transform"];
            intermediates.push(UnityGltfNodeTransform {
                name: ancestor["name"].as_str().filter(|name| !name.is_empty())
                    .map(str::to_owned).unwrap_or_else(|| format!("transform_{path_id}")),
                translation: vector3(&ancestor_transform["local_position"], &format!("bone {index} ancestor {path_id} local position"))?,
                rotation: vector4(&ancestor_transform["local_rotation"], &format!("bone {index} ancestor {path_id} local rotation"))?,
                scale: vector3(&ancestor_transform["local_scale"], &format!("bone {index} ancestor {path_id} local scale"))?,
            });
            cursor = ancestor_transform["parent"].as_object().map(|_| &ancestor_transform["parent"]);
        }
        intermediates.reverse();
        joints.push(UnityGltfJoint {
            name: owner["name"].as_str().filter(|name| !name.is_empty())
                .map(str::to_owned).unwrap_or_else(|| format!("bone_{index}")),
            translation,
            rotation,
            scale,
            parent,
            intermediates,
        });
    }
    let renderer_name = component["kind"].as_str().unwrap_or("UnitySkin");
    Ok(UnityGltfSkin {
        name: Some(renderer_name.to_owned()),
        joints,
        inverse_bind_matrices: bind_poses.to_vec(),
    })
}

/// Report conservative candidates for PrefabInstances serialized inside a source
/// Prefab asset. File membership alone does not prove which root Prefab owns them,
/// so candidates remain explicitly unverified until a source-root mapping is available.
fn build_unity_nested_prefab_candidates(
    prefab: &reconstruction_analysis::UnityPrefabInstanceNode,
    all_prefabs: &[reconstruction_analysis::UnityPrefabInstanceNode],
    game_objects: &[reconstruction_analysis::UnityGameObjectHierarchyNode],
) -> Vec<serde_json::Value> {
    use std::collections::{BTreeMap, BTreeSet};

    let normalize = |path: &str| {
        path.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase()
    };
    let Some(source) = prefab.source_prefab.as_ref() else { return Vec::new() };
    let source_file = normalize(&source.file_path);
    let root_key = (source_file.clone(), source.path_id);

    // Keep ownership conservative: a Transform must have exactly one owner,
    // and that owner must reach the source Prefab root through GameObject parents.
    let mut objects_by_key = BTreeMap::new();
    let mut transform_owners = BTreeMap::<(String, i64), Vec<(String, i64)>>::new();
    for object in game_objects.iter().filter(|object| normalize(&object.file_path) == source_file) {
        let object_key = (normalize(&object.file_path), object.path_id);
        objects_by_key.entry(object_key.clone()).or_insert(object);
        if let Some(transform) = object.transform.as_ref() {
            transform_owners.entry((normalize(&transform.file_path), transform.path_id))
                .or_default().push(object_key);
        }
    }

    let resolve_owner_path = |parent_transform: &reconstruction_analysis::UnityAssetObjectReference|
        -> Option<Vec<serde_json::Value>> {
        let parent_key = (normalize(&parent_transform.file_path), parent_transform.path_id);
        let owners = transform_owners.get(&parent_key)?;
        if owners.len() != 1 { return None; }
        let mut cursor = owners[0].clone();
        let mut visited = BTreeSet::new();
        let mut path = Vec::new();
        loop {
            if !visited.insert(cursor.clone()) { return None; }
            let object = objects_by_key.get(&cursor)?;
            path.push(serde_json::json!({
                "file_path": object.file_path,
                "path_id": object.path_id,
                "name": object.name
            }));
            if cursor == root_key {
                path.reverse();
                return Some(path);
            }
            let parent = object.parent.as_ref()?;
            cursor = (normalize(&parent.file_path), parent.path_id);
        }
    };

    let mut seen = BTreeSet::new();
    all_prefabs.iter()
        .filter(|candidate| {
            !(candidate.path_id == prefab.path_id
                && normalize(&candidate.file_path) == normalize(&prefab.file_path))
                && normalize(&candidate.file_path) == source_file
        })
        .filter(|candidate| seen.insert((normalize(&candidate.file_path), candidate.path_id)))
        .map(|candidate| {
            let ownership_path = candidate.transform_parent.as_ref().and_then(resolve_owner_path);
            let ownership_verified = ownership_path.is_some();
            serde_json::json!({
                "prefab_instance": {"file_path": &candidate.file_path, "path_id": candidate.path_id},
                "source_prefab": &candidate.source_prefab,
                "transform_parent": &candidate.transform_parent,
                "relationship": if ownership_verified {
                    "nested_under_source_prefab_hierarchy"
                } else {
                    "same_source_asset_file_candidate"
                },
                "ownership_verified": ownership_verified,
                "ownership_path": ownership_path.unwrap_or_default(),
                "materialized": false,
                "reason": if ownership_verified {
                    "The parent Transform resolves uniquely through the source Prefab GameObject hierarchy"
                } else {
                    "The candidate is in the source asset file, but its parent Transform cannot be proven to belong to the source Prefab root hierarchy"
                }
            })
        })
        .collect()
}

/// Find the unique ownership chain from a nested PrefabInstance back to the
/// scene Prefab. Each parent hop is proven against that parent's source-root hierarchy.
fn find_unity_nested_prefab_parent_chain<'a>(
    root: &'a reconstruction_analysis::UnityPrefabInstanceNode,
    nested: &'a reconstruction_analysis::UnityPrefabInstanceNode,
    all_prefabs: &'a [reconstruction_analysis::UnityPrefabInstanceNode],
    game_objects: &[reconstruction_analysis::UnityGameObjectHierarchyNode],
) -> Option<Vec<&'a reconstruction_analysis::UnityPrefabInstanceNode>> {
    use std::collections::BTreeSet;

    let normalize = |path: &str| path.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase();
    let same_instance = |left: &reconstruction_analysis::UnityPrefabInstanceNode,
                         right: &reconstruction_analysis::UnityPrefabInstanceNode| {
        left.path_id == right.path_id && normalize(&left.file_path) == normalize(&right.file_path)
    };
    let mut chain = Vec::new();
    let mut visited = BTreeSet::new();
    let mut current = nested;

    while !same_instance(current, root) {
        let current_key = (normalize(&current.file_path), current.path_id);
        if !visited.insert(current_key) { return None; }

        let mut parents = Vec::new();
        for possible_parent in all_prefabs {
            if same_instance(possible_parent, current) { continue; }
            let Some(source) = possible_parent.source_prefab.as_ref() else { continue };
            if normalize(&source.file_path) != normalize(&current.file_path) { continue; }
            let owns_current = build_unity_nested_prefab_candidates(
                possible_parent, all_prefabs, game_objects
            ).iter().any(|candidate| {
                candidate["ownership_verified"] == true
                    && candidate["prefab_instance"]["path_id"].as_i64() == Some(current.path_id)
                    && candidate["prefab_instance"]["file_path"].as_str()
                        .is_some_and(|path| normalize(path) == normalize(&current.file_path))
            });
            if owns_current { parents.push(possible_parent); }
        }

        if parents.len() != 1 { return None; }
        let parent = parents[0];
        chain.push(parent);
        if same_instance(parent, root) { return Some(chain); }
        current = parent;
    }
    Some(chain)
}

/// Compose every hop from a nested PrefabInstance through all owning Prefabs
/// until the concrete scene instance. Any missing or ambiguous hop blocks materialization.
fn compose_unity_recursive_nested_prefab_mappings(
    root: &reconstruction_analysis::UnityPrefabInstanceNode,
    nested: &reconstruction_analysis::UnityPrefabInstanceNode,
    all_prefabs: &[reconstruction_analysis::UnityPrefabInstanceNode],
    game_objects: &[reconstruction_analysis::UnityGameObjectHierarchyNode],
    mappings: &[reconstruction_analysis::UnityPrefabObjectMapping],
) -> serde_json::Value {
    use std::collections::BTreeMap;

    let Some(chain) = find_unity_nested_prefab_parent_chain(
        root, nested, all_prefabs, game_objects
    ) else {
        return serde_json::json!({
            "format":"unity-nested-prefab-recursive-mapping-v1",
            "mapping_count":0,"composed_count":0,"unresolved_count":1,
            "fully_composed":false,"mappings":[],
            "unresolved_mappings":[{
                "reason":"nested Prefab ownership chain to the scene Prefab root is missing, ambiguous, or cyclic"
            }],
            "materialized":false
        });
    };
    let Some(immediate_parent) = chain.first() else {
        return serde_json::json!({
            "format":"unity-nested-prefab-recursive-mapping-v1",
            "mapping_count":0,"composed_count":0,"unresolved_count":1,
            "fully_composed":false,"mappings":[],
            "unresolved_mappings":[{"reason":"nested Prefab has no owning parent instance"}],
            "materialized":false
        });
    };

    let mut result = compose_unity_nested_prefab_mappings(immediate_parent, nested, mappings);
    let normalize = |path: &str| path.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase();
    let key = |reference: &serde_json::Value| -> Option<(String, i64)> {
        Some((normalize(reference["file_path"].as_str()?), reference["path_id"].as_i64()?))
    };
    let mut unresolved = result["unresolved_mappings"].as_array().cloned().unwrap_or_default();
    let mut composed = result["mappings"].as_array().cloned().unwrap_or_default();

    // The first composition has already crossed the immediate parent. Walk
    // remaining ancestors, mapping each intermediate object to its next owner.
    for ancestor in chain.iter().skip(1) {
        let ancestor_key = (
            normalize(&ancestor.file_path),
            ancestor.path_id
        );
        let mut by_source = BTreeMap::<(String, i64), Vec<&reconstruction_analysis::UnityPrefabObjectMapping>>::new();
        for mapping in mappings.iter().filter(|mapping| {
            normalize(&mapping.prefab_instance.file_path) == ancestor_key.0
                && mapping.prefab_instance.path_id == ancestor_key.1
        }) {
            by_source.entry((
                normalize(&mapping.source_object.file_path),
                mapping.source_object.path_id
            )).or_default().push(mapping);
        }

        for entry in &mut composed {
            let Some(current_key) = key(&entry["instance_object"]) else {
                unresolved.push(serde_json::json!({
                    "source_object":entry["source_object"],
                    "reason":"intermediate composed object reference is invalid"
                }));
                entry["recursive_mapping_valid"] = serde_json::Value::Bool(false);
                continue;
            };
            match by_source.get(&current_key).map(Vec::as_slice) {
                Some([mapping]) => {
                    entry["instance_object"] = serde_json::json!({
                        "file_path":mapping.instance_object.file_path,
                        "path_id":mapping.instance_object.path_id
                    });
                    entry["class_id"] = serde_json::json!(
                        entry["class_id"].as_i64().or(mapping.class_id.map(i64::from))
                    );
                }
                Some(_) => {
                    unresolved.push(serde_json::json!({
                        "source_object":entry["source_object"],
                        "intermediate_instance_object":entry["instance_object"],
                        "reason":"ancestor mapping is ambiguous"
                    }));
                    entry["recursive_mapping_valid"] = serde_json::Value::Bool(false);
                }                None => {
                    unresolved.push(serde_json::json!({
                        "source_object":entry["source_object"],                        "intermediate_instance_object":entry["instance_object"],
                        "reason":"ancestor mapping is missing"
                    }));                    entry["recursive_mapping_valid"] = serde_json::Value::Bool(false);
                }
            }        }
    }

    let mapping_count = result["mapping_count"].as_u64().unwrap_or_default();
    let valid_count = composed.iter().filter(|entry| entry["recursive_mapping_valid"] != false).count();
    let chain_depth = chain.len();
    result["format"] = serde_json::json!("unity-nested-prefab-recursive-mapping-v1");
    result["composed_count"] = serde_json::json!(valid_count);
    result["unresolved_count"] = serde_json::json!(unresolved.len());
    result["fully_composed"] = serde_json::json!(
        mapping_count > 0 && unresolved.is_empty() && valid_count == composed.len()
    );
    result["chain_depth"] = serde_json::json!(chain_depth);
    result["parent_chain"] = serde_json::Value::Array(chain.iter().map(|parent| {
        serde_json::json!({"file_path":parent.file_path,"path_id":parent.path_id})
    }).collect());
    result["mappings"] = serde_json::Value::Array(composed);
    result["unresolved_mappings"] = serde_json::Value::Array(unresolved);
    result
}

/// Discover every descendant PrefabInstance below a scene Prefab in deterministic
/// breadth-first order. A node is expanded only after its ownership is proven.
fn build_unity_recursive_nested_prefab_candidates(
    root: &reconstruction_analysis::UnityPrefabInstanceNode,
    all_prefabs: &[reconstruction_analysis::UnityPrefabInstanceNode],
    game_objects: &[reconstruction_analysis::UnityGameObjectHierarchyNode],
) -> Vec<serde_json::Value> {
    use std::collections::BTreeSet;

    let normalize = |path: &str| path.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase();
    let instance_key = |prefab: &reconstruction_analysis::UnityPrefabInstanceNode| {
        (normalize(&prefab.file_path), prefab.path_id)
    };
    let mut queue = vec![(root, 1usize)];
    let mut visited = BTreeSet::from([instance_key(root)]);
    let mut candidates_out = Vec::new();
    let mut cursor = 0usize;

    while cursor < queue.len() {
        let (parent, depth) = queue[cursor];
        cursor += 1;
        for mut candidate in build_unity_nested_prefab_candidates(parent, all_prefabs, game_objects) {
            candidate["parent_prefab_instance"] = serde_json::json!({
                "file_path":parent.file_path,"path_id":parent.path_id
            });
            candidate["nesting_depth"] = serde_json::json!(depth);
            if candidate["ownership_verified"] == true {
                if let (Some(file_path), Some(path_id)) = (
                    candidate["prefab_instance"]["file_path"].as_str(),
                    candidate["prefab_instance"]["path_id"].as_i64()
                ) {
                    if let Some(child) = all_prefabs.iter().find(|prefab| {
                        prefab.path_id == path_id && normalize(&prefab.file_path) == normalize(file_path)
                    }) {
                        if visited.insert(instance_key(child)) {
                            queue.push((child, depth + 1));
                        } else {
                            candidate["ownership_verified"] = serde_json::Value::Bool(false);
                            candidate["reason"] = serde_json::json!(
                                "nested Prefab ownership traversal encountered a cycle or duplicate instance"
                            );
                        }
                    } else {
                        candidate["ownership_verified"] = serde_json::Value::Bool(false);
                        candidate["reason"] = serde_json::json!(
                            "nested PrefabInstance is absent from the indexed asset graph"
                        );
                    }
                }
            }
            candidates_out.push(candidate);
        }
    }
    candidates_out
}

/// Compose a nested Prefab's source-to-instance mappings through its owning Prefab.
/// The nested instance lives inside the parent source asset; the parent instance maps
/// that intermediate object into the concrete scene instance. Every hop must be unique.
fn compose_unity_nested_prefab_mappings(
    parent: &reconstruction_analysis::UnityPrefabInstanceNode,
    nested: &reconstruction_analysis::UnityPrefabInstanceNode,
    mappings: &[reconstruction_analysis::UnityPrefabObjectMapping],
) -> serde_json::Value {
    use std::collections::BTreeMap;

    let key = |reference: &reconstruction_analysis::UnityAssetObjectReference| {
        (reference.file_path.replace('\\', "/").to_ascii_lowercase(), reference.path_id)
    };
    let same_instance = |left: &reconstruction_analysis::UnityAssetObjectReference,
                         right: &reconstruction_analysis::UnityAssetObjectReference| {
        key(left) == key(right)
    };
    let parent_ref = reconstruction_analysis::UnityAssetObjectReference {
        file_path: parent.file_path.clone(),
        path_id: parent.path_id,
    };
    let nested_ref = reconstruction_analysis::UnityAssetObjectReference {
        file_path: nested.file_path.clone(),
        path_id: nested.path_id,
    };

    let mut parent_by_source = BTreeMap::<(String, i64), Vec<&reconstruction_analysis::UnityPrefabObjectMapping>>::new();
    for mapping in mappings.iter().filter(|mapping| same_instance(&mapping.prefab_instance, &parent_ref)) {
        parent_by_source.entry(key(&mapping.source_object)).or_default().push(mapping);
    }

    let mut composed = Vec::new();
    let mut unresolved = Vec::new();
    for nested_mapping in mappings.iter().filter(|mapping| same_instance(&mapping.prefab_instance, &nested_ref)) {
        match parent_by_source.get(&key(&nested_mapping.instance_object)).map(Vec::as_slice) {
            Some([parent_mapping]) => composed.push(serde_json::json!({
                "source_object": nested_mapping.source_object,
                "intermediate_instance_object": nested_mapping.instance_object,
                "instance_object": parent_mapping.instance_object,
                "class_id": nested_mapping.class_id.or(parent_mapping.class_id),
                "nested_prefab_instance": nested_ref,
                "parent_prefab_instance": parent_ref
            })),
            Some(_) => unresolved.push(serde_json::json!({
                "source_object": nested_mapping.source_object,
                "intermediate_instance_object": nested_mapping.instance_object,
                "reason": "intermediate source object maps to multiple parent instance objects"
            })),
            None => unresolved.push(serde_json::json!({
                "source_object": nested_mapping.source_object,
                "intermediate_instance_object": nested_mapping.instance_object,
                "reason": "intermediate source object has no mapping in the parent Prefab instance"
            })),
        }
    }

    let mut unresolved_operation_mappings = Vec::new();
    let mut operation_mapping_count = 0usize;
    for reference in nested.added_game_objects.iter().chain(nested.added_components.iter()) {
        match parent_by_source.get(&key(reference)).map(Vec::as_slice) {
            Some([parent_mapping]) => {
                operation_mapping_count += 1;
                composed.push(serde_json::json!({
                    "source_object": reference,
                    "intermediate_instance_object": reference,
                    "instance_object": parent_mapping.instance_object,
                    "class_id": parent_mapping.class_id,
                    "nested_prefab_instance": nested_ref,
                    "parent_prefab_instance": parent_ref,
                    "mapping_kind": "nested_added_operation"
                }));
            }
            Some(_) => unresolved_operation_mappings.push(serde_json::json!({
                "target": reference,
                "reason": "added nested object maps to multiple parent instance objects"
            })),
            None => unresolved_operation_mappings.push(serde_json::json!({
                "target": reference,
                "reason": "added nested object has no unique parent instance mapping"
            })),
        }
    }

    let mapping_count = mappings.iter().filter(|mapping| same_instance(&mapping.prefab_instance, &nested_ref)).count();
    let composed_count = composed.len();
    serde_json::json!({
        "format": "unity-nested-prefab-composed-mapping-v1",
        "mapping_count": mapping_count,
        "composed_count": composed_count,
        "unresolved_count": unresolved.len(),
        "operation_mapping_count": operation_mapping_count,
        "unresolved_operation_mapping_count": unresolved_operation_mappings.len(),
        "fully_composed": mapping_count > 0 && unresolved.is_empty()
            && composed_count >= mapping_count,
        "mappings": composed,
        "unresolved_mappings": unresolved,
        "unresolved_operation_mappings": unresolved_operation_mappings,
        "materialized": false
    })
}

/// Apply scalar overrides from a nested Prefab snapshot to its uniquely composed
/// scene objects. PPtr rewrites and add/remove operations are deliberately kept
/// unresolved until their targets can be mapped without crossing instance boundaries.
fn materialize_unity_nested_prefab_overlays(
    nested_export: &serde_json::Value,
    composed_mapping: &serde_json::Value,
    game_objects: &mut Vec<serde_json::Value>,
) -> serde_json::Value {
    use std::collections::{BTreeMap, BTreeSet};

    let key = |reference: &serde_json::Value| -> Option<(String, i64)> {
        Some((
            reference["file_path"].as_str()?.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase(),
            reference["path_id"].as_i64()?,
        ))
    };
    let scalar = |value: &serde_json::Value| -> Option<serde_json::Value> {
        let object = value.as_object()?;
        ["String", "Signed", "Unsigned", "Float", "Bool"]
            .iter()
            .find_map(|name| object.get(*name).cloned())
    };
    let mut intermediate_to_scene = BTreeMap::<(String, i64), (String, i64)>::new();
    let mut duplicate_intermediates = BTreeSet::new();
    let suppressed_intermediates = composed_mapping["suppressed_mappings"].as_array()
        .into_iter().flatten()
        .filter_map(|mapping| key(&mapping["intermediate_instance_object"]))
        .collect::<BTreeSet<_>>();
    let mut suppressed_operations = 0usize;
    for mapping in composed_mapping["mappings"].as_array().into_iter().flatten() {
        let (Some(intermediate), Some(scene)) = (
            key(&mapping["intermediate_instance_object"]),
            key(&mapping["instance_object"]),
        ) else { continue };
        if intermediate_to_scene.insert(intermediate.clone(), scene).is_some() {
            duplicate_intermediates.insert(intermediate);
        }
    }

    let mut source_to_intermediate = BTreeMap::<(String, i64), (String, i64)>::new();
    let mut duplicate_sources = BTreeSet::new();
    for entry in nested_export["instance_snapshot"]["objects"].as_array().into_iter().flatten() {
        let (Some(source), Some(intermediate)) = (
            key(&entry["source_object"]), key(&entry["instance_object"])
        ) else { continue };
        if source_to_intermediate.insert(source.clone(), intermediate).is_some() {
            duplicate_sources.insert(source);
        }
    }
    let mut applied_object_overrides = 0usize;
    let mut applied_component_overrides = 0usize;
    let mut unresolved_targets = Vec::new();
    let mut unsupported_reference_overrides = 0usize;
    let mut unsupported_operations = 0usize;

    for entry in nested_export["instance_snapshot"]["objects"].as_array().into_iter().flatten() {
        let Some(intermediate_key) = key(&entry["instance_object"]) else {
            unresolved_targets.push(serde_json::json!({"entry": entry, "reason": "snapshot object has an invalid instance reference"}));
            continue;
        };
        if duplicate_intermediates.contains(&intermediate_key) {
            unresolved_targets.push(serde_json::json!({"instance_object": entry["instance_object"], "reason": "intermediate object has multiple composed scene mappings"}));
            continue;
        }
        if suppressed_intermediates.contains(&intermediate_key) {
            suppressed_operations += 1;
            continue;
        }
        let Some(scene_key) = intermediate_to_scene.get(&intermediate_key) else {
            unresolved_targets.push(serde_json::json!({"instance_object": entry["instance_object"], "reason": "snapshot object has no composed scene mapping"}));
            continue;
        };
        let matching_objects = game_objects.iter().enumerate().filter(|(_, object)| {
            key(&serde_json::json!({"file_path": object["file_path"], "path_id": object["path_id"]})).as_ref() == Some(scene_key)
        }).map(|(index, _)| index).collect::<Vec<_>>();
        let class_id = entry["class_id"].as_i64().unwrap_or_default();

        if class_id == 1 {
            if matching_objects.len() != 1 {
                unresolved_targets.push(serde_json::json!({
                    "instance_object": entry["instance_object"],
                    "scene_object": scene_key,
                    "reason": if matching_objects.is_empty() { "composed GameObject is absent from the scene" } else { "composed GameObject has multiple scene owners" }
                }));
                continue;
            }
            let game_object = &mut game_objects[matching_objects[0]];
            let applied = entry["object_overlay"]["applied_properties"].as_array().cloned().unwrap_or_default();
            for property in applied {
                let Some(path) = property["property_path"].as_str() else { continue };
                let Some(value) = property.get("value").and_then(scalar) else {
                    continue;
                };
                let field = match (path, value) {
                    ("m_Name", value) if value.is_string() => Some(("name", value)),
                    ("m_Layer", value) if value.is_i64() || value.is_u64() => Some(("layer", value)),
                    ("m_TagString", value) if value.is_string() => Some(("tag", value)),
                    ("m_IsActive", value) if value.is_boolean() => Some(("active", value)),
                    _ => None,
                };
                if let Some((field, value)) = field {
                    game_object[field] = value;
                    applied_object_overrides += 1;
                } else {
                    unresolved_targets.push(serde_json::json!({"instance_object": entry["instance_object"], "property_path": path, "reason": "unsupported nested GameObject scalar override"}));
                }
            }
        } else if class_id == 4 {
            let owners = game_objects.iter_mut().filter(|object| {
                key(&serde_json::json!({
                    "file_path": object["transform"]["file_path"].as_str().unwrap_or(object["file_path"].as_str().unwrap_or("")),
                    "path_id": object["transform"]["path_id"]
                })).as_ref() == Some(scene_key)
            }).collect::<Vec<_>>();
            if owners.len() != 1 {
                unresolved_targets.push(serde_json::json!({
                    "instance_object": entry["instance_object"],
                    "scene_transform": scene_key,
                    "reason": if owners.is_empty() { "composed Transform has no scene GameObject owner" } else { "composed Transform has multiple scene GameObject owners" }
                }));
                continue;
            }
            let owner = owners.into_iter().next().unwrap();
            let applied = entry["object_overlay"]["applied_properties"].as_array().cloned().unwrap_or_default();
            for property in applied {
                let Some(path) = property["property_path"].as_str() else { continue };
                let Some(value) = property.get("value").and_then(scalar) else {
                    continue;
                };
                let Some((field, axis)) = path.split_once('.') else {
                    unresolved_targets.push(serde_json::json!({"instance_object": entry["instance_object"], "property_path": path, "reason": "unsupported nested Transform property path"}));
                    continue;
                };
                let (json_field, index) = match (field, axis) {
                    ("m_LocalPosition", "x") => ("local_position", 0),
                    ("m_LocalPosition", "y") => ("local_position", 1),
                    ("m_LocalPosition", "z") => ("local_position", 2),
                    ("m_LocalScale", "x") => ("local_scale", 0),
                    ("m_LocalScale", "y") => ("local_scale", 1),
                    ("m_LocalScale", "z") => ("local_scale", 2),
                    ("m_LocalRotation", "x") => ("local_rotation", 0),
                    ("m_LocalRotation", "y") => ("local_rotation", 1),
                    ("m_LocalRotation", "z") => ("local_rotation", 2),
                    ("m_LocalRotation", "w") => ("local_rotation", 3),
                    _ => {
                        unresolved_targets.push(serde_json::json!({"instance_object": entry["instance_object"], "property_path": path, "reason": "unsupported nested Transform scalar override"}));
                        continue;
                    }
                };
                let Some(number) = value.as_f64() else {
                    unresolved_targets.push(serde_json::json!({"instance_object": entry["instance_object"], "property_path": path, "reason": "nested Transform override is not numeric"}));
                    continue;
                };
                if let Some(slot) = owner["transform"][json_field].as_array_mut().and_then(|values| values.get_mut(index)) {
                    *slot = serde_json::json!(number);
                    applied_object_overrides += 1;
                } else {
                    unresolved_targets.push(serde_json::json!({"instance_object": entry["instance_object"], "property_path": path, "reason": "scene Transform component is missing the target channel"}));
                }
            }
        } else {
            let mut matching_components = Vec::new();
            for (owner_index, object) in game_objects.iter().enumerate() {
                for (component_index, component) in object["components"].as_array().into_iter().flatten().enumerate() {
                    if key(&serde_json::json!({"file_path": component["file_path"], "path_id": component["path_id"]})).as_ref() == Some(scene_key) {
                        matching_components.push((owner_index, component_index));
                    }
                }
            }
            if matching_components.len() != 1 {
                unresolved_targets.push(serde_json::json!({
                    "instance_object": entry["instance_object"],
                    "scene_component": scene_key,
                    "reason": if matching_components.is_empty() { "composed component is absent from the scene" } else { "composed component appears more than once in the scene" }
                }));
                continue;
            }
            let (owner_index, component_index) = matching_components[0];
            let applied = entry["component_overlay"]["applied_properties"].as_array().cloned().unwrap_or_default();
            let component = &mut game_objects[owner_index]["components"][component_index];
            for property in applied {
                let Some(path) = property["property_path"].as_str() else { continue };
                let Some(value) = property.get("value").and_then(scalar) else {
                    continue;
                };
                if let Some(properties) = component["properties"].as_array_mut() {
                    let encoded_value = property["value"].clone();
                    if let Some(existing) = properties.iter_mut().find(|value| value["property_path"].as_str() == Some(path)) {
                        existing["value"] = encoded_value.clone();
                    } else {
                        properties.push(serde_json::json!({"property_path": path, "value": encoded_value}));
                    }
                    if path == "m_Enabled" {
                        if let Some(enabled) = value.as_bool() { component["enabled"] = serde_json::json!(enabled); }
                    }
                    applied_component_overrides += 1;
                } else {
                    unresolved_targets.push(serde_json::json!({"instance_object": entry["instance_object"], "property_path": path, "reason": "scene component has no decoded property array"}));
                }
            }
        }
    }

    // Remap nested PPtrs through the child source -> intermediate -> scene
    // chain. References outside the nested source graph are intentionally retained.
    let mut applied_reference_overrides = 0usize;
    let mut unresolved_reference_overrides = Vec::new();
    for entry in nested_export["instance_snapshot"]["objects"].as_array().into_iter().flatten() {
        let Some(intermediate_key) = key(&entry["instance_object"]) else { continue };
        let Some(scene_key) = intermediate_to_scene.get(&intermediate_key) else { continue };
        let class_id = entry["class_id"].as_i64().unwrap_or_default();
        let properties = if class_id == 1 || class_id == 4 {
            entry["object_overlay"]["applied_properties"].as_array()
        } else {
            entry["component_overlay"]["applied_properties"].as_array()
        };
        let Some(properties) = properties else { continue };
        for property in properties {
            let Some(reference) = property.get("object_reference") else { continue };
            let Some(source_target) = key(reference) else {
                unresolved_reference_overrides.push(serde_json::json!({
                    "instance_object": entry["instance_object"],
                    "property_path": property["property_path"],
                    "reason": "nested PPtr has an invalid target reference"
                }));
                continue;
            };
            let intermediate_target = if intermediate_to_scene.contains_key(&source_target) {
                Some(source_target.clone())
            } else if duplicate_sources.contains(&source_target) {
                unresolved_reference_overrides.push(serde_json::json!({
                    "instance_object": entry["instance_object"],
                    "property_path": property["property_path"],
                    "target": reference,
                    "reason": "nested PPtr source target has multiple instance mappings"
                }));
                None
            } else {
                source_to_intermediate.get(&source_target).cloned()
            };
            let Some(intermediate_target) = intermediate_target else {
                // A reference outside this nested Prefab is an asset dependency,
                // not an object to clone into the scene.
                continue;
            };
            let Some(scene_target) = intermediate_to_scene.get(&intermediate_target) else {
                unresolved_reference_overrides.push(serde_json::json!({
                    "instance_object": entry["instance_object"],
                    "property_path": property["property_path"],
                    "target": reference,
                    "reason": "nested PPtr target has no composed scene mapping"
                }));
                continue;
            };
            let target_ref = serde_json::json!({
                "file_path": scene_target.0,
                "path_id": scene_target.1
            });
            let Some(path) = property["property_path"].as_str() else { continue };
            if class_id == 1 {
                let Some(owner_index) = game_objects.iter().position(|object| {
                    key(&serde_json::json!({"file_path":object["file_path"],"path_id":object["path_id"]})).as_ref() == Some(scene_key)
                }) else {
                    unresolved_reference_overrides.push(serde_json::json!({"instance_object":entry["instance_object"],"property_path":path,"reason":"mapped GameObject disappeared before PPtr application"}));
                    continue;
                };
                if let Some(index) = path.strip_prefix("m_Component.Array.data[").and_then(|v| v.split_once(']')).filter(|(_,suffix)| *suffix == ".component").and_then(|(v,_)| v.parse::<usize>().ok()) {
                    if let Some(slot) = game_objects[owner_index]["components"].as_array_mut().and_then(|values| values.get_mut(index)) {
                        *slot = target_ref;
                        applied_reference_overrides += 1;
                    } else {
                        unresolved_reference_overrides.push(serde_json::json!({"instance_object":entry["instance_object"],"property_path":path,"reason":"GameObject component reference slot is absent"}));
                    }
                } else {
                    unresolved_reference_overrides.push(serde_json::json!({"instance_object":entry["instance_object"],"property_path":path,"reason":"unsupported nested GameObject PPtr property"}));
                }
            } else if class_id == 4 {
                let owners = game_objects.iter_mut().filter(|object| {
                    key(&serde_json::json!({
                        "file_path":object["transform"]["file_path"].as_str().unwrap_or(object["file_path"].as_str().unwrap_or("")),
                        "path_id":object["transform"]["path_id"]
                    })).as_ref() == Some(scene_key)
                }).collect::<Vec<_>>();
                if owners.len() != 1 {
                    unresolved_reference_overrides.push(serde_json::json!({"instance_object":entry["instance_object"],"property_path":path,"reason":"mapped Transform does not have exactly one scene owner"}));
                    continue;
                }
                let owner = owners.into_iter().next().unwrap();
                if path == "m_Father" {
                    owner["transform"]["parent"] = target_ref;
                    applied_reference_overrides += 1;
                } else if let Some(index) = path.strip_prefix("m_Children.Array.data[").and_then(|v| v.strip_suffix(']')).and_then(|v| v.parse::<usize>().ok()) {
                    if let Some(slot) = owner["transform"]["children"].as_array_mut().and_then(|values| values.get_mut(index)) {
                        *slot = target_ref;
                        applied_reference_overrides += 1;
                    } else {
                        unresolved_reference_overrides.push(serde_json::json!({"instance_object":entry["instance_object"],"property_path":path,"reason":"Transform child reference slot is absent"}));
                    }
                } else {
                    unresolved_reference_overrides.push(serde_json::json!({"instance_object":entry["instance_object"],"property_path":path,"reason":"unsupported nested Transform PPtr property"}));
                }
            } else {
                let matches = game_objects.iter_mut().flat_map(|object| object["components"].as_array_mut().into_iter().flatten())
                    .filter(|component| key(&serde_json::json!({"file_path":component["file_path"],"path_id":component["path_id"]})).as_ref() == Some(scene_key))
                    .collect::<Vec<_>>();
                if matches.len() != 1 {
                    unresolved_reference_overrides.push(serde_json::json!({"instance_object":entry["instance_object"],"property_path":path,"reason":"mapped component does not occur exactly once in the scene"}));
                    continue;
                }
                let component = matches.into_iter().next().unwrap();
                if let Some(edge) = component["references"].as_array_mut().and_then(|values| values.iter_mut().find(|edge| edge["property_path"].as_str() == Some(path))) {
                    edge["target_file_path"] = serde_json::json!(scene_target.0);
                    edge["target_path_id"] = serde_json::json!(scene_target.1);
                    edge["target_resolved"] = serde_json::json!(true);
                    applied_reference_overrides += 1;
                } else {
                    unresolved_reference_overrides.push(serde_json::json!({"instance_object":entry["instance_object"],"property_path":path,"reason":"component PPtr edge is absent from the scene copy"}));
                }
            }
        }
    }

    // Remove only operations whose targets map uniquely into the scene.
    // Removing a GameObject also removes its owned Transform/components and
    // descendants, then prunes stale child references from surviving parents.
    let mut removed_components_materialized = 0usize;
    let mut removed_component_keys = BTreeSet::<(String, i64)>::new();
    let mut removed_game_objects_materialized = 0usize;
    let mut unresolved_operations = Vec::new();
    let map_operation_target = |target: &serde_json::Value| -> Option<(String, i64)> {
        let target_key = key(target)?;
        if intermediate_to_scene.contains_key(&target_key) {
            Some(target_key)
        } else {
            source_to_intermediate.get(&target_key).cloned()
        }
    };
    let operation_is_suppressed = |target: &serde_json::Value| {
        key(target).is_some_and(|target_key| {
            suppressed_intermediates.contains(&target_key)
                || source_to_intermediate.get(&target_key)
                    .is_some_and(|intermediate| suppressed_intermediates.contains(intermediate))
        })
    };
    let operations = &nested_export["instance_snapshot"];
    for operation in operations["removed_components"].as_array().into_iter().flatten() {
        if operation_is_suppressed(&operation["target"]) {
            suppressed_operations += 1;
            continue;
        }
        if operation["resolved"] != true {
            unresolved_operations.push(serde_json::json!({"operation":"remove_component","target":operation["target"],"reason":"source operation target was not resolved"}));
            continue;
        }
        let Some(intermediate) = map_operation_target(&operation["target"]) else {
            unresolved_operations.push(serde_json::json!({"operation":"remove_component","target":operation["target"],"reason":"removed component has no composed scene mapping"}));
            continue;
        };
        let Some(scene_key) = intermediate_to_scene.get(&intermediate) else {
            unresolved_operations.push(serde_json::json!({"operation":"remove_component","target":operation["target"],"reason":"removed component mapping does not reach a scene object"}));
            continue;
        };
        let mut matches = Vec::new();
        for (owner_index, object) in game_objects.iter().enumerate() {
            for (component_index, component) in object["components"].as_array().into_iter().flatten().enumerate() {
                if key(&serde_json::json!({"file_path":component["file_path"],"path_id":component["path_id"]})).as_ref() == Some(scene_key) {
                    matches.push((owner_index, component_index));
                }
            }
        }
        if matches.len() != 1 {
            unresolved_operations.push(serde_json::json!({"operation":"remove_component","target":operation["target"],"reason":if matches.is_empty() {"mapped component is absent from scene"} else {"mapped component occurs more than once in scene"}}));
            continue;
        }
        let (owner_index, component_index) = matches[0];
        removed_component_keys.insert(scene_key.clone());
        if let Some(components) = game_objects[owner_index]["components"].as_array_mut() {
            components.remove(component_index);
            removed_components_materialized += 1;
        }
    }

    let mut removed_game_object_keys = BTreeSet::<(String, i64)>::new();
    let mut removed_transform_keys = BTreeSet::<(String, i64)>::new();
    for operation in operations["removed_game_objects"].as_array().into_iter().flatten() {
        if operation_is_suppressed(&operation["target"]) {
            suppressed_operations += 1;
            continue;
        }
        if operation["resolved"] != true {
            unresolved_operations.push(serde_json::json!({"operation":"remove_game_object","target":operation["target"],"reason":"source operation target was not resolved"}));
            continue;
        }
        let Some(intermediate) = map_operation_target(&operation["target"]) else {
            unresolved_operations.push(serde_json::json!({"operation":"remove_game_object","target":operation["target"],"reason":"removed GameObject has no composed scene mapping"}));
            continue;
        };
        let Some(scene_key) = intermediate_to_scene.get(&intermediate) else {
            unresolved_operations.push(serde_json::json!({"operation":"remove_game_object","target":operation["target"],"reason":"removed GameObject mapping does not reach a scene object"}));
            continue;
        };
        let matches = game_objects.iter().filter(|object| {
            key(&serde_json::json!({"file_path":object["file_path"],"path_id":object["path_id"]})).as_ref() == Some(scene_key)
        }).count();
        if matches != 1 {
            unresolved_operations.push(serde_json::json!({"operation":"remove_game_object","target":operation["target"],"reason":if matches == 0 {"mapped GameObject is absent from scene"} else {"mapped GameObject occurs more than once in scene"}}));
            continue;
        }
        removed_game_object_keys.insert(scene_key.clone());
    }

    for scene_key in removed_game_object_keys.clone() {
        if let Some(object) = game_objects.iter().find(|object| {
            key(&serde_json::json!({"file_path":object["file_path"],"path_id":object["path_id"]})).as_ref() == Some(&scene_key)
        }) {
            if let Some(transform_key) = key(&object["transform"]) {
                removed_transform_keys.insert(transform_key);
            }
        }
    }
    loop {
        let mut changed = false;
        for object in game_objects.iter() {
            let Some(object_key) = key(&serde_json::json!({"file_path":object["file_path"],"path_id":object["path_id"]})) else { continue };
            if removed_game_object_keys.contains(&object_key) { continue; }
            let parent = key(&object["transform"]["parent"]);
            if parent.as_ref().is_some_and(|parent_key| removed_transform_keys.contains(parent_key)) {
                removed_game_object_keys.insert(object_key);
                if let Some(transform_key) = key(&object["transform"]) {
                    changed |= removed_transform_keys.insert(transform_key);
                }
                changed = true;
            }
        }
        if !changed { break; }
    }
    removed_game_objects_materialized = removed_game_object_keys.len();
    if !removed_game_object_keys.is_empty() {
        // Removing a GameObject also removes every component it owns. Track
        // those component identities so surviving PPtrs cannot appear valid.
        for object in game_objects.iter().filter(|object| {
            key(&serde_json::json!({"file_path":object["file_path"],"path_id":object["path_id"]}))
                .is_some_and(|object_key| removed_game_object_keys.contains(&object_key))
        }) {
            for component in object["components"].as_array().into_iter().flatten() {
                if let Some(component_key) = key(component) {
                    if removed_component_keys.insert(component_key) {
                        removed_components_materialized += 1;
                    }
                }
            }
        }
        for object in game_objects.iter_mut() {
            if let Some(children) = object["transform"]["children"].as_array_mut() {
                children.retain(|child| key(child).is_none_or(|child| !removed_transform_keys.contains(&child)));
            }
        }
        game_objects.retain(|object| {
            key(&serde_json::json!({"file_path":object["file_path"],"path_id":object["path_id"]}))
                .is_none_or(|object_key| !removed_game_object_keys.contains(&object_key))
        });

    }

    // Check dangling references independently of GameObject removal: removing
    // a component alone must invalidate PPtrs from surviving components too.
    // A surviving component may still point at an object removed by this
    // operation (including one of its owned Transforms). Do not silently
    // report a complete materialization while retaining a dangling PPtr.
    for object in game_objects.iter_mut() {
        let owner = serde_json::json!({
            "file_path": object["file_path"],
            "path_id": object["path_id"]
        });
        if let Some(components) = object["components"].as_array_mut() {
            for component in components {
                let component_reference = serde_json::json!({
                    "file_path": component["file_path"],
                    "path_id": component["path_id"]
                });
                if let Some(references) = component["references"].as_array_mut() {
                    for edge in references {
                        let target = key(&serde_json::json!({
                            "file_path": edge["target_file_path"],
                            "path_id": edge["target_path_id"]
                        }));
                        if target.as_ref().is_some_and(|target| {
                            removed_game_object_keys.contains(target)
                                || removed_transform_keys.contains(target)
                                || removed_component_keys.contains(target)
                        }) {
                            edge["target_resolved"] = serde_json::Value::Bool(false);
                            unresolved_operations.push(serde_json::json!({
                                "operation": "remove_game_object",
                                "owner": owner,
                                "component": component_reference,
                                "property_path": edge["property_path"],
                                "removed_target": {
                                    "file_path": edge["target_file_path"],
                                    "path_id": edge["target_path_id"]
                                },
                                "reason": "surviving component still references a removed GameObject, Transform, or component"
                            }));
                        }
                    }
                }
            }
        }
    }

    // A composed mapping proves identity, not current existence: an earlier
    // variant level may already have removed the mapped target. Added objects
    // must not revive dangling internal PPtrs merely by carrying a valid map.
    fn scene_contains_reference(
        game_objects: &[serde_json::Value],
        target: &(String, i64),
    ) -> bool {
        let reference_key = |reference: &serde_json::Value| -> Option<(String, i64)> {
            Some((
                reference["file_path"].as_str()?.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase(),
                reference["path_id"].as_i64()?,
            ))
        };
        game_objects.iter().any(|object| {
            reference_key(&serde_json::json!({"file_path":object["file_path"],"path_id":object["path_id"]})).as_ref() == Some(target)
                || reference_key(&object["transform"]).as_ref() == Some(target)
                || object["components"].as_array().into_iter().flatten().any(|component| {
                    reference_key(&serde_json::json!({"file_path":component["file_path"],"path_id":component["path_id"]})).as_ref() == Some(target)
                })
        })
    }

    // Added GameObjects can reference other objects added by the same prefab
    // level. Pre-index their uniquely mapped identities so the result does not
    // depend on the serialized operation order; existence is checked again
    // after the full batch has been processed.
    let pending_added_game_object_reference_keys = operations["added_game_objects"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|operation| operation["resolved"] == true)
        .flat_map(|operation| {
            let mut mapped_keys = Vec::new();
            let mut add_mapped_key = |reference: &serde_json::Value| {
                let Some(intermediate) = key(reference) else {
                    return;
                };
                if duplicate_intermediates.contains(&intermediate) {
                    return;
                }
                if let Some(scene_key) = intermediate_to_scene.get(&intermediate) {
                    mapped_keys.push(scene_key.clone());
                }
            };
            add_mapped_key(&operation["target"]);
            add_mapped_key(&operation["game_object"]["transform"]);
            for component in operation["game_object"]["components"]
                .as_array()
                .into_iter()
                .flatten()
            {
                add_mapped_key(component);
            }
            mapped_keys
        })
        .collect::<BTreeSet<_>>();

    let mut added_game_objects_materialized = 0usize;
    let mut added_components_materialized = 0usize;
    for operation in operations["added_game_objects"].as_array().into_iter().flatten() {
        if operation_is_suppressed(&operation["target"]) {
            suppressed_operations += 1;
            continue;
        }
        if operation["resolved"] != true {
            unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"reason":"source added GameObject is unresolved"}));
            continue;
        }
        let Some(intermediate) = map_operation_target(&operation["target"]) else {
            unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"reason":"added GameObject has no composed scene mapping"}));
            continue;
        };
        if duplicate_intermediates.contains(&intermediate) {
            unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"reason":"added GameObject has an ambiguous scene mapping"}));
            continue;
        }
        let Some(scene_key) = intermediate_to_scene.get(&intermediate).cloned() else {
            unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"reason":"added GameObject mapping does not reach a scene object"}));
            continue;
        };
        let existing = game_objects.iter().filter(|object| {
            key(&serde_json::json!({"file_path":object["file_path"],"path_id":object["path_id"]})).as_ref() == Some(&scene_key)
        }).count();
        if existing == 1 {
            added_game_objects_materialized += 1;
            continue;
        }
        if existing > 1 {
            unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"reason":"mapped added GameObject already occurs more than once in scene"}));
            continue;
        }
        if removed_game_object_keys.contains(&scene_key) {
            unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"reason":"added GameObject conflicts with a removal of the same scene object"}));
            continue;
        }
        let source = &operation["game_object"];
        let Some(source_transform) = key(&source["transform"]) else {
            unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"reason":"added GameObject has no valid Transform reference"}));
            continue;
        };
        if duplicate_intermediates.contains(&source_transform) {
            unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"reason":"added GameObject Transform mapping is ambiguous"}));
            continue;
        }
        let Some(scene_transform) = intermediate_to_scene.get(&source_transform) else {
            unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"reason":"added GameObject Transform has no composed scene mapping"}));
            continue;
        };
        if removed_transform_keys.contains(scene_transform) {
            unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"reason":"added GameObject Transform was removed by another operation"}));
            continue;
        }
        let source_file = operation["target"]["file_path"].as_str().unwrap_or_default()
            .replace('\\', "/").to_ascii_lowercase();
        let remap_reference = |reference: &serde_json::Value| -> Option<serde_json::Value> {
            if reference.is_null() { return Some(serde_json::Value::Null); }
            let target = key(reference)?;
            if duplicate_intermediates.contains(&target) { return None; }
            if let Some(mapped) = intermediate_to_scene.get(&target) {
                return Some(serde_json::json!({"file_path":mapped.0,"path_id":mapped.1}));
            }
            if target.0 == source_file { None } else { Some(reference.clone()) }
        };
        let parent = match remap_reference(&source["parent"]) {
            Some(value) => value,
            None => {
                unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"reason":"added GameObject parent has no unique scene mapping"}));
                continue;
            }
        };
        if let Some(parent_key) = key(&parent) {
            if removed_transform_keys.contains(&parent_key) {
                unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"parent":parent,"reason":"added GameObject parent was removed by another operation"}));
                continue;
            }
            // A previous variant level may already have removed this parent.
            // Per-call removal sets are local, so also verify mapped scene parents
            // against the current scene state before creating a child beneath them.
            if parent_key.0 == scene_key.0 {
                let parent_owners = game_objects.iter().filter(|object| {
                    key(&object["transform"]).as_ref() == Some(&parent_key)
                }).count();
                if parent_owners == 0
                    && pending_added_game_object_reference_keys.contains(&parent_key)
                {
                    // The parent may be added later in this same operation
                    // batch. Its existence is checked after all additions.
                } else if parent_owners != 1 {
                    unresolved_operations.push(serde_json::json!({
                        "operation":"add_game_object",
                        "target":operation["target"],
                        "parent":parent,
                        "reason":if parent_owners == 0 {
                            "added GameObject parent is absent from the scene after earlier materialization"
                        } else {
                            "added GameObject parent has multiple scene Transform owners"
                        }
                    }));
                    continue;
                }
            }
        }
        let mut children = Vec::new();
        let mut children_valid = true;
        for child in source["children"].as_array().into_iter().flatten() {
            if let Some(value) = remap_reference(child) {
                let Some(child_key) = key(&value) else {
                    children_valid = false;
                    break;
                };
                if removed_transform_keys.contains(&child_key) {
                    children_valid = false;
                    break;
                }
                if child_key.0 == scene_key.0 {
                    let child_owners = game_objects.iter().filter(|object| {
                        key(&object["transform"]).as_ref() == Some(&child_key)
                    }).count();
                    if child_owners == 0
                        && !pending_added_game_object_reference_keys.contains(&child_key)
                    {
                        children_valid = false;
                        break;
                    }
                    if child_owners > 1 {
                        children_valid = false;
                        break;
                    }
                }
                children.push(value);
            } else { children_valid = false; break; }
        }
        if !children_valid {
            unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"reason":"one or more added GameObject child Transforms have no unique scene mapping"}));
            continue;
        }
        let mut components = Vec::new();
        let mut components_valid = true;
        for source_component in source["components"].as_array().into_iter().flatten() {
            let Some(component_key) = key(source_component) else { components_valid = false; break };
            if duplicate_intermediates.contains(&component_key) {
                components_valid = false;
                break;
            }
            let Some(scene_component_key) = intermediate_to_scene.get(&component_key) else {
                components_valid = false;
                break;
            };
            let mut component = source_component.clone();
            component["file_path"] = serde_json::json!(scene_component_key.0);
            component["path_id"] = serde_json::json!(scene_component_key.1);
            component["owner"] = serde_json::json!({"file_path":scene_key.0,"path_id":scene_key.1});
            if let Some(references) = component["references"].as_array_mut() {
                for edge in references {
                    let target = serde_json::json!({
                        "file_path":edge["target_file_path"],
                        "path_id":edge["target_path_id"]
                    });
                    if let Some(mapped) = remap_reference(&target) {
                        if !mapped.is_null() {
                            if let Some(mapped_key) = key(&mapped) {
                                if !scene_contains_reference(game_objects, &mapped_key)
                                    && !pending_added_game_object_reference_keys.contains(&mapped_key)
                                {
                                    components_valid = false;
                                    break;
                                }
                            } else {
                                components_valid = false;
                                break;
                            }
                            edge["target_file_path"] = mapped["file_path"].clone();
                            edge["target_path_id"] = mapped["path_id"].clone();
                            edge["target_resolved"] = serde_json::json!(true);
                        }
                    } else {
                        components_valid = false;
                        break;
                    }
                }
            }
            if !components_valid { break; }
            components.push(component);
        }
        if !components_valid {
            unresolved_operations.push(serde_json::json!({"operation":"add_game_object","target":operation["target"],"reason":"added GameObject has a component or component reference without a unique scene mapping"}));
            continue;
        }
        game_objects.push(serde_json::json!({
            "file_path":scene_key.0,
            "path_id":scene_key.1,
            "name":source["name"],
            "active":source["active"],
            "layer":source["layer"],
            "tag":source["tag"],
            "transform":{
                "file_path":scene_transform.0,
                "path_id":scene_transform.1,
                "local_position":source["local_position"],
                "local_rotation":source["local_rotation"],
                "local_scale":source["local_scale"],
                "parent":parent,
                "children":children
            },
            "components":components,
            "mesh_links":[],
            "material_slots":[],
            "skinning":[]
        }));
        added_game_objects_materialized += 1;
    }

    // Resolve deferred intra-batch references only after every added
    // GameObject had a chance to materialize. A mapped identity alone is not
    // enough: if its owner failed to materialize, keep the PPtr explicitly
    // unresolved and report the incomplete operation.
    let materialized_scene_reference_keys = game_objects
        .iter()
        .flat_map(|object| {
            let game_object = key(&serde_json::json!({
                "file_path": object["file_path"],
                "path_id": object["path_id"]
            }));
            let transform = key(&object["transform"]);
            let components = object["components"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|component| key(component))
                .collect::<Vec<_>>();
            game_object.into_iter().chain(transform).chain(components)
        })
        .collect::<BTreeSet<_>>();
    let materialized_transform_owner_counts = game_objects
        .iter()
        .filter_map(|object| key(&object["transform"]))
        .fold(BTreeMap::<(String, i64), usize>::new(), |mut counts, transform| {
            *counts.entry(transform).or_default() += 1;
            counts
        });

    for object in game_objects.iter_mut() {
        let owner = serde_json::json!({
            "file_path": object["file_path"],
            "path_id": object["path_id"]
        });
        if let Some(components) = object["components"].as_array_mut() {
            for component in components {
                let component_identity = serde_json::json!({
                    "file_path": component["file_path"],
                    "path_id": component["path_id"]
                });
                if let Some(references) = component["references"].as_array_mut() {
                    for edge in references {
                        let target = key(&serde_json::json!({
                            "file_path": edge["target_file_path"],
                            "path_id": edge["target_path_id"]
                        }));
                        if let Some(target) = target.filter(|target| {
                            pending_added_game_object_reference_keys.contains(target)
                        }) {
                            if !materialized_scene_reference_keys.contains(&target) {
                                edge["target_resolved"] = serde_json::Value::Bool(false);
                                unresolved_operations.push(serde_json::json!({
                                    "operation": "add_game_object",
                                    "owner": owner,
                                    "component": component_identity,
                                    "property_path": edge["property_path"],
                                    "unresolved_target": {
                                        "file_path": edge["target_file_path"],
                                        "path_id": edge["target_path_id"]
                                    },
                                    "reason": "added GameObject reference targets another added object that did not materialize"
                                }));
                            }
                        }
                    }
                }
            }
        }
    }

    // Hierarchy edges are dependencies too: an added child may point to a
    // Transform scheduled for addition later in this batch. Validate those
    // deferred parent/child links after all GameObjects have been processed.
    for object in game_objects.iter_mut() {
        let owner = serde_json::json!({
            "file_path": object["file_path"],
            "path_id": object["path_id"]
        });
        if let Some(transform) = object.get_mut("transform") {
            if let Some(parent_key) = key(&transform["parent"]).filter(|target| {
                pending_added_game_object_reference_keys.contains(target)
            }) {
                let parent_owners = materialized_transform_owner_counts
                    .get(&parent_key).copied().unwrap_or_default();
                if parent_owners != 1 {
                    transform["parent_resolved"] = serde_json::Value::Bool(false);
                    unresolved_operations.push(serde_json::json!({
                        "operation": "add_game_object",
                        "owner": owner,
                        "hierarchy_edge": "parent",
                        "unresolved_target": {
                            "file_path": parent_key.0,
                            "path_id": parent_key.1
                        },
                        "reason": if parent_owners == 0 {
                            "added GameObject hierarchy parent target did not materialize"
                        } else {
                            "added GameObject hierarchy parent has multiple scene owners"
                        }
                    }));
                }
            }
            if let Some(children) = transform["children"].as_array_mut() {
                for child in children {
                    let Some(child_key) = key(child).filter(|target| {
                        pending_added_game_object_reference_keys.contains(target)
                    }) else { continue };
                    let child_owners = materialized_transform_owner_counts
                        .get(&child_key).copied().unwrap_or_default();
                    if child_owners != 1 {
                        child["target_resolved"] = serde_json::Value::Bool(false);
                        unresolved_operations.push(serde_json::json!({
                            "operation": "add_game_object",
                            "owner": owner,
                            "hierarchy_edge": "child",
                            "unresolved_target": {
                                "file_path": child_key.0,
                                "path_id": child_key.1
                            },
                            "reason": if child_owners == 0 {
                                "added GameObject hierarchy child target did not materialize"
                            } else {
                                "added GameObject hierarchy child has multiple scene owners"
                            }
                        }));
                    }
                }
            }
        }
    }

    // As with added GameObjects, components in one prefab operation batch
    // may reference one another. Keep their mapped identities available during
    // validation, then verify actual materialization after the whole batch.
    let pending_added_component_keys = operations["added_components"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|operation| {
            let intermediate = map_operation_target(&operation["target"])?;
            if duplicate_intermediates.contains(&intermediate) {
                return None;
            }
            intermediate_to_scene.get(&intermediate).cloned()
        })
        .collect::<BTreeSet<_>>();

    for operation in operations["added_components"].as_array().into_iter().flatten() {
        if operation_is_suppressed(&operation["target"]) {
            suppressed_operations += 1;
            continue;
        }
        if operation["resolved"] != true {
            unresolved_operations.push(serde_json::json!({"operation":"add_component","target":operation["target"],"reason":"source added component is unresolved"}));
            continue;
        }
        let Some(intermediate) = map_operation_target(&operation["target"]) else {
            unresolved_operations.push(serde_json::json!({"operation":"add_component","target":operation["target"],"reason":"added component has no composed scene mapping"}));
            continue;
        };
        if duplicate_intermediates.contains(&intermediate) {
            unresolved_operations.push(serde_json::json!({"operation":"add_component","target":operation["target"],"reason":"added component has an ambiguous scene mapping"}));
            continue;
        }
        let Some(scene_component_key) = intermediate_to_scene.get(&intermediate).cloned() else {
            unresolved_operations.push(serde_json::json!({"operation":"add_component","target":operation["target"],"reason":"added component mapping does not reach a scene object"}));
            continue;
        };
        let existing = game_objects.iter().flat_map(|object| object["components"].as_array().into_iter().flatten())
            .filter(|component| key(&serde_json::json!({"file_path":component["file_path"],"path_id":component["path_id"]})).as_ref() == Some(&scene_component_key))
            .count();
        if existing == 1 {
            added_components_materialized += 1;
            continue;
        }
        if existing > 1 {
            unresolved_operations.push(serde_json::json!({"operation":"add_component","target":operation["target"],"reason":"mapped added component already occurs more than once in scene"}));
            continue;
        }
        if removed_component_keys.contains(&scene_component_key) {
            unresolved_operations.push(serde_json::json!({"operation":"add_component","target":operation["target"],"reason":"added component conflicts with a removal of the same scene component"}));
            continue;
        }
        let source = &operation["component"];
        let Some(owner_intermediate) = key(&source["owner"]) else {
            unresolved_operations.push(serde_json::json!({"operation":"add_component","target":operation["target"],"reason":"added component owner reference is invalid"}));
            continue;
        };
        if duplicate_intermediates.contains(&owner_intermediate) {
            unresolved_operations.push(serde_json::json!({"operation":"add_component","target":operation["target"],"reason":"added component owner mapping is ambiguous"}));
            continue;
        }
        let Some(owner_scene) = intermediate_to_scene.get(&owner_intermediate) else {
            unresolved_operations.push(serde_json::json!({"operation":"add_component","target":operation["target"],"reason":"added component owner has no composed scene mapping"}));
            continue;
        };
        if removed_game_object_keys.contains(owner_scene) {
            unresolved_operations.push(serde_json::json!({"operation":"add_component","target":operation["target"],"owner":owner_scene,"reason":"added component owner was removed by another operation"}));
            continue;
        }
        let Some(owner_index) = game_objects.iter().position(|object| {
            key(&serde_json::json!({"file_path":object["file_path"],"path_id":object["path_id"]})).as_ref() == Some(owner_scene)
        }) else {
            unresolved_operations.push(serde_json::json!({"operation":"add_component","target":operation["target"],"reason":"added component owner is absent from scene"}));
            continue;
        };
        let source_file = operation["target"]["file_path"].as_str().unwrap_or_default()
            .replace('\\', "/").to_ascii_lowercase();
        let mut component = source.clone();
        component["file_path"] = serde_json::json!(scene_component_key.0);
        component["path_id"] = serde_json::json!(scene_component_key.1);
        component["owner"] = serde_json::json!({"file_path":owner_scene.0,"path_id":owner_scene.1});
        let mut references_valid = true;
        if let Some(references) = component["references"].as_array_mut() {
            for edge in references {
                let target = key(&serde_json::json!({"file_path":edge["target_file_path"],"path_id":edge["target_path_id"]}));
                let Some(target) = target else { references_valid = false; break };
                if duplicate_intermediates.contains(&target) { references_valid = false; break; }
                if let Some(mapped) = intermediate_to_scene.get(&target) {
                    if !scene_contains_reference(game_objects, mapped)
                        && !pending_added_component_keys.contains(mapped)
                    {
                        references_valid = false;
                        break;
                    }
                    edge["target_file_path"] = serde_json::json!(mapped.0);
                    edge["target_path_id"] = serde_json::json!(mapped.1);
                    edge["target_resolved"] = serde_json::json!(true);
                } else if target.0 == source_file {
                    references_valid = false;
                    break;
                }
            }
        }
        if !references_valid {
            unresolved_operations.push(serde_json::json!({"operation":"add_component","target":operation["target"],"reason":"added component contains a reference without a unique scene mapping"}));
            continue;
        }
        if let Some(components) = game_objects[owner_index]["components"].as_array_mut() {
            components.push(component);
            added_components_materialized += 1;
        } else {
            unresolved_operations.push(serde_json::json!({"operation":"add_component","target":operation["target"],"reason":"scene owner has no component collection"}));
        }
    }

    // A pending component identity is only a provisional dependency. Once
    // the batch is complete, ensure every such target really exists; otherwise
    // downgrade the surviving PPtr and keep the materialization incomplete.
    let materialized_scene_reference_keys = game_objects
        .iter()
        .flat_map(|object| {
            let game_object = key(&serde_json::json!({
                "file_path": object["file_path"],
                "path_id": object["path_id"]
            }));
            let transform = key(&object["transform"]);
            let components = object["components"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|component| key(component))
                .collect::<Vec<_>>();
            game_object.into_iter().chain(transform).chain(components)
        })
        .collect::<BTreeSet<_>>();
    for object in game_objects.iter_mut() {
        let owner = serde_json::json!({
            "file_path": object["file_path"],
            "path_id": object["path_id"]
        });
        if let Some(components) = object["components"].as_array_mut() {
            for component in components {
                let component_identity = serde_json::json!({
                    "file_path": component["file_path"],
                    "path_id": component["path_id"]
                });
                if let Some(references) = component["references"].as_array_mut() {
                    for edge in references {
                        let target = key(&serde_json::json!({
                            "file_path": edge["target_file_path"],
                            "path_id": edge["target_path_id"]
                        }));
                        if let Some(target) = target.filter(|target| {
                            pending_added_component_keys.contains(target)
                        }) {
                            if !materialized_scene_reference_keys.contains(&target) {
                                edge["target_resolved"] = serde_json::Value::Bool(false);
                                unresolved_operations.push(serde_json::json!({
                                    "operation": "add_component",
                                    "owner": owner,
                                    "component": component_identity,
                                    "property_path": edge["property_path"],
                                    "unresolved_target": {
                                        "file_path": edge["target_file_path"],
                                        "path_id": edge["target_path_id"]
                                    },
                                    "reason": "added component reference targets another added component that did not materialize"
                                }));
                            }
                        }
                    }
                }
            }
        }
    }

    unsupported_operations += unresolved_operations.len();

    let fully_materialized = unresolved_targets.is_empty()
        && unsupported_reference_overrides == 0
        && unresolved_reference_overrides.is_empty()
        && unresolved_operations.is_empty();
    let mut remaining_work = Vec::new();
    if !unresolved_targets.is_empty() {
        remaining_work.push("resolve missing or ambiguous object/component scene mappings");
    }
    if unsupported_reference_overrides > 0 || !unresolved_reference_overrides.is_empty() {
        remaining_work.push("resolve unsupported or ambiguous PPtr overrides");
    }
    if !unresolved_operations.is_empty() {
        remaining_work.push("resolve add/remove operations whose targets or owners are not uniquely mapped");
    }

    serde_json::json!({
        "attempted": true,
        "scalar_overlays_applied": applied_object_overrides + applied_component_overrides,
        "object_and_transform_overlays_applied": applied_object_overrides,
        "component_overlays_applied": applied_component_overrides,
        "unresolved_target_count": unresolved_targets.len(),
        "unresolved_targets": unresolved_targets,
        "unsupported_reference_override_count": unsupported_reference_overrides,
        "reference_overrides_applied": applied_reference_overrides,
        "unresolved_reference_override_count": unresolved_reference_overrides.len(),
        "unresolved_reference_overrides": unresolved_reference_overrides,
        "suppressed_operations": suppressed_operations,
        "removed_game_objects_materialized": removed_game_objects_materialized,
        "removed_components_materialized": removed_components_materialized,
        "added_game_objects_materialized": added_game_objects_materialized,
        "added_components_materialized": added_components_materialized,
        "unresolved_operation_count": unresolved_operations.len(),
        "unresolved_operations": unresolved_operations,
        "unmaterialized_add_remove_operation_count": unsupported_operations,
        "scalar_overlays_materialized": unresolved_targets.is_empty(),
        "reference_overrides_materialized": unsupported_reference_overrides == 0 && unresolved_reference_overrides.is_empty(),
        "fully_materialized": fully_materialized,
        "remaining_work": remaining_work
    })
}

/// Reconnect Prefab-added GameObjects through Transform identities, not GameObject IDs.
/// Unity PPtrs target the Transform component and may live in a different serialized file
/// from the owning GameObject. The operation is idempotent and refuses ambiguous owners.
fn reconnect_unity_added_game_object_parent_links(
    game_objects: &mut [serde_json::Value],
) -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    let normalize = |path: &str| {
        path.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase()
    };
    let transform_key = |object: &serde_json::Value| -> Option<(String, i64)> {
        Some((
            normalize(
                object["transform"]["file_path"].as_str()
                    .or_else(|| object["file_path"].as_str())?
            ),
            object["transform"]["path_id"].as_i64()?,
        ))
    };
    let reference_key = |reference: &serde_json::Value| -> Option<(String, i64)> {
        Some((
            normalize(reference["file_path"].as_str()?),
            reference["path_id"].as_i64()?,
        ))
    };

    let added_objects = game_objects.iter()
        .filter(|object| object.get("prefab_instance_path_id").is_some())
        .cloned()
        .collect::<Vec<_>>();
    let mut roots = Vec::new();
    let mut unresolved = Vec::new();

    for added in added_objects {
        let Some(file_path) = added["file_path"].as_str() else { continue };
        let Some(path_id) = added["path_id"].as_i64() else { continue };
        let Some((child_file, child_id)) = transform_key(&added) else {
            unresolved.push(serde_json::json!({
                "game_object":{"file_path":file_path,"path_id":path_id},
                "reason":"added GameObject has no resolvable Transform identity"
            }));
            continue;
        };
        let child_transform = serde_json::json!({"file_path":child_file,"path_id":child_id});
        let child_key = (normalize(&child_file), child_id);
        let parent = &added["transform"]["parent"];
        if parent.is_null() {
            roots.push(serde_json::json!({
                "file_path":file_path,
                "path_id":path_id,
                "transform_path_id":child_id,
                "prefab_instance_path_id":added["prefab_instance_path_id"]
            }));
            continue;
        }
        let Some(parent_key) = reference_key(parent) else {
            unresolved.push(serde_json::json!({
                "game_object":{"file_path":file_path,"path_id":path_id},
                "parent_transform":parent,
                "reason":"added GameObject parent reference is malformed"
            }));
            continue;
        };
        let matches = game_objects.iter().enumerate()
            .filter(|(_, candidate)| transform_key(candidate).as_ref() == Some(&parent_key))
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            unresolved.push(serde_json::json!({
                "game_object":{"file_path":file_path,"path_id":path_id},
                "parent_transform":parent,
                "reason":if matches.is_empty() {
                    "parent Transform is not owned by an exported scene GameObject"
                } else {
                    "parent Transform has multiple exported GameObject owners"
                }
            }));
            continue;
        }

        let parent_object = &mut game_objects[matches[0]];
        let Some(children) = parent_object["transform"]["children"].as_array_mut() else {
            unresolved.push(serde_json::json!({
                "game_object":{"file_path":file_path,"path_id":path_id},
                "parent_transform":parent,
                "reason":"resolved parent GameObject has no exported child list"
            }));
            continue;
        };
        let already_linked = children.iter().any(|child| {
            reference_key(child).as_ref() == Some(&child_key)
        });
        if !already_linked {
            children.push(child_transform);
        }
    }

    (roots, unresolved)
}

fn build_unity_scene_export(graph: &reconstruction_analysis::UnityAssetGraph) -> serde_json::Value {
    use std::collections::{BTreeMap, BTreeSet};
    let mut scene_files = BTreeSet::new();
    for game_object in &graph.game_objects {
        if let Some(scene_file) = &game_object.scene_file {
            scene_files.insert(scene_file.clone());
        }
    }
    for roots in &graph.scene_roots {
        scene_files.insert(roots.scene_file.clone());
    }

    let normalize_asset_path = |path: &str| {
        path.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase()
    };
    let component_index = graph.components.iter()
        .map(|component| ((normalize_asset_path(&component.file_path), component.path_id), component))
        .collect::<BTreeMap<_, _>>();
    // PrefabInstance records can live in sharedassets files. Attribute them to a
    // scene through m_TransformParent when the owning Transform is unambiguous.
    let mut transform_scenes = BTreeMap::<(String, i64), BTreeSet<String>>::new();
    for game_object in &graph.game_objects {
        if let (Some(scene), Some(transform)) = (&game_object.scene_file, &game_object.transform) {
            transform_scenes.entry((
                normalize_asset_path(&transform.file_path),
                transform.path_id,
            )).or_default().insert(scene.clone());
        }
    }
    let scenes = scene_files.iter().map(|scene_file| {
        let scene_prefab_nodes = graph.prefab_instances.iter()
            .filter(|prefab| {
                if normalize_asset_path(&prefab.file_path) == normalize_asset_path(scene_file) {
                    return true;
                }
                let Some(parent) = &prefab.transform_parent else { return false };
                let key = (
                    normalize_asset_path(&parent.file_path),
                    parent.path_id,
                );
                transform_scenes.get(&key).is_some_and(|owners| {
                    owners.len() == 1 && owners.contains(scene_file)
                })
            })
            .collect::<Vec<_>>();
        let mut prefabs = scene_prefab_nodes.iter()
            .map(|prefab| build_unity_prefab_instance_export(
                prefab, &graph.components, &graph.game_objects, &graph.objects,
                &graph.prefab_object_mappings
            ))
            .collect::<Vec<_>>();
        for (prefab, exported) in scene_prefab_nodes.iter().zip(prefabs.iter_mut()) {
            exported["variant_inheritance"] =
                analyze_unity_prefab_variant_inheritance(prefab, &graph.prefab_instances);
        }        let mut nested_prefab_candidate_count = 0usize;
        let mut nested_prefab_mapping_composed_count = 0usize;
        let mut nested_prefab_mapping_unresolved_count = 0usize;
        let mut nested_prefab_mapping_fully_composed_count = 0usize;        for (prefab, exported) in scene_prefab_nodes.iter().zip(prefabs.iter_mut()) {
            let mut candidates = build_unity_recursive_nested_prefab_candidates(
                prefab, &graph.prefab_instances, &graph.game_objects
            );
            // For every proven nested owner, attach the same isolated instance
            // snapshot used by top-level Prefabs. This exposes its overrides,
            // added/removed objects and unresolved operations without claiming            // that the nested hierarchy has already been flattened into the scene.
            for candidate in &mut candidates {
                let reference = &candidate["prefab_instance"];
                let (Some(file_path), Some(path_id)) = (
                    reference["file_path"].as_str(), reference["path_id"].as_i64()
                ) else { continue };
                if candidate["ownership_verified"] != true { continue; }
                if let Some(nested) = graph.prefab_instances.iter().find(|nested| {
                    nested.path_id == path_id
                        && nested.file_path.replace('\\', "/").eq_ignore_ascii_case(
                            &file_path.replace('\\', "/")
                        )
                }) {
                    candidate["instance_export"] = build_unity_prefab_instance_export(
                        nested, &graph.components, &graph.game_objects, &graph.objects,
                        &graph.prefab_object_mappings
                    );
                    candidate["instance_export_available"] = serde_json::Value::Bool(true);
                    candidate["composed_instance_mapping"] = compose_unity_recursive_nested_prefab_mappings(
                        prefab, nested, &graph.prefab_instances, &graph.game_objects,
                        &graph.prefab_object_mappings
                    );                    let composition = &candidate["composed_instance_mapping"];
                    nested_prefab_mapping_composed_count += composition["composed_count"]
                        .as_u64().unwrap_or_default() as usize;
                    nested_prefab_mapping_unresolved_count += composition["unresolved_count"]
                        .as_u64().unwrap_or_default() as usize;
                    if composition["fully_composed"] == true {
                        nested_prefab_mapping_fully_composed_count += 1;
                    }
                } else {
                    candidate["instance_export_available"] = serde_json::Value::Bool(false);
                }
            }
            let candidate_count = candidates.len();
            nested_prefab_candidate_count += candidate_count;
            exported["nested_prefab_candidates"] = serde_json::Value::Array(candidates);
            let verified_count = exported["nested_prefab_candidates"].as_array()
                .into_iter().flatten()
                .filter(|candidate| candidate["ownership_verified"] == true)
                .count();
            exported["nested_prefab_analysis"] = serde_json::json!({
                "candidate_count": candidate_count,
                "ownership_verified_count": verified_count,
                "ownership_unverified_count": candidate_count.saturating_sub(verified_count),
                "ownership_verified": verified_count == candidate_count && candidate_count > 0,
                "materialized": false
            });
        }

        let reference_key = |file_path: &str, path_id: i64| {
            (file_path.replace('\\', "/").trim_start_matches("./").to_ascii_lowercase(), path_id)
        };
        let mut removed_instances = BTreeSet::new();
        for (prefab, exported) in scene_prefab_nodes.iter().zip(prefabs.iter()) {
            let retained = exported["instance_snapshot"]["objects"].as_array()
                .into_iter().flatten()
                .filter_map(|entry| {
                    let reference = &entry["instance_object"];
                    Some(reference_key(reference["file_path"].as_str()?, reference["path_id"].as_i64()?))
                })
                .collect::<BTreeSet<_>>();
            for mapping in graph.prefab_object_mappings.iter().filter(|mapping| {
                mapping.prefab_instance.path_id == prefab.path_id
                    && mapping.prefab_instance.file_path.replace('\\', "/").eq_ignore_ascii_case(
                        &prefab.file_path.replace('\\', "/")
                    )
            }) {
                let key = reference_key(&mapping.instance_object.file_path, mapping.instance_object.path_id);
                if !retained.contains(&key) {
                    removed_instances.insert(key);
                }
            }
        }

        let mut game_objects = graph.game_objects.iter()
            .filter(|game_object| game_object.scene_file.as_deref() == Some(scene_file.as_str()))
            .filter(|game_object| !removed_instances.contains(&reference_key(&game_object.file_path, game_object.path_id)))
            .map(|game_object| {
                let components = game_object.components.iter().filter_map(|reference| {
                    let key = reference_key(&reference.file_path, reference.path_id);
                    if removed_instances.contains(&key) { return None; }
                    component_index.get(&key).map(|component| serde_json::to_value(component).unwrap_or(serde_json::Value::Null))
                }).collect::<Vec<_>>();
                let mesh_links = components.iter().flat_map(|component| {
                    component["references"].as_array().into_iter().flatten()
                        .filter(|edge| edge["property_path"] == "m_Mesh")
                        .map(move |edge| serde_json::json!({
                            "component_path_id": component["path_id"],
                            "mesh_file": edge["target_file_path"],
                            "mesh_path_id": edge["target_path_id"],
                            "resolved": edge["target_resolved"]
                        }))
                }).collect::<Vec<_>>();
                let material_slots = components.iter().filter(|component| {
                    component["kind"] == "MeshRenderer" || component["kind"] == "SkinnedMeshRenderer"
                }).flat_map(|component| {
                    component["references"].as_array().into_iter().flatten()
                        .filter(|edge| edge["property_path"].as_str().is_some_and(|path| path.contains("m_Materials")) && edge["target_path_id"] != 0)
                        .map(move |edge| {
                            let slot = edge["property_path"].as_str().unwrap_or("").split("data[").nth(1)
                                .and_then(|value| value.split(']').next())
                                .and_then(|value| value.parse::<usize>().ok())
                                .unwrap_or(0);
                            serde_json::json!({
                                "renderer_path_id": component["path_id"],
                                "slot": slot,
                                "material_file": edge["target_file_path"],
                                "material_path_id": edge["target_path_id"],
                                "resolved": edge["target_resolved"]
                            })
                        })
                }).collect::<Vec<_>>();
                serde_json::json!({
                    "file_path": game_object.file_path,
                    "path_id": game_object.path_id,
                    "name": game_object.name,
                    "active": game_object.active,
                    "layer": game_object.layer,
                    "tag": game_object.tag,
                    "transform": {
                        "file_path": game_object.transform.as_ref().map(|value| value.file_path.as_str()),
                        "path_id": game_object.transform.as_ref().map(|value| value.path_id),
                        "local_position": game_object.local_position,
                        "local_rotation": game_object.local_rotation,
                        "local_scale": game_object.local_scale,
                        "parent": game_object.parent,
                        "children": game_object.children
                    },
                    "components": components,
                    "mesh_links": mesh_links,
                    "material_slots": material_slots,
                    "skinning": []
                })
            }).collect::<Vec<_>>();

        // Materialize variant inheritance from base to most-derived before applying
        // scene-instance overrides. This preserves Unity's override precedence:
        // base -> intermediate variant -> derived variant -> scene instance.
        let mut variant_materialization_reports = Vec::new();
        let mut variant_level_count = 0usize;
        let mut variant_composed_mapping_count = 0usize;
        for (scene_prefab, exported) in scene_prefab_nodes.iter().zip(prefabs.iter_mut()) {
            let inheritance = exported["variant_inheritance"].clone();
            if inheritance["is_variant"] != true {
                continue;
            }
            if inheritance["inheritance_chain_resolved"] != true {
                let report = serde_json::json!({
                    "scene_prefab_instance":{"file_path":scene_prefab.file_path,"path_id":scene_prefab.path_id},
                    "attempted":false,
                    "reason":"variant inheritance chain is cyclic, ambiguous, or incomplete",
                    "inheritance":inheritance
                });
                exported["variant_materialization"] = report.clone();
                variant_materialization_reports.push(report);
                continue;
            }
            let chain = inheritance["chain"].as_array().cloned().unwrap_or_default();
            let mut level_reports = Vec::new();
            for (level_index, level) in chain.iter().enumerate() {
                let Some(root_file) = level["root_prefab_instance"]["file_path"].as_str() else {
                    level_reports.push(serde_json::json!({
                        "level_index":level_index,
                        "attempted":false,
                        "reason":"variant root PrefabInstance file path is missing"
                    }));
                    continue;
                };
                let Some(root_id) = level["root_prefab_instance"]["path_id"].as_i64() else {
                    level_reports.push(serde_json::json!({
                        "level_index":level_index,
                        "attempted":false,
                        "reason":"variant root PrefabInstance PathID is missing"
                    }));
                    continue;
                };
                let Some(variant_node) = graph.prefab_instances.iter().find(|candidate| {
                    candidate.path_id == root_id
                        && candidate.file_path.replace('\\', "/").eq_ignore_ascii_case(
                            &root_file.replace('\\', "/")
                        )
                }) else {
                    level_reports.push(serde_json::json!({
                        "level_index":level_index,
                        "root_prefab_instance":{"file_path":root_file,"path_id":root_id},
                        "attempted":false,
                        "reason":"variant root PrefabInstance is absent from the asset graph"
                    }));
                    continue;
                };

                let composed_mapping = compose_unity_prefab_variant_scene_mapping(
                    scene_prefab,
                    &chain,
                    level_index,
                    &graph.prefab_instances,
                    &graph.prefab_object_mappings
                );
                variant_composed_mapping_count += composed_mapping["composed_count"]
                    .as_u64().unwrap_or_default() as usize;
                if composed_mapping["fully_composed"] != true {
                    level_reports.push(serde_json::json!({
                        "level_index":level_index,
                        "variant_asset":level["variant_asset"],
                        "composed_mapping":composed_mapping,
                        "attempted":false,
                        "reason":"variant object mappings do not resolve uniquely into the concrete scene"
                    }));
                    continue;
                }

                let variant_export = build_unity_prefab_instance_export(
                    variant_node,
                    &graph.components,
                    &graph.game_objects,
                    &graph.objects,
                    &graph.prefab_object_mappings
                );
                let materialization = materialize_unity_nested_prefab_overlays(
                    &variant_export,
                    &composed_mapping,
                    &mut game_objects
                );
                variant_level_count += 1;
                level_reports.push(serde_json::json!({
                    "level_index":level_index,
                    "variant_asset":level["variant_asset"],
                    "root_prefab_instance":{"file_path":root_file,"path_id":root_id},
                    "composed_mapping":composed_mapping,
                    "materialization":materialization,
                    "unapplied_override_count":variant_export["unapplied_overrides"].as_array().map_or(0, Vec::len),
                    "applied_before_scene_instance_overrides":true
                }));
            }
            let attempted_count = level_reports.iter()
                .filter(|report| report["attempted"] != false && report.get("materialization").is_some())
                .count();
            let unresolved_level_count = level_reports.len().saturating_sub(attempted_count);
            let report = serde_json::json!({
                "attempted":attempted_count > 0,
                "inheritance_depth":chain.len(),
                "materialized_level_count":attempted_count,
                "unresolved_level_count":unresolved_level_count,
                "levels":level_reports,
                "fully_materialized":attempted_count == chain.len()
                    && level_reports.iter().all(|level| {
                        level["materialization"]["unresolved_target_count"].as_u64().unwrap_or_default() == 0
                            && level["materialization"]["unresolved_reference_override_count"].as_u64().unwrap_or_default() == 0
                            && level["materialization"]["unresolved_operation_count"].as_u64().unwrap_or_default() == 0
                            && level["unapplied_override_count"].as_u64().unwrap_or_default() == 0
                    }),
                "override_precedence":"base_to_derived_then_scene_instance"
            });
            exported["variant_materialization"] = report.clone();
            variant_materialization_reports.push(serde_json::json!({
                "scene_prefab_instance":{"file_path":scene_prefab.file_path,"path_id":scene_prefab.path_id},
                "report":report
            }));
        }

        // Apply each PrefabInstance's local object/component overlays to the scene copy.
        // Shared source assets and the analysis graph remain immutable.
        for (prefab, exported) in scene_prefab_nodes.iter().zip(prefabs.iter()) {
            let snapshot_objects = exported["instance_snapshot"]["objects"].as_array()
                .cloned().unwrap_or_default();
            for entry in snapshot_objects {
                let instance = &entry["instance_object"];
                let Some(instance_file) = instance["file_path"].as_str() else { continue };
                let Some(instance_path_id) = instance["path_id"].as_i64() else { continue };
                let class_id = entry["class_id"].as_i64().unwrap_or_default();
                if class_id == 1 {
                    if let Some(game_object) = game_objects.iter_mut().find(|value| {
                        value["path_id"].as_i64() == Some(instance_path_id)
                            && value["file_path"].as_str().is_some_and(|path| {
                                path.replace('\\', "/").eq_ignore_ascii_case(&instance_file.replace('\\', "/"))
                            })
                    }) {
                        if let Some(state) = entry["object_overlay"]["instance_state"].as_object() {
                            for field in ["name", "active", "layer", "tag"] {
                                if let Some(value) = state.get(field) { game_object[field] = value.clone(); }
                            }
                        }
                    }
                } else if class_id == 4 {
                    let owner = &entry["transform_owner"];
                    let Some(owner_id) = owner["path_id"].as_i64() else { continue };
                    let Some(owner_file) = owner["file_path"].as_str() else { continue };
                    if let Some(game_object) = game_objects.iter_mut().find(|value| {
                        value["path_id"].as_i64() == Some(owner_id)
                            && value["file_path"].as_str().is_some_and(|path| {
                                path.replace('\\', "/").eq_ignore_ascii_case(&owner_file.replace('\\', "/"))
                            })
                    }) {
                        if let Some(state) = entry["object_overlay"]["instance_state"].as_object() {
                            for field in ["local_position", "local_rotation", "local_scale", "parent", "children"] {
                                if let Some(value) = state.get(field) { game_object["transform"][field] = value.clone(); }
                            }
                        }
                    }
                } else if let Some(overlay) = entry["component_overlay"].as_object() {
                    if let Some(game_object) = game_objects.iter_mut().find(|value| {
                        value["components"].as_array().is_some_and(|components| components.iter().any(|component| {
                            component["path_id"].as_i64() == Some(instance_path_id)
                                && component["file_path"].as_str().is_some_and(|path| {
                                    path.replace('\\', "/").eq_ignore_ascii_case(&instance_file.replace('\\', "/"))
                                })
                        }))
                    }) {
                        if let Some(component) = game_object["components"].as_array_mut().and_then(|components| {
                            components.iter_mut().find(|component| {
                                component["path_id"].as_i64() == Some(instance_path_id)
                                    && component["file_path"].as_str().is_some_and(|path| {
                                        path.replace('\\', "/").eq_ignore_ascii_case(&instance_file.replace('\\', "/"))
                                    })
                            })
                        }) {
                            if let Some(updated) = overlay.get("component") { *component = updated.clone(); }
                        }
                    }
                }
            }

            // Added GameObjects are serialized objects too; include them when the graph
            // did not already place them in this scene.
            for added in exported["instance_snapshot"]["added_game_objects"].as_array().into_iter().flatten() {
                if added["resolved"] != true { continue; }
                let Some(value) = added.get("game_object") else { continue };
                let Some(path_id) = value["path_id"].as_i64() else { continue };
                let Some(file_path) = value["file_path"].as_str() else { continue };
                if !game_objects.iter().any(|existing| {
                    existing["path_id"].as_i64() == Some(path_id)
                        && existing["file_path"].as_str().is_some_and(|path| path.eq_ignore_ascii_case(file_path))
                }) {
                    let mut value = value.clone();
                    let transform_reference = value["transform"].clone();
                    value["transform"] = serde_json::json!({
                        "file_path": transform_reference["file_path"],
                        "path_id": transform_reference["path_id"],
                        "local_position": value["local_position"],
                        "local_rotation": value["local_rotation"],
                        "local_scale": value["local_scale"],
                        "parent": value["parent"],
                        "children": value["children"]
                    });
                    value["prefab_instance_path_id"] = serde_json::json!(prefab.path_id);
                    game_objects.push(value);
                }
            }

            // Attach added components to their owning GameObject without duplicating
            // components that were already present in the scene graph.
            for added in exported["instance_snapshot"]["added_components"].as_array().into_iter().flatten() {
                if added["resolved"] != true { continue; }
                let Some(component) = added.get("component") else { continue };
                let owner = &component["owner"];
                let (Some(owner_id), Some(owner_file), Some(component_id), Some(component_file)) = (
                    owner["path_id"].as_i64(), owner["file_path"].as_str(),
                    component["path_id"].as_i64(), component["file_path"].as_str()
                ) else { continue };
                if let Some(game_object) = game_objects.iter_mut().find(|value| {
                    value["path_id"].as_i64() == Some(owner_id)
                        && value["file_path"].as_str().is_some_and(|path| path.eq_ignore_ascii_case(owner_file))
                }) {
                    let components = game_object["components"].as_array_mut();
                    if let Some(components) = components {
                        if !components.iter().any(|value| value["path_id"].as_i64() == Some(component_id)
                            && value["file_path"].as_str().is_some_and(|path| path.eq_ignore_ascii_case(component_file))) {
                            components.push(component.clone());
                        }
                    }
                }
            }
        }

        // Apply nested Prefab overlays and operations only after ownership and
        // source-to-scene mappings have been proven unique. Unresolved references
        // and add/remove operations remain visible in the per-candidate reports.
        let mut nested_prefab_materialization_reports = Vec::new();
        let variant_materialized_level_count = variant_level_count;
        let variant_composed_object_mapping_count = variant_composed_mapping_count;
        let mut nested_prefab_scalar_overlay_count = 0usize;
        for prefab in &mut prefabs {
            let Some(candidates) = prefab["nested_prefab_candidates"].as_array_mut() else { continue };
            for candidate in candidates {
                if candidate["ownership_verified"] != true
                    || candidate["composed_instance_mapping"]["fully_composed"] != true
                    || candidate["instance_export_available"] != true
                {
                    continue;
                }
                let nested_export = candidate["instance_export"].clone();
                let composed_mapping = candidate["composed_instance_mapping"].clone();
                let report = materialize_unity_nested_prefab_overlays(
                    &nested_export, &composed_mapping, &mut game_objects
                );
                nested_prefab_scalar_overlay_count += report["scalar_overlays_applied"].as_u64().unwrap_or_default() as usize;
                candidate["materialization"] = report.clone();
                nested_prefab_materialization_reports.push(serde_json::json!({
                    "prefab_instance": candidate["prefab_instance"],
                    "report": report
                }));
            }
        }

        // GameObject and Transform PPtrs have independent PathID identities.
        // Derive the removed Transform set from the indexed owners before pruning
        // hierarchy edges; comparing Transform references with GameObject IDs can
        // leave dangling m_Children/m_Father links whenever those IDs differ.
        let removed_transform_instances = graph.game_objects.iter()
            .filter(|game_object| {
                removed_instances.contains(&reference_key(&game_object.file_path, game_object.path_id))
            })
            .filter_map(|game_object| game_object.transform.as_ref())
            .map(|transform| reference_key(&transform.file_path, transform.path_id))
            .collect::<BTreeSet<_>>();
        let removed_transform_links = prune_unity_removed_transform_links(
            &mut game_objects, &removed_transform_instances
        );
        // Added GameObjects have already been merged above. Restore a removed
        // parent only when its Transform identity now has exactly one owner.
        let restored_removed_parent_links =
            restore_unity_removed_parent_links(&mut game_objects);

        // Reconnect added GameObjects by their actual Transform PPtrs. GameObject
        // PathIDs are not interchangeable with Transform PathIDs.
        let (added_root_game_objects, unresolved_added_parent_links) =
            reconnect_unity_added_game_object_parent_links(&mut game_objects);

        let nested_prefab_ownership_verified_count = prefabs.iter()
            .flat_map(|prefab| prefab["nested_prefab_candidates"].as_array().into_iter().flatten())
            .filter(|candidate| candidate["ownership_verified"] == true)
            .count();
        let nested_prefab_ownership_unverified_count =
            nested_prefab_candidate_count.saturating_sub(nested_prefab_ownership_verified_count);
        let transform_hierarchy = reconcile_unity_scene_transform_hierarchy(&mut game_objects);

        // Rebuild resource links from the final component copies, after Prefab overrides.
        // Resolve bone owners in a read-only pass before mutating each scene object.
        let skinning_by_game_object = game_objects.iter().map(|game_object| {
            game_object["components"].as_array().into_iter().flatten()
                .filter(|component| component["kind"] == "SkinnedMeshRenderer")
                .map(|component| build_unity_skinned_mesh_bindings(component, &game_objects))
                .collect::<Vec<_>>()
        }).collect::<Vec<_>>();
        for (game_object, skinning) in game_objects.iter_mut().zip(skinning_by_game_object) {
            let components = game_object["components"].as_array().cloned().unwrap_or_default();
            game_object["mesh_links"] = serde_json::Value::Array(components.iter().flat_map(|component| {
                component["references"].as_array().into_iter().flatten()
                    .filter(|edge| edge["property_path"] == "m_Mesh")
                    .map(|edge| serde_json::json!({
                        "component_path_id": component["path_id"],
                        "mesh_file": edge["target_file_path"],
                        "mesh_path_id": edge["target_path_id"],
                        "resolved": edge["target_resolved"]
                    }))
            }).collect());
            game_object["material_slots"] = serde_json::Value::Array(components.iter().filter(|component| {
                component["kind"] == "MeshRenderer" || component["kind"] == "SkinnedMeshRenderer"
            }).flat_map(|component| {
                component["references"].as_array().into_iter().flatten()
                    .filter(|edge| edge["property_path"].as_str().is_some_and(|path| path.contains("m_Materials")) && edge["target_path_id"] != 0)
                    .map(|edge| serde_json::json!({
                        "renderer_path_id": component["path_id"],
                        "slot": edge["property_path"].as_str().unwrap_or("").split("data[").nth(1)
                            .and_then(|value| value.split(']').next()).and_then(|value| value.parse::<usize>().ok()).unwrap_or(0),
                        "material_file": edge["target_file_path"],
                        "material_path_id": edge["target_path_id"],
                        "resolved": edge["target_resolved"]
                    }))
            }).collect());
            game_object["skinning"] = serde_json::Value::Array(skinning);
        }

        let mut roots = graph.scene_roots.iter()
            .filter(|roots| roots.scene_file == *scene_file)
            .map(|roots| serde_json::to_value(roots).unwrap_or(serde_json::Value::Null))
            .collect::<Vec<_>>();
        for root in &mut roots {
            for (field, removed) in [
                ("root_game_objects", &removed_instances),
                ("root_transforms", &removed_transform_instances),
            ] {
                if let Some(values) = root[field].as_array_mut() {
                    values.retain(|reference| {
                        let (Some(file_path), Some(path_id)) = (
                            reference["file_path"].as_str(), reference["path_id"].as_i64()
                        ) else { return true };
                        !removed.contains(&reference_key(file_path, path_id))
                    });
                }
            }
        }
        for root in &added_root_game_objects {
            let mut root_transforms = Vec::new();
            if let (Some(file_path), Some(path_id)) = (
                root["file_path"].as_str(), root["transform_path_id"].as_i64()
            ) {
                root_transforms.push(serde_json::json!({"file_path": file_path, "path_id": path_id}));
            }
            roots.push(serde_json::json!({
                "scene_file": scene_file,
                "root_game_objects": [{"file_path": root["file_path"], "path_id": root["path_id"]}],
                "root_transforms": root_transforms,
                "unresolved_roots": [],
                "synthetic_prefab_root": true,
                "prefab_instance_path_id": root["prefab_instance_path_id"]
            }));
        }
        serde_json::json!({
            "file_path": scene_file,
            "roots": roots,
            "game_objects": game_objects,
            "prefab_instances": prefabs,
            "prefab_instance_merge": {
                "applied_prefab_instances": prefabs.len(),
                "removed_mapped_objects": removed_instances.len(),
                "merged_added_game_objects": prefabs.iter().map(|prefab| prefab["instance_snapshot"]["added_game_objects"].as_array().map_or(0, |values| values.iter().filter(|value| value["resolved"] == true).count())).sum::<usize>(),
                "added_root_game_objects": added_root_game_objects,
                "unresolved_added_parent_links": unresolved_added_parent_links,
                "transform_hierarchy": transform_hierarchy,
            "removed_transform_links": removed_transform_links,
            "restored_removed_parent_links": restored_removed_parent_links,
                "dangling_removed_hierarchy_edges_pruned": true,
                "fully_materialized": false,
                "nested_prefab_candidate_count": nested_prefab_candidate_count,
                "nested_prefab_ownership_verified_count": nested_prefab_ownership_verified_count,
                "nested_prefab_ownership_unverified_count": nested_prefab_ownership_unverified_count,
                "nested_prefab_ownership_verified": nested_prefab_candidate_count > 0
                    && nested_prefab_ownership_verified_count == nested_prefab_candidate_count,
                "nested_prefab_mapping_composed_count": nested_prefab_mapping_composed_count,
                "nested_prefab_mapping_unresolved_count": nested_prefab_mapping_unresolved_count,
                "nested_prefab_mapping_fully_composed_count": nested_prefab_mapping_fully_composed_count,
                "nested_prefab_scalar_overlay_count": nested_prefab_scalar_overlay_count,
                "nested_prefab_reference_override_count": nested_prefab_materialization_reports.iter()
                    .map(|entry| entry["report"]["reference_overrides_applied"].as_u64().unwrap_or_default() as usize).sum::<usize>(),
                "nested_prefab_unresolved_reference_override_count": nested_prefab_materialization_reports.iter()
                    .map(|entry| entry["report"]["unresolved_reference_override_count"].as_u64().unwrap_or_default() as usize).sum::<usize>(),
                "nested_prefab_removed_game_object_count": nested_prefab_materialization_reports.iter()
                    .map(|entry| entry["report"]["removed_game_objects_materialized"].as_u64().unwrap_or_default() as usize).sum::<usize>(),
                "nested_prefab_removed_component_count": nested_prefab_materialization_reports.iter()
                    .map(|entry| entry["report"]["removed_components_materialized"].as_u64().unwrap_or_default() as usize).sum::<usize>(),
                "nested_prefab_added_game_object_count": nested_prefab_materialization_reports.iter()
                    .map(|entry| entry["report"]["added_game_objects_materialized"].as_u64().unwrap_or_default() as usize).sum::<usize>(),
                "nested_prefab_added_component_count": nested_prefab_materialization_reports.iter()
                    .map(|entry| entry["report"]["added_components_materialized"].as_u64().unwrap_or_default() as usize).sum::<usize>(),
                "nested_prefab_unresolved_operation_count": nested_prefab_materialization_reports.iter()
                    .map(|entry| entry["report"]["unresolved_operation_count"].as_u64().unwrap_or_default() as usize).sum::<usize>(),
                "nested_prefab_unmaterialized_add_remove_operation_count": nested_prefab_materialization_reports.iter()
                    .map(|entry| entry["report"]["unmaterialized_add_remove_operation_count"].as_u64().unwrap_or_default() as usize).sum::<usize>(),
                "nested_prefab_materialization_reports": nested_prefab_materialization_reports,
            "variant_materialization_reports": variant_materialization_reports,
            "variant_materialized_level_count": variant_materialized_level_count,
            "variant_composed_object_mapping_count": variant_composed_object_mapping_count,
                "nested_prefab_scalar_overlays_materialized": nested_prefab_materialization_reports.iter().all(|entry| entry["report"]["scalar_overlays_materialized"] == true)
                    && !nested_prefab_materialization_reports.is_empty(),
                "nested_prefabs_materialized": false,
                "remaining_work": ["finalize hierarchy conflict semantics for nested and variant add/remove operations", "validate variant and nested-Prefab reconstruction against real Unity exports", "complete Unity runtime component semantics"]
            }
        })
    }).collect::<Vec<_>>();

    let unassigned_game_objects = graph.game_objects.iter()
        .filter(|game_object| game_object.scene_file.is_none())
        .map(|game_object| serde_json::json!({
            "file_path": game_object.file_path,
            "path_id": game_object.path_id,
            "name": game_object.name,
            "reason": "object is not assigned to a levelN scene file by current SerializedFile metadata"
        }))
        .collect::<Vec<_>>();
    serde_json::json!({
        "format": "reconstruction-unity-scenes-v1",
        "scenes": scenes,
        "game_object_count": graph.game_objects.len(),
        "scene_game_object_count": graph.game_objects.iter().filter(|value| value.scene_file.is_some()).count(),
        "unassigned_game_objects": unassigned_game_objects,
        "hierarchy_warnings": graph.hierarchy_warnings,
        "asset_graph_warnings": graph.warnings.iter().take(10_000).collect::<Vec<_>>()
    })
}

fn remap_unity_texture_channels(rgba: &mut [u8], semantic: &str, texture_format: i64) {
    match semantic {
        // Unity Standard metallic-gloss maps store metallic in R and smoothness in A;
        // glTF expects metallic in B and roughness in G.
        "metallic_roughness" => {
            for pixel in rgba.chunks_exact_mut(4) {
                let metallic = pixel[0];
                let smoothness = pixel[3];
                pixel[0] = 255;
                pixel[1] = 255 - smoothness;
                pixel[2] = metallic;
                pixel[3] = 255;
            }
        }
        // Unity BC5 normal maps store tangent-space X/Y only. Reconstruct positive Z
        // before exposing the image as a glTF RGB normal texture.
        "normal" if texture_format == 27 => {
            for pixel in rgba.chunks_exact_mut(4) {
                let x = f32::from(pixel[0]) / 127.5 - 1.0;
                let y = f32::from(pixel[1]) / 127.5 - 1.0;
                let z = (1.0 - x * x - y * y).max(0.0).sqrt();
                let length = (x * x + y * y + z * z).sqrt().max(f32::EPSILON);
                let (x, y, z) = (x / length, y / length, z / length);
                pixel[0] = ((x * 0.5 + 0.5) * 255.0).round() as u8;
                pixel[1] = ((y * 0.5 + 0.5) * 255.0).round() as u8;
                pixel[2] = ((z * 0.5 + 0.5) * 255.0).round() as u8;
                pixel[3] = 255;
            }
        }
        _ => {}
    }
}

/// Decode one referenced Unity Texture2D external stream and write a standards-compliant
/// PNG suitable for embedding as a glTF image URI. Inline texture data remains unsupported.
fn export_unity_texture_png(
    resource: &UnityResourceNode,
    root: &Path,
    output: &Path,
    semantic: &str,
    remaining_budget: u64,
) -> Result<(String, u64), Box<dyn std::error::Error>> {
    if resource.kind != reconstruction_analysis::UnityResourceKind::Texture2D {
        return Err("resource is not a Texture2D".into());
    }
    let integer = |name: &str| resource.properties.iter()
        .find(|property| property.property_path == name)
        .and_then(|property| match &property.value {
            reconstruction_formats::UnityScalarValue::Signed(value) => Some(*value),
            reconstruction_formats::UnityScalarValue::Unsigned(value) => i64::try_from(*value).ok(),
            _ => None,
        });
    let width = u32::try_from(integer("m_Width").ok_or("texture width is missing")?)?;
    let height = u32::try_from(integer("m_Height").ok_or("texture height is missing")?)?;
    let format = integer("m_TextureFormat").ok_or("texture format is missing")?;
    let (stream_path, offset, size) = unity_external_stream_metadata(resource);
    let stream_path = stream_path.ok_or("texture stream path is missing (inline texture payloads are not supported)")?;
    if stream_path.is_empty() {
        return Err("texture payload is inline; inline image decoding is not implemented".into());
    }
    let (offset, size) = (offset.ok_or("texture stream offset is missing")?, size.ok_or("texture stream size is missing")?);
    if size == 0 || size > 512 * 1024 * 1024 {
        return Err("texture stream is empty or exceeds the 512 MiB per-texture limit".into());
    }
    if size > remaining_budget {
        return Err("referenced textures exceed the aggregate 2 GiB export limit".into());
    }
    let relative = Path::new(&stream_path);
    if relative.is_absolute() || stream_path.contains(':')
        || relative.components().any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err("texture stream path is not a safe relative path".into());
    }
    let asset_parent = Path::new(&resource.file_path).parent().unwrap_or(Path::new(""));
    let candidates = [root.join(relative), root.join(asset_parent).join(relative)];
    let mut source_path = None;
    for candidate in candidates {
        let Ok(canonical) = fs::canonicalize(&candidate) else { continue };
        if canonical.starts_with(root) && canonical.is_file() {
            source_path = Some(canonical);
            break;
        }
    }
    let source_path = source_path.ok_or("texture stream was not found inside the game directory")?;
    let mut source = fs::File::open(source_path)?;
    let end = offset.checked_add(size).ok_or("texture stream range overflow")?;
    if end > source.metadata()?.len() {
        return Err("texture stream range exceeds source file".into());
    }
    source.seek(SeekFrom::Start(offset))?;
    let mut encoded = Vec::with_capacity(usize::try_from(size)?);
    source.take(size).read_to_end(&mut encoded)?;
    if encoded.len() as u64 != size {
        return Err("texture stream ended before its declared size".into());
    }
    let mut rgba = reconstruction_formats::decode_unity_texture_rgba8(&encoded, width, height, format)?;
    remap_unity_texture_channels(&mut rgba, semantic, format);
    let texture_dir = output.join("textures");
    fs::create_dir_all(&texture_dir)?;
    let mut path_hash = 0xCBF2_9CE4_8422_2325_u64;
    for byte in resource.file_path.bytes() {
        path_hash ^= u64::from(byte);
        path_hash = path_hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    let filename = format!("texture-{path_hash:016x}-{}-{semantic}-{width}x{height}.png", resource.path_id);
    write_png(&texture_dir.join(&filename), width, height, &rgba)?;
    Ok((format!("textures/{filename}"), size))
}

fn write_png(path: &Path, width: u32, height: u32, rgba: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    if width == 0 || height == 0 || width > 16_384 || height > 16_384 {
        return Err("PNG dimensions are invalid or exceed 16384 pixels".into());
    }
    let row_bytes = usize::try_from(u64::from(width).checked_mul(4).ok_or("PNG row size overflow")?)?;
    let expected = row_bytes.checked_mul(usize::try_from(height)?).ok_or("PNG pixel size overflow")?;
    if rgba.len() != expected || u64::from(width) * u64::from(height) > 64 * 1024 * 1024 {
        return Err("RGBA data does not match safe PNG dimensions".into());
    }
    let raw_len = expected.checked_add(usize::try_from(height)?).ok_or("PNG scanline size overflow")?;
    let mut raw = Vec::with_capacity(raw_len);
    for row in rgba.chunks_exact(row_bytes) {
        raw.push(0); // PNG filter type None.
        raw.extend_from_slice(row);
    }
    let mut zlib = Vec::with_capacity(raw.len() + raw.len() / 65_535 * 5 + 16);
    zlib.extend_from_slice(&[0x78, 0x01]); // zlib, fastest/no-compression profile.
    let mut cursor = 0;
    while cursor < raw.len() {
        let count = (raw.len() - cursor).min(65_535);
        let final_block = cursor + count == raw.len();
        zlib.push(if final_block { 1 } else { 0 });
        let length = u16::try_from(count)?;
        zlib.extend_from_slice(&length.to_le_bytes());
        zlib.extend_from_slice(&(!length).to_le_bytes());
        zlib.extend_from_slice(&raw[cursor..cursor + count]);
        cursor += count;
    }
    let mut a = 1_u32;
    let mut b = 0_u32;
    for byte in &raw {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    zlib.extend_from_slice(&((b << 16) | a).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA.
    append_png_chunk(&mut png, *b"IHDR", &ihdr)?;
    append_png_chunk(&mut png, *b"IDAT", &zlib)?;
    append_png_chunk(&mut png, *b"IEND", &[])?;
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(&png)?;
    file.flush()?;
    Ok(())
}

fn append_png_chunk(output: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    output.extend_from_slice(&u32::try_from(data.len())?.to_be_bytes());
    output.extend_from_slice(&kind);
    output.extend_from_slice(data);
    let mut crc = 0xFFFF_FFFF_u32;
    for byte in kind.iter().chain(data) {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    output.extend_from_slice(&(!crc).to_be_bytes());
    Ok(())
}

fn write_pcm_wav(
    path: &Path,
    pcm: &[u8],
    channels: u32,
    sample_rate: u32,
    bits_per_sample: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    if channels == 0 || channels > 32 || sample_rate == 0 || sample_rate > 768_000
        || !matches!(bits_per_sample, 8 | 16 | 24 | 32)
    {
        return Err("PCM channel count, sample rate, or bit depth is unsupported".into());
    }
    let bytes_per_sample = u32::from(bits_per_sample / 8);
    let block_align = channels.checked_mul(bytes_per_sample).ok_or("WAV block alignment overflow")?;
    if pcm.len() as u64 > u64::from(u32::MAX) - 36 {
        return Err("PCM data exceeds the RIFF/WAV 32-bit size limit".into());
    }
    if pcm.len() % usize::try_from(block_align)? != 0 {
        return Err("PCM data length is not aligned to a complete sample frame".into());
    }
    let byte_rate = sample_rate.checked_mul(block_align).ok_or("WAV byte rate overflow")?;
    let data_size = u32::try_from(pcm.len())?;
    let riff_size = 36_u32.checked_add(data_size).ok_or("WAV RIFF size overflow")?;
    let mut header = Vec::with_capacity(44);
    header.extend_from_slice(b"RIFF");
    header.extend_from_slice(&riff_size.to_le_bytes());
    header.extend_from_slice(b"WAVEfmt ");
    header.extend_from_slice(&16_u32.to_le_bytes());
    header.extend_from_slice(&1_u16.to_le_bytes());
    header.extend_from_slice(&u16::try_from(channels)?.to_le_bytes());
    header.extend_from_slice(&sample_rate.to_le_bytes());
    header.extend_from_slice(&byte_rate.to_le_bytes());
    header.extend_from_slice(&u16::try_from(block_align)?.to_le_bytes());
    header.extend_from_slice(&bits_per_sample.to_le_bytes());
    header.extend_from_slice(b"data");
    header.extend_from_slice(&data_size.to_le_bytes());
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(&header)?;
    file.write_all(pcm)?;
    file.flush()?;
    Ok(())
}

fn write_tga(path: &Path, width: u32, height: u32, rgba: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let expected = usize::try_from(u64::from(width) * u64::from(height) * 4)?;
    if rgba.len() != expected {
        return Err("RGBA buffer length does not match texture dimensions".into());
    }
    let width16 = u16::try_from(width)?;
    let height16 = u16::try_from(height)?;
    let mut header = [0_u8; 18];
    header[2] = 2;
    header[12..14].copy_from_slice(&width16.to_le_bytes());
    header[14..16].copy_from_slice(&height16.to_le_bytes());
    header[16] = 32;
    header[17] = 0x28;
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(&header)?;
    let mut bgra = Vec::with_capacity(rgba.len());
    for pixel in rgba.chunks_exact(4) {
        bgra.extend_from_slice(&[pixel[2], pixel[1], pixel[0], pixel[3]]);
    }
    file.write_all(&bgra)?;
    file.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn optional_segment_candidate_selection_uses_nonzero_package_chunk_indices() {
        let chunks = vec![
            reconstruction_formats::IoStoreChunkId { id: 0xAA, index: 0, chunk_type: 1 },
            reconstruction_formats::IoStoreChunkId { id: 0xAA, index: 1, chunk_type: 1 },
            reconstruction_formats::IoStoreChunkId { id: 0xAA, index: 2, chunk_type: 1 },
            reconstruction_formats::IoStoreChunkId { id: 0xAA, index: 1, chunk_type: 2 },
            reconstruction_formats::IoStoreChunkId { id: 0xBB, index: 1, chunk_type: 1 },
        ];
        assert_eq!(
            optional_segment_chunk_candidates(&chunks, 0xAA),
            vec![(1, 1), (2, 2)]
        );
        assert!(optional_segment_chunk_candidates(&chunks, 0xCC).is_empty());
    }

    #[test]
    fn parses_related_iostore_container_arguments() {
        let cli = Cli::try_parse_from([
            "reconstruction-cli",
            "analyze-unreal-io-store",
            "--path", "main.utoc",
            "--related-container", "base.utoc",
            "--related-container", "patch.utoc",
            "--output", "analysis",
        ]).unwrap();
        match cli.cmd {
            Command::AnalyzeUnrealIoStore { path, related_containers, output } => {
                assert_eq!(path, PathBuf::from("main.utoc"));
                assert_eq!(related_containers, vec![PathBuf::from("base.utoc"), PathBuf::from("patch.utoc")]);
                assert_eq!(output, PathBuf::from("analysis"));
            }
            _ => panic!("CLI parsed the wrong subcommand"),
        }
    }

    #[test]
    fn parses_verse_cell_export_cli_arguments() {
        let cli = Cli::try_parse_from([
            "reconstruction-cli",
            "extract-unreal-zen-cell-export",
            "--path", "package.zen",
            "--container-header-version", "5",
            "--export-index", "7",
            "--output", "cell.bin",
        ]).unwrap();
        match cli.cmd {
            Command::ExtractUnrealZenCellExport {
                path, container_header_version, export_index, output,
            } => {
                assert_eq!(path, PathBuf::from("package.zen"));
                assert_eq!(container_header_version, 5);
                assert_eq!(export_index, 7);
                assert_eq!(output, PathBuf::from("cell.bin"));
            }
            _ => panic!("CLI parsed the wrong subcommand"),
        }
    }



    #[test]
    fn resolves_scene_bones_in_m_bones_order_and_preserves_parent_links() {
        let component = serde_json::json!({
            "kind":"SkinnedMeshRenderer",
            "references":[
                {"property_path":"m_Bones.Array.data[0]","target_file_path":"level0","target_path_id":10,"target_resolved":true},
                {"property_path":"m_Bones.Array.data[1]","target_file_path":"level0","target_path_id":20,"target_resolved":true}
            ]
        });
        let game_objects = vec![
            serde_json::json!({
                "name":"Root","transform":{
                    "file_path":"level0","path_id":10,"parent":null,
                    "local_position":[0.0,0.0,0.0],"local_rotation":[0.0,0.0,0.0,1.0],"local_scale":[1.0,1.0,1.0]
                }
            }),
            serde_json::json!({
                "name":"Spine","transform":{
                    "file_path":"level0","path_id":20,
                    "parent":{"file_path":"level0","path_id":10},
                    "local_position":[0.0,1.0,0.0],"local_rotation":[0.0,0.0,0.0,1.0],"local_scale":[1.0,1.0,1.0]
                }
            })
        ];
        let bind_poses = [[1.0,0.0,0.0,0.0,0.0,1.0,0.0,0.0,0.0,0.0,1.0,0.0,0.0,0.0,0.0,1.0];2];
        let skin = build_unity_gltf_skin_for_renderer(&component, &game_objects, &bind_poses).unwrap();
        assert_eq!(skin.joints.len(), 2);
        assert_eq!(skin.joints[0].name, "Root");
        assert_eq!(skin.joints[1].name, "Spine");
        assert_eq!(skin.joints[1].parent, Some(0));
        assert_eq!(skin.inverse_bind_matrices, bind_poses);
    }

    #[test]
    fn preserves_multiple_intermediate_transforms_and_branch_hierarchy() {
        let component = serde_json::json!({
            "kind":"SkinnedMeshRenderer",
            "references":[
                {"property_path":"m_Bones.Array.data[0]","target_file_path":"level0","target_path_id":10,"target_resolved":true},
                {"property_path":"m_Bones.Array.data[1]","target_file_path":"level0","target_path_id":20,"target_resolved":true},
                {"property_path":"m_Bones.Array.data[2]","target_file_path":"level0","target_path_id":30,"target_resolved":true}
            ]
        });
        let tr = |id, parent, x| serde_json::json!({
            "file_path":"level0","path_id":id,"parent":parent,
            "local_position":[x,0.0,0.0],"local_rotation":[0.0,0.0,0.0,1.0],"local_scale":[1.0,1.0,1.0]
        });
        let objects = vec![
            serde_json::json!({"name":"Root","transform":tr(10, serde_json::Value::Null, 0.0)}),
            serde_json::json!({"name":"SpacerA","transform":tr(11, serde_json::json!({"file_path":"level0","path_id":10}), 1.0)}),
            serde_json::json!({"name":"SpacerB","transform":tr(12, serde_json::json!({"file_path":"level0","path_id":11}), 2.0)}),
            serde_json::json!({"name":"Left","transform":tr(20, serde_json::json!({"file_path":"level0","path_id":12}), 3.0)}),
            serde_json::json!({"name":"SpacerC","transform":tr(13, serde_json::json!({"file_path":"level0","path_id":10}), 4.0)}),
            serde_json::json!({"name":"Right","transform":tr(30, serde_json::json!({"file_path":"level0","path_id":13}), 5.0)})
        ];
        let bind_poses = [[1.0,0.0,0.0,0.0,0.0,1.0,0.0,0.0,0.0,0.0,1.0,0.0,0.0,0.0,0.0,1.0];3];
        let skin = build_unity_gltf_skin_for_renderer(&component, &objects, &bind_poses).unwrap();
        assert_eq!(skin.joints[0].intermediates.len(), 0);
        assert_eq!(skin.joints[1].parent, Some(0));
        assert_eq!(skin.joints[1].intermediates.iter().map(|node| node.name.as_str()).collect::<Vec<_>>(), vec!["SpacerA","SpacerB"]);
        assert_eq!(skin.joints[2].parent, Some(0));
        assert_eq!(skin.joints[2].intermediates.iter().map(|node| node.name.as_str()).collect::<Vec<_>>(), vec!["SpacerC"]);
    }

    #[test]
    fn rejects_cycles_in_intermediate_transform_ancestry() {
        let component = serde_json::json!({
            "kind":"SkinnedMeshRenderer",
            "references":[
                {"property_path":"m_Bones.Array.data[0]","target_file_path":"level0","target_path_id":10,"target_resolved":true},
                {"property_path":"m_Bones.Array.data[1]","target_file_path":"level0","target_path_id":20,"target_resolved":true}
            ]
        });
        let objects = vec![
            serde_json::json!({"name":"Root","transform":{
                "file_path":"level0","path_id":10,"parent":null,
                "local_position":[0.0,0.0,0.0],"local_rotation":[0.0,0.0,0.0,1.0],"local_scale":[1.0,1.0,1.0]
            }}),
            serde_json::json!({"name":"Spacer","transform":{
                "file_path":"level0","path_id":11,"parent":{"file_path":"level0","path_id":12},
                "local_position":[0.0,0.0,0.0],"local_rotation":[0.0,0.0,0.0,1.0],"local_scale":[1.0,1.0,1.0]
            }}),
            serde_json::json!({"name":"Loop","transform":{
                "file_path":"level0","path_id":12,"parent":{"file_path":"level0","path_id":11},
                "local_position":[0.0,0.0,0.0],"local_rotation":[0.0,0.0,0.0,1.0],"local_scale":[1.0,1.0,1.0]
            }}),
            serde_json::json!({"name":"Child","transform":{
                "file_path":"level0","path_id":20,"parent":{"file_path":"level0","path_id":11},
                "local_position":[0.0,0.0,0.0],"local_rotation":[0.0,0.0,0.0,1.0],"local_scale":[1.0,1.0,1.0]
            }})
        ];
        let bind_poses = [[1.0,0.0,0.0,0.0,0.0,1.0,0.0,0.0,0.0,0.0,1.0,0.0,0.0,0.0,0.0,1.0];2];
        assert!(build_unity_gltf_skin_for_renderer(&component, &objects, &bind_poses).unwrap_err().contains("cycle"));
    }

    #[test]
    fn resolves_shared_mesh_renderers_against_independent_rigs() {
        let objects = vec![
            serde_json::json!({"name":"RigA","transform":{
                "file_path":"scene-a","path_id":10,"parent":null,
                "local_position":[0.0,0.0,0.0],"local_rotation":[0.0,0.0,0.0,1.0],"local_scale":[1.0,1.0,1.0]
            }}),
            serde_json::json!({"name":"RigB","transform":{
                "file_path":"scene-b","path_id":20,"parent":null,
                "local_position":[0.0,2.0,0.0],"local_rotation":[0.0,0.0,0.0,1.0],"local_scale":[1.0,1.0,1.0]
            }})
        ];
        let renderer_a = serde_json::json!({"kind":"SkinnedMeshRenderer","path_id":100,"references":[
            {"property_path":"m_Bones.Array.data[0]","target_file_path":"scene-a","target_path_id":10,"target_resolved":true}
        ]});
        let renderer_b = serde_json::json!({"kind":"SkinnedMeshRenderer","path_id":200,"references":[            {"property_path":"m_Bones.Array.data[0]","target_file_path":"scene-b","target_path_id":20,"target_resolved":true}
        ]});
        let bind_poses = [[1.0,0.0,0.0,0.0,0.0,1.0,0.0,0.0,0.0,0.0,1.0,0.0,0.0,0.0,0.0,1.0]];
        let skin_a = build_unity_gltf_skin_for_renderer(&renderer_a, &objects, &bind_poses).unwrap();
        let skin_b = build_unity_gltf_skin_for_renderer(&renderer_b, &objects, &bind_poses).unwrap();        assert_eq!(skin_a.joints[0].name, "RigA");
        assert_eq!(skin_b.joints[0].name, "RigB");
        assert_ne!(skin_a.joints[0].translation, skin_b.joints[0].translation);
    }
    #[test]
    fn refuses_unresolved_bones_and_parents_missing_from_the_skin() {
        let component = serde_json::json!({
            "kind":"SkinnedMeshRenderer",
            "references":[
                {"property_path":"m_Bones.Array.data[0]","target_file_path":"level0","target_path_id":10,"target_resolved":true},
                {"property_path":"m_Bones.Array.data[1]","target_file_path":"level0","target_path_id":20,"target_resolved":false}
            ]
        });
        let game_objects = vec![
            serde_json::json!({"name":"Root","transform":{
                "file_path":"level0","path_id":10,"parent":null,
                "local_position":[0.0,0.0,0.0],"local_rotation":[0.0,0.0,0.0,1.0],"local_scale":[1.0,1.0,1.0]
            }})
        ];
        let bind_poses = [[1.0,0.0,0.0,0.0,0.0,1.0,0.0,0.0,0.0,0.0,1.0,0.0,0.0,0.0,0.0,1.0];2];
        assert!(build_unity_gltf_skin_for_renderer(&component, &game_objects, &bind_poses).unwrap_err().contains("unresolved"));
    }

    #[test]
    fn exports_skinned_mesh_bone_references_without_guessing_owners() {        let component = serde_json::json!({
            "file_path":"level0","path_id":50,"kind":"SkinnedMeshRenderer",
            "references":[
                {"property_path":"m_RootBone","target_file_path":"level0","target_path_id":20,"target_resolved":true},
                {"property_path":"m_Bones.Array.data[0]","target_file_path":"level0","target_path_id":20,"target_resolved":true},
                {"property_path":"m_Bones.Array.data[1]","target_file_path":"level0","target_path_id":99,"target_resolved":false},
                {"property_path":"m_Mesh","target_file_path":"sharedassets0.assets","target_path_id":90,"target_resolved":true}
            ]
        });
        let game_objects = vec![serde_json::json!({
            "file_path":"level0","path_id":2,"name":"RootBone",
            "transform":{"file_path":"level0","path_id":20}
        })];
        let output = build_unity_skinned_mesh_bindings(&component, &game_objects);
        assert_eq!(output["root_bone"]["game_object"]["path_id"], 2);
        assert_eq!(output["bones"][0]["index"], 0);
        assert_eq!(output["bones"][0]["game_object_resolution"], "unique");
        assert_eq!(output["bones"][1]["resolved"], false);
        assert_eq!(output["bones"][1]["game_object_resolution"], "unresolved");
        assert_eq!(output["mesh"]["path_id"], 90);
    }

    #[test]
    fn verifies_nested_prefab_ownership_only_through_the_source_root_hierarchy() {
        use reconstruction_analysis::UnityPrefabInstanceNode as Prefab;
        use reconstruction_analysis::UnityAssetObjectReference as Ref;
        use reconstruction_analysis::UnityGameObjectHierarchyNode as GameObject;

        let outer = Prefab {
            file_path: "level0".into(), path_id: 100,
            source_prefab: Some(Ref { file_path: "assets/character.prefab".into(), path_id: 1 }),
            transform_parent: None, modifications: Vec::new(), added_components: Vec::new(),
            added_game_objects: Vec::new(), removed_components: Vec::new(),
            removed_game_objects: Vec::new(), unresolved_references: Vec::new(),
        };
        let nested = Prefab {
            file_path: "assets/character.prefab".into(), path_id: 200,
            source_prefab: Some(Ref { file_path: "assets/weapon.prefab".into(), path_id: 2 }),
            transform_parent: Some(Ref { file_path: "assets/character.prefab".into(), path_id: 30 }),
            modifications: Vec::new(), added_components: Vec::new(), added_game_objects: Vec::new(),
            removed_components: Vec::new(), removed_game_objects: Vec::new(),
            unresolved_references: Vec::new(),
        };
        let unrelated = Prefab {
            file_path: "assets/environment.prefab".into(), path_id: 300,
            source_prefab: None, transform_parent: None, modifications: Vec::new(),
            added_components: Vec::new(), added_game_objects: Vec::new(),
            removed_components: Vec::new(), removed_game_objects: Vec::new(),
            unresolved_references: Vec::new(),
        };
        let root = GameObject {
            file_path: "assets/character.prefab".into(), path_id: 1,
            transform: Some(Ref { file_path: "assets/character.prefab".into(), path_id: 10 }),
            components: Vec::new(), parent: None, children: Vec::new(),
            name: Some("Character".into()), layer: None, tag: None, active: None,
            scene_file: None, local_position: None, local_rotation: None, local_scale: None,
        };
        let socket = GameObject {
            file_path: "assets/character.prefab".into(), path_id: 3,
            transform: Some(Ref { file_path: "assets/character.prefab".into(), path_id: 30 }),
            components: Vec::new(),
            parent: Some(Ref { file_path: "assets/character.prefab".into(), path_id: 1 }),
            children: Vec::new(), name: Some("WeaponSocket".into()),
            layer: None, tag: None, active: None, scene_file: None,
            local_position: None, local_rotation: None, local_scale: None,
        };

        let candidates = build_unity_nested_prefab_candidates(
            &outer, &[outer.clone(), nested.clone(), unrelated], &[root.clone(), socket.clone()]
        );
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0]["prefab_instance"]["path_id"], 200);
        assert_eq!(candidates[0]["relationship"], "nested_under_source_prefab_hierarchy");
        assert_eq!(candidates[0]["ownership_verified"], true);
        assert_eq!(candidates[0]["ownership_path"].as_array().unwrap().len(), 2);
        assert_eq!(candidates[0]["ownership_path"][0]["path_id"], 1);
        assert_eq!(candidates[0]["ownership_path"][1]["path_id"], 3);
        assert_eq!(candidates[0]["materialized"], false);

        let mut missing_parent = nested.clone();
        missing_parent.transform_parent = None;
        let unverified = build_unity_nested_prefab_candidates(
            &outer, &[missing_parent], &[root.clone(), socket.clone()]
        );
        assert_eq!(unverified[0]["ownership_verified"], false);
        assert_eq!(unverified[0]["relationship"], "same_source_asset_file_candidate");

        // A shared Transform must never be attributed to whichever GameObject
        // happened to be encountered first.
        let mut duplicate_socket = socket.clone();
        duplicate_socket.path_id = 4;
        duplicate_socket.name = Some("DuplicateOwner".into());
        let ambiguous = build_unity_nested_prefab_candidates(
            &outer, &[nested], &[root, socket, duplicate_socket]
        );
        assert_eq!(ambiguous[0]["ownership_verified"], false);
        assert!(ambiguous[0]["ownership_path"].as_array().unwrap().is_empty());
    }

    #[test]
    fn analyzes_prefab_variant_inheritance_and_detects_cycles_and_ambiguity() {
        use reconstruction_analysis::UnityPrefabInstanceNode as Prefab;
        use reconstruction_analysis::UnityAssetObjectReference as Ref;
        use reconstruction_analysis::UnityPrefabModification as Modification;

        let variant = |file: &str, id: i64, base: &str, base_id: i64| Prefab {
            file_path:file.into(),path_id:id,
            source_prefab:Some(Ref{file_path:base.into(),path_id:base_id}),
            transform_parent:None,
            modifications:vec![Modification {
                target:Some(Ref{file_path:base.into(),path_id:base_id + 10}),
                property_path:Some("m_Name".into()),value:None,object_reference:None
            }],
            added_components:Vec::new(),added_game_objects:Vec::new(),
            removed_components:Vec::new(),removed_game_objects:Vec::new(),
            unresolved_references:Vec::new()
        };
        let scene_instance = Prefab {
            file_path:"level0".into(),path_id:1,
            source_prefab:Some(Ref{file_path:"Assets/Derived.prefab".into(),path_id:100}),
            transform_parent:None,modifications:Vec::new(),added_components:Vec::new(),
            added_game_objects:Vec::new(),removed_components:Vec::new(),
            removed_game_objects:Vec::new(),unresolved_references:Vec::new()
        };
        let derived = variant("Assets/Derived.prefab",200,"Assets/Middle.prefab",300);
        let middle = variant("Assets/Middle.prefab",300,"Assets/Base.prefab",400);
        let chain = analyze_unity_prefab_variant_inheritance(
            &scene_instance,&[derived.clone(),middle.clone()]
        );
        assert_eq!(chain["is_variant"],true);
        assert_eq!(chain["inheritance_depth"],2);
        assert_eq!(chain["chain"][0]["variant_asset"]["file_path"],"Assets/Middle.prefab");
        assert_eq!(chain["chain"][1]["variant_asset"]["file_path"],"Assets/Derived.prefab");
        assert_eq!(chain["overrides_materialized"],false);

        let cyclic_derived = variant("Assets/Derived.prefab",200,"Assets/Middle.prefab",300);
        let cyclic_middle = variant("Assets/Middle.prefab",300,"Assets/Derived.prefab",200);
        let cyclic = analyze_unity_prefab_variant_inheritance(
            &scene_instance,&[cyclic_derived,cyclic_middle]
        );
        assert_eq!(cyclic["is_variant"],true);
        assert_eq!(cyclic["inheritance_chain_resolved"],false);
        assert!(cyclic["unresolved"][0]["reason"].as_str().unwrap().contains("cycle"));

        let ambiguous = analyze_unity_prefab_variant_inheritance(
            &scene_instance,&[
                derived.clone(),
                variant("Assets/Derived.prefab",201,"Assets/Base.prefab",400)
            ]
        );
        assert_eq!(ambiguous["is_variant"],false);
        assert_eq!(ambiguous["inheritance_chain_resolved"],false);
        assert!(ambiguous["unresolved"][0]["reason"].as_str().unwrap().contains("ambiguous"));
    }

    #[test]
    fn applies_variant_overrides_in_base_to_derived_precedence() {
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":900,
            "name":"Original","layer":0,"tag":"Untagged","active":true,
            "components":[],
            "transform":{"file_path":"level0","path_id":901,"local_position":[0.0,0.0,0.0],
                "local_scale":[1.0,1.0,1.0],"local_rotation":[0.0,0.0,0.0,1.0],
                "parent":null,"children":[]}
        })];
        let make_export = |asset: &str, instance_id: i64, source_id: i64, value: &str| {
            serde_json::json!({
                "instance_snapshot":{
                    "objects":[{
                        "source_object":{"file_path":asset,"path_id":source_id},
                        "instance_object":{"file_path":asset,"path_id":instance_id},
                        "class_id":1,
                        "object_overlay":{"applied_properties":[{
                            "property_path":"m_Name","value":{"String":value}
                        }]}
                    }]
                }
            })
        };
        let make_mapping = |asset: &str, instance_id: i64| serde_json::json!({
            "mappings":[{
                "intermediate_instance_object":{"file_path":asset,"path_id":instance_id},
                "instance_object":{"file_path":"level0","path_id":900}
            }]
        });

        let base_report = materialize_unity_nested_prefab_overlays(
            &make_export("Assets/Middle.prefab",70,7,"Base override"),
            &make_mapping("Assets/Middle.prefab",70),
            &mut scene
        );
        assert_eq!(base_report["object_and_transform_overlays_applied"],1);
        assert_eq!(scene[0]["name"],"Base override");

        let derived_report = materialize_unity_nested_prefab_overlays(
            &make_export("Assets/Derived.prefab",700,70,"Derived override"),
            &make_mapping("Assets/Derived.prefab",700),
            &mut scene
        );
        assert_eq!(derived_report["object_and_transform_overlays_applied"],1);
        assert_eq!(scene[0]["name"],"Derived override");
    }

    #[test]
    fn derived_variant_hierarchy_override_replaces_base_parent_and_rebuilds_child_edges() {
        let mut scene = vec![
            serde_json::json!({
                "file_path":"level0","path_id":900,"name":"Child","components":[],
                "transform":{"file_path":"level0","path_id":901,"parent":null,"children":[]}
            }),
            serde_json::json!({
                "file_path":"level0","path_id":910,"name":"BaseParent","components":[],
                "transform":{"file_path":"level0","path_id":911,"parent":null,"children":[]}
            }),
            serde_json::json!({
                "file_path":"level0","path_id":920,"name":"DerivedParent","components":[],
                "transform":{"file_path":"level0","path_id":921,"parent":null,"children":[]}
            })
        ];
        let make_export = |asset: &str, child_id: i64, parent_id: i64, parent_source_id: i64| {
            serde_json::json!({
                "instance_snapshot":{
                    "objects":[
                        {
                            "source_object":{"file_path":asset,"path_id":7},
                            "instance_object":{"file_path":asset,"path_id":child_id},
                            "class_id":4,
                            "object_overlay":{"applied_properties":[{
                                "property_path":"m_Father",
                                "object_reference":{"file_path":asset,"path_id":parent_source_id}
                            }]}
                        },
                        {
                            "source_object":{"file_path":asset,"path_id":parent_source_id},
                            "instance_object":{"file_path":asset,"path_id":parent_id},
                            "class_id":4,
                            "object_overlay":{"applied_properties":[]}
                        }
                    ]
                }
            })
        };
        let make_mapping = |asset: &str, child_id: i64, parent_id: i64, parent_scene_transform: i64| {
            serde_json::json!({
                "mappings":[
                    {
                        "intermediate_instance_object":{"file_path":asset,"path_id":child_id},
                        "instance_object":{"file_path":"level0","path_id":901}
                    },
                    {
                        "intermediate_instance_object":{"file_path":asset,"path_id":parent_id},
                        "instance_object":{"file_path":"level0","path_id":parent_scene_transform}
                    }
                ]
            })
        };

        let base_report = materialize_unity_nested_prefab_overlays(
            &make_export("Assets/Base.prefab",70,80,8),
            &make_mapping("Assets/Base.prefab",70,80,911),
            &mut scene
        );
        assert_eq!(base_report["reference_overrides_materialized"],true);
        assert_eq!(scene[0]["transform"]["parent"]["path_id"],911);

        let derived_report = materialize_unity_nested_prefab_overlays(
            &make_export("Assets/Derived.prefab",700,800,80),
            &make_mapping("Assets/Derived.prefab",700,800,921),
            &mut scene
        );
        assert_eq!(derived_report["reference_overrides_materialized"],true);
        assert_eq!(scene[0]["transform"]["parent"]["path_id"],921);

        let hierarchy = reconcile_unity_scene_transform_hierarchy(&mut scene);
        assert_eq!(scene[0]["transform"]["parent"]["path_id"],921);
        assert_eq!(scene[1]["transform"]["children"].as_array().unwrap().len(),0);
        assert_eq!(scene[2]["transform"]["children"][0]["path_id"],901);
        assert_eq!(hierarchy["cyclic_transform_count"],0);
    }

    #[test]
    fn composes_variant_level_mappings_through_derived_variants_into_scene() {
        use reconstruction_analysis::{
            UnityAssetObjectReference as Ref,
            UnityPrefabInstanceNode as Prefab,
            UnityPrefabObjectMapping as Mapping,
        };

        let prefab = |file: &str, id: i64, source: &str, source_id: i64| Prefab {
            file_path:file.into(),path_id:id,
            source_prefab:Some(Ref{file_path:source.into(),path_id:source_id}),
            transform_parent:None,modifications:Vec::new(),added_components:Vec::new(),
            added_game_objects:Vec::new(),removed_components:Vec::new(),
            removed_game_objects:Vec::new(),unresolved_references:Vec::new()
        };
        let scene = prefab("level0",1,"Assets/Derived.prefab",100);
        let middle_root = prefab("Assets/Middle.prefab",300,"Assets/Base.prefab",400);
        let derived_root = prefab("Assets/Derived.prefab",200,"Assets/Middle.prefab",300);
        let chain = vec![
            serde_json::json!({
                "variant_asset":{"file_path":"Assets/Middle.prefab","path_id":400},
                "root_prefab_instance":{"file_path":"Assets/Middle.prefab","path_id":300}
            }),
            serde_json::json!({
                "variant_asset":{"file_path":"Assets/Derived.prefab","path_id":100},
                "root_prefab_instance":{"file_path":"Assets/Derived.prefab","path_id":200}
            })
        ];
        let mappings = vec![
            Mapping {
                prefab_instance:Ref{file_path:"Assets/Middle.prefab".into(),path_id:300},
                source_object:Ref{file_path:"Assets/Base.prefab".into(),path_id:7},
                instance_object:Ref{file_path:"Assets/Middle.prefab".into(),path_id:70},
                class_id:Some(1)
            },
            Mapping {
                prefab_instance:Ref{file_path:"Assets/Derived.prefab".into(),path_id:200},
                source_object:Ref{file_path:"Assets/Middle.prefab".into(),path_id:70},
                instance_object:Ref{file_path:"Assets/Derived.prefab".into(),path_id:700},
                class_id:Some(1)
            },
            Mapping {
                prefab_instance:Ref{file_path:"level0".into(),path_id:1},
                source_object:Ref{file_path:"Assets/Derived.prefab".into(),path_id:700},
                instance_object:Ref{file_path:"level0".into(),path_id:7000},
                class_id:Some(1)
            }
        ];
        let prefabs = vec![middle_root,derived_root];
        let middle = compose_unity_prefab_variant_scene_mapping(
            &scene,&chain,0,&prefabs,&mappings
        );
        assert_eq!(middle["fully_composed"],true);
        assert_eq!(middle["mappings"][0]["intermediate_instance_object"]["path_id"],70);
        assert_eq!(middle["mappings"][0]["instance_object"]["path_id"],7000);

        let derived = compose_unity_prefab_variant_scene_mapping(
            &scene,&chain,1,&prefabs,&mappings
        );
        assert_eq!(derived["fully_composed"],true);
        assert_eq!(derived["mappings"][0]["intermediate_instance_object"]["path_id"],700);
        assert_eq!(derived["mappings"][0]["instance_object"]["path_id"],7000);

        let ambiguous_mappings = mappings.iter().cloned().chain(std::iter::once(Mapping {
            prefab_instance:Ref{file_path:"Assets/Derived.prefab".into(),path_id:200},
            source_object:Ref{file_path:"Assets/Middle.prefab".into(),path_id:70},
            instance_object:Ref{file_path:"Assets/Derived.prefab".into(),path_id:701},
            class_id:Some(1)
        })).collect::<Vec<_>>();
        let ambiguous = compose_unity_prefab_variant_scene_mapping(
            &scene,&chain,0,&prefabs,&ambiguous_mappings
        );
        assert_eq!(ambiguous["fully_composed"],false);
        assert!(ambiguous["unresolved_mappings"][0]["reason"].as_str().unwrap().contains("multiple mappings"));
    }

    #[test]
    fn materializes_derived_removal_without_reporting_superseded_base_overrides() {
        let base_export = serde_json::json!({
            "instance_snapshot": {
                "objects": [{
                    "instance_object":{"file_path":"Assets/Middle.prefab","path_id":70},
                    "class_id":1,
                    "object_overlay":{"applied_properties":[
                        {"property_path":"m_Name","value":{"String":"Base name"}}
                    ]}
                }],
                "removed_game_objects":[{
                    "resolved":true,
                    "target":{"file_path":"Assets/Middle.prefab","path_id":70}
                }],
                "removed_components":[],
                "added_game_objects":[],
                "added_components":[]
            }
        });
        let composed = serde_json::json!({
            "fully_composed":true,
            "mappings":[],
            "suppressed_mappings":[{
                "intermediate_instance_object":{"file_path":"Assets/Middle.prefab","path_id":70},
                "suppressed_by":{"operation":"remove_game_object","target":{"file_path":"Assets/Middle.prefab","path_id":70}}
            }]
        });
        let mut scene = Vec::new();
        let report = materialize_unity_nested_prefab_overlays(&base_export, &composed, &mut scene);
        assert_eq!(report["unresolved_target_count"],0);
        assert_eq!(report["unresolved_operation_count"],0);
        assert_eq!(report["suppressed_operations"],2);
        assert_eq!(report["fully_materialized"],true);
        assert!(scene.is_empty());
    }

    #[test]
    fn variant_mapping_composition_treats_derived_removal_as_intentional_suppression() {
        use reconstruction_analysis::{
            UnityAssetObjectReference as Ref,
            UnityPrefabInstanceNode as Prefab,
            UnityPrefabObjectMapping as Mapping,
        };

        let prefab = |file: &str, id: i64, source: &str, source_id: i64| Prefab {
            file_path: file.into(), path_id: id,
            source_prefab: Some(Ref { file_path: source.into(), path_id: source_id }),
            transform_parent: None, modifications: Vec::new(), added_components: Vec::new(),
            added_game_objects: Vec::new(), removed_components: Vec::new(),
            removed_game_objects: Vec::new(), unresolved_references: Vec::new(),
        };
        let scene = prefab("level0", 1, "Assets/Derived.prefab", 100);
        let middle = prefab("Assets/Middle.prefab", 300, "Assets/Base.prefab", 400);
        let mut derived = prefab("Assets/Derived.prefab", 200, "Assets/Middle.prefab", 300);
        derived.removed_game_objects.push(Ref {
            file_path: "Assets/Middle.prefab".into(), path_id: 70,
        });
        let chain = vec![
            serde_json::json!({
                "variant_asset":{"file_path":"Assets/Middle.prefab","path_id":400},
                "root_prefab_instance":{"file_path":"Assets/Middle.prefab","path_id":300}
            }),
            serde_json::json!({
                "variant_asset":{"file_path":"Assets/Derived.prefab","path_id":100},
                "root_prefab_instance":{"file_path":"Assets/Derived.prefab","path_id":200}
            })
        ];
        let mappings = vec![
            Mapping {
                prefab_instance: Ref { file_path:"Assets/Middle.prefab".into(), path_id:300 },
                source_object: Ref { file_path:"Assets/Base.prefab".into(), path_id:7 },
                instance_object: Ref { file_path:"Assets/Middle.prefab".into(), path_id:70 },
                class_id: Some(1),
            }
        ];

        let composed = compose_unity_prefab_variant_scene_mapping(
            &scene, &chain, 0, &[middle, derived], &mappings
        );
        assert_eq!(composed["fully_composed"], true);
        assert_eq!(composed["source_object_count"], 1);
        assert_eq!(composed["composed_count"], 0);
        assert_eq!(composed["suppressed_count"], 1);
        assert_eq!(composed["unresolved_count"], 0);
        assert_eq!(composed["mappings"].as_array().unwrap().len(), 0);
        assert_eq!(
            composed["suppressed_mappings"][0]["suppressed_by"]["operation"],
            "remove_game_object"
        );
        assert_eq!(
            composed["suppressed_mappings"][0]["suppressed_by"]["target"]["path_id"],
            70
        );
    }

    #[test]
    fn composes_three_level_variant_chain_with_intermediate_added_component_removal() {
        use reconstruction_analysis::{
            UnityAssetObjectReference as Ref,
            UnityPrefabInstanceNode as Prefab,
            UnityPrefabObjectMapping as Mapping,
        };

        let prefab = |file: &str, id: i64, source: &str, source_id: i64| Prefab {
            file_path: file.into(), path_id: id,
            source_prefab: Some(Ref { file_path: source.into(), path_id: source_id }),
            transform_parent: None, modifications: Vec::new(), added_components: Vec::new(),
            added_game_objects: Vec::new(), removed_components: Vec::new(),
            removed_game_objects: Vec::new(), unresolved_references: Vec::new(),
        };
        let scene = prefab("level0", 1, "Assets/Derived.prefab", 100);
        let mut base = prefab("Assets/BaseVariant.prefab", 200, "Assets/Base.prefab", 300);
        base.added_components.push(Ref {
            file_path: "Assets/BaseVariant.prefab".into(), path_id: 70,
        });
        let mut middle = prefab("Assets/MiddleVariant.prefab", 400, "Assets/BaseVariant.prefab", 200);
        middle.removed_components.push(Ref {
            file_path: "Assets/BaseVariant.prefab".into(), path_id: 70,
        });
        let derived = prefab("Assets/Derived.prefab", 600, "Assets/MiddleVariant.prefab", 400);
        let chain = vec![
            serde_json::json!({
                "variant_asset":{"file_path":"Assets/BaseVariant.prefab","path_id":300},
                "root_prefab_instance":{"file_path":"Assets/BaseVariant.prefab","path_id":200}
            }),
            serde_json::json!({
                "variant_asset":{"file_path":"Assets/MiddleVariant.prefab","path_id":500},
                "root_prefab_instance":{"file_path":"Assets/MiddleVariant.prefab","path_id":400}
            }),
            serde_json::json!({
                "variant_asset":{"file_path":"Assets/Derived.prefab","path_id":100},
                "root_prefab_instance":{"file_path":"Assets/Derived.prefab","path_id":600}
            })
        ];
        let mappings = vec![
            Mapping {
                prefab_instance: Ref { file_path:"Assets/BaseVariant.prefab".into(), path_id:200 },
                source_object: Ref { file_path:"Assets/Base.prefab".into(), path_id:10 },
                instance_object: Ref { file_path:"Assets/BaseVariant.prefab".into(), path_id:80 },
                class_id: Some(23),
            },
            Mapping {
                prefab_instance: Ref { file_path:"Assets/MiddleVariant.prefab".into(), path_id:400 },
                source_object: Ref { file_path:"Assets/BaseVariant.prefab".into(), path_id:80 },
                instance_object: Ref { file_path:"Assets/MiddleVariant.prefab".into(), path_id:180 },
                class_id: Some(23),
            },
            Mapping {
                prefab_instance: Ref { file_path:"Assets/Derived.prefab".into(), path_id:600 },
                source_object: Ref { file_path:"Assets/MiddleVariant.prefab".into(), path_id:180 },
                instance_object: Ref { file_path:"Assets/Derived.prefab".into(), path_id:280 },
                class_id: Some(23),
            },
            Mapping {
                prefab_instance: Ref { file_path:"level0".into(), path_id:1 },
                source_object: Ref { file_path:"Assets/Derived.prefab".into(), path_id:280 },
                instance_object: Ref { file_path:"level0".into(), path_id:380 },
                class_id: Some(23),
            },
        ];

        let composed = compose_unity_prefab_variant_scene_mapping(
            &scene, &chain, 0, &[base, middle, derived], &mappings
        );

        assert_eq!(composed["source_object_count"], 2);
        assert_eq!(composed["composed_count"], 1);
        assert_eq!(composed["suppressed_count"], 1);
        assert_eq!(composed["unresolved_count"], 0);
        assert_eq!(composed["fully_composed"], true);
        assert_eq!(composed["mappings"][0]["intermediate_instance_object"]["path_id"], 80);
        assert_eq!(composed["mappings"][0]["instance_object"]["path_id"], 380);
        assert_eq!(composed["suppressed_mappings"][0]["intermediate_instance_object"]["path_id"], 70);
        assert_eq!(composed["suppressed_mappings"][0]["suppressed_by"]["operation"], "remove_component");
    }

    #[test]
    fn composes_three_level_nested_prefab_chain_to_the_concrete_scene() {
        use reconstruction_analysis::UnityPrefabInstanceNode as Prefab;
        use reconstruction_analysis::UnityAssetObjectReference as Ref;
        use reconstruction_analysis::UnityGameObjectHierarchyNode as GameObject;
        use reconstruction_analysis::UnityPrefabObjectMapping as Mapping;

        let root = Prefab {
            file_path:"level0".into(),path_id:100,
            source_prefab:Some(Ref{file_path:"assets/character.prefab".into(),path_id:1}),
            transform_parent:None,modifications:Vec::new(),added_components:Vec::new(),
            added_game_objects:Vec::new(),removed_components:Vec::new(),
            removed_game_objects:Vec::new(),unresolved_references:Vec::new()
        };
        let middle = Prefab {
            file_path:"assets/character.prefab".into(),path_id:200,
            source_prefab:Some(Ref{file_path:"assets/weapon.prefab".into(),path_id:2}),
            transform_parent:Some(Ref{file_path:"assets/character.prefab".into(),path_id:30}),
            modifications:Vec::new(),added_components:Vec::new(),added_game_objects:Vec::new(),
            removed_components:Vec::new(),removed_game_objects:Vec::new(),unresolved_references:Vec::new()
        };
        let leaf = Prefab {
            file_path:"assets/weapon.prefab".into(),path_id:300,
            source_prefab:Some(Ref{file_path:"assets/scope.prefab".into(),path_id:5}),
            transform_parent:Some(Ref{file_path:"assets/weapon.prefab".into(),path_id:40}),
            modifications:Vec::new(),added_components:Vec::new(),added_game_objects:Vec::new(),
            removed_components:Vec::new(),removed_game_objects:Vec::new(),unresolved_references:Vec::new()
        };
        let game_objects = vec![
            GameObject {
                file_path:"assets/character.prefab".into(),path_id:1,
                transform:Some(Ref{file_path:"assets/character.prefab".into(),path_id:10}),
                components:Vec::new(),parent:None,children:Vec::new(),name:Some("Character".into()),
                layer:None,tag:None,active:None,scene_file:None,local_position:None,
                local_rotation:None,local_scale:None
            },
            GameObject {
                file_path:"assets/character.prefab".into(),path_id:3,
                transform:Some(Ref{file_path:"assets/character.prefab".into(),path_id:30}),
                components:Vec::new(),parent:Some(Ref{file_path:"assets/character.prefab".into(),path_id:1}),
                children:Vec::new(),name:Some("WeaponSocket".into()),layer:None,tag:None,
                active:None,scene_file:None,local_position:None,local_rotation:None,local_scale:None
            },
            GameObject {
                file_path:"assets/weapon.prefab".into(),path_id:2,
                transform:Some(Ref{file_path:"assets/weapon.prefab".into(),path_id:20}),
                components:Vec::new(),parent:None,children:Vec::new(),name:Some("Weapon".into()),
                layer:None,tag:None,active:None,scene_file:None,local_position:None,
                local_rotation:None,local_scale:None
            },
            GameObject {
                file_path:"assets/weapon.prefab".into(),path_id:4,
                transform:Some(Ref{file_path:"assets/weapon.prefab".into(),path_id:40}),
                components:Vec::new(),parent:Some(Ref{file_path:"assets/weapon.prefab".into(),path_id:2}),
                children:Vec::new(),name:Some("ScopeSocket".into()),layer:None,tag:None,
                active:None,scene_file:None,local_position:None,local_rotation:None,local_scale:None
            }
        ];
        let prefabs = vec![root.clone(),middle.clone(),leaf.clone()];
        let candidates = build_unity_recursive_nested_prefab_candidates(&root,&prefabs,&game_objects);
        assert_eq!(candidates.len(),2);
        assert_eq!(candidates[0]["nesting_depth"],1);
        assert_eq!(candidates[1]["nesting_depth"],2);
        assert_eq!(candidates[1]["ownership_verified"],true);

        let mappings = vec![
            Mapping {
                instance_object:Ref{file_path:"level0".into(),path_id:3000},
                source_object:Ref{file_path:"assets/character.prefab".into(),path_id:3},
                prefab_instance:Ref{file_path:"level0".into(),path_id:100},class_id:Some(1)
            },
            Mapping {
                instance_object:Ref{file_path:"assets/character.prefab".into(),path_id:3},
                source_object:Ref{file_path:"assets/weapon.prefab".into(),path_id:4},
                prefab_instance:Ref{file_path:"assets/character.prefab".into(),path_id:200},class_id:Some(1)
            },
            Mapping {
                instance_object:Ref{file_path:"assets/weapon.prefab".into(),path_id:4},
                source_object:Ref{file_path:"assets/scope.prefab".into(),path_id:7},
                prefab_instance:Ref{file_path:"assets/weapon.prefab".into(),path_id:300},class_id:Some(1)
            }
        ];
        let composed = compose_unity_recursive_nested_prefab_mappings(
            &root,&leaf,&prefabs,&game_objects,&mappings
        );
        assert_eq!(composed["fully_composed"],true);
        assert_eq!(composed["chain_depth"],2);
        assert_eq!(composed["mappings"][0]["source_object"]["path_id"],7);
        assert_eq!(composed["mappings"][0]["intermediate_instance_object"]["path_id"],4);
        assert_eq!(composed["mappings"][0]["instance_object"]["file_path"],"level0");
        assert_eq!(composed["mappings"][0]["instance_object"]["path_id"],3000);
    }

    #[test]
    fn reports_surviving_component_references_to_removed_game_objects() {
        let nested_export = serde_json::json!({
            "instance_snapshot": {
                "objects": [],
                "removed_game_objects": [{
                    "resolved": true,
                    "target": {"file_path":"assets/source.prefab","path_id":20}
                }],
                "removed_components": [],
                "added_game_objects": [],
                "added_components": []
            }
        });
        let composed = serde_json::json!({
            "mappings": [{
                "intermediate_instance_object":{"file_path":"assets/source.prefab","path_id":20},
                "instance_object":{"file_path":"level0","path_id":2}
            }]
        });
        let mut scene = vec![
            serde_json::json!({
                "file_path":"level0","path_id":2,
                "transform":{"file_path":"level0","path_id":22,"parent":null,"children":[]},
                "components":[{"file_path":"level0","path_id":21}]
            }),
            serde_json::json!({
                "file_path":"level0","path_id":3,
                "transform":{"file_path":"level0","path_id":30,"parent":null,"children":[]},
                "components":[{
                    "file_path":"level0","path_id":31,
                    "references":[{
                        "property_path":"m_Target",
                        "target_file_path":"level0",
                        "target_path_id":2,
                        "target_resolved":true
                    },{
                        "property_path":"m_ComponentTarget",
                        "target_file_path":"level0",
                        "target_path_id":21,
                        "target_resolved":true
                    }]
                }]
            })
        ];

        let report = materialize_unity_nested_prefab_overlays(&nested_export, &composed, &mut scene);
        assert_eq!(scene.len(), 1);
        assert_eq!(scene[0]["path_id"], 3);
        assert_eq!(scene[0]["components"][0]["references"][0]["target_resolved"], false);
        assert_eq!(scene[0]["components"][0]["references"][1]["target_resolved"], false);
        assert_eq!(report["removed_components_materialized"], 1);
        assert_eq!(report["fully_materialized"], false);
        assert!(report["unresolved_operations"].as_array().unwrap().iter()
            .any(|operation| operation["removed_target"]["path_id"] == 21
                && operation["reason"] == "surviving component still references a removed GameObject, Transform, or component"));
    }

    #[test]
    fn materializes_composed_nested_prefab_scalar_overrides_into_scene_copies() {
        let nested_export = serde_json::json!({
            "instance_snapshot": {
                "objects": [
                    {
                        "instance_object": {"file_path":"assets/character.prefab","path_id":20},
                        "class_id": 1,
                        "object_overlay": {"applied_properties":[
                            {"property_path":"m_Name","value":{"String":"Nested weapon"}},
                            {"property_path":"m_IsActive","value":{"Bool":false}}
                        ]}
                    },
                    {
                        "instance_object": {"file_path":"assets/character.prefab","path_id":21},
                        "class_id": 4,
                        "object_overlay": {"applied_properties":[
                            {"property_path":"m_LocalPosition.x","value":{"Float":12.5}}
                        ]}
                    }
                ],
                "added_game_objects": [],
                "added_components": [],
                "removed_game_objects": [],
                "removed_components": []
            }
        });
        let composed = serde_json::json!({
            "fully_composed": true,
            "mappings": [
                {
                    "intermediate_instance_object":{"file_path":"assets/character.prefab","path_id":20},
                    "instance_object":{"file_path":"level0","path_id":200}
                },
                {
                    "intermediate_instance_object":{"file_path":"assets/character.prefab","path_id":21},
                    "instance_object":{"file_path":"level0","path_id":201}
                }
            ]
        });
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":200,"name":"Original","active":true,
            "transform":{"file_path":"level0","path_id":201,"local_position":[0.0,0.0,0.0],
                "local_rotation":[0.0,0.0,0.0,1.0],"local_scale":[1.0,1.0,1.0]},
            "components":[]
        })];

        let report = materialize_unity_nested_prefab_overlays(&nested_export, &composed, &mut scene);
        assert_eq!(report["scalar_overlays_applied"], 3);
        assert_eq!(report["object_and_transform_overlays_applied"], 3);
        assert_eq!(report["unresolved_target_count"], 0);
        assert_eq!(report["scalar_overlays_materialized"], true);
        assert_eq!(report["fully_materialized"], true);
        assert_eq!(scene[0]["name"], "Nested weapon");
        assert_eq!(scene[0]["active"], false);
        assert_eq!(scene[0]["transform"]["local_position"][0], 12.5);
    }

    #[test]
    fn materializes_nested_component_scalar_overrides_without_replacing_reference_edges() {
        let nested_export = serde_json::json!({
            "instance_snapshot": {"objects":[{
                "instance_object":{"file_path":"assets/character.prefab","path_id":30},
                "class_id":23,
                "component_overlay":{"applied_properties":[
                    {"property_path":"m_Enabled","value":{"Bool":false}},
                    {"property_path":"m_Opacity","value":{"Float":0.25}}
                ]}
            }]}
        });
        let composed = serde_json::json!({
            "fully_composed":true,
            "mappings":[{
                "intermediate_instance_object":{"file_path":"assets/character.prefab","path_id":30},
                "instance_object":{"file_path":"level0","path_id":300}
            }]
        });
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":200,
            "components":[{
                "file_path":"level0","path_id":300,"enabled":true,
                "properties":[{"property_path":"m_Opacity","value":{"Float":1.0}}],
                "references":[{"property_path":"m_Mesh","target_file_path":"assets/shared.assets","target_path_id":77,"target_resolved":true}]
            }]
        })];
        let report = materialize_unity_nested_prefab_overlays(&nested_export, &composed, &mut scene);
        assert_eq!(report["component_overlays_applied"], 2);
        assert_eq!(report["scalar_overlays_materialized"], true);
        assert_eq!(scene[0]["components"][0]["enabled"], false);
        assert_eq!(scene[0]["components"][0]["properties"][0]["value"]["Float"], 0.25);
        assert_eq!(scene[0]["components"][0]["references"][0]["target_path_id"], 77);
        assert_eq!(scene[0]["components"][0]["references"][0]["target_resolved"], true);
    }

    #[test]
    fn remaps_nested_prefab_component_pptr_to_the_composed_scene_instance() {
        let nested_export = serde_json::json!({
            "instance_snapshot": {"objects":[
                {
                    "instance_object":{"file_path":"assets/character.prefab","path_id":30},
                    "source_object":{"file_path":"assets/character.prefab","path_id":3},
                    "class_id":23,
                    "component_overlay":{"applied_properties":[
                        {"property_path":"m_Target","object_reference":{"file_path":"assets/character.prefab","path_id":4}}
                    ]}
                },
                {
                    "instance_object":{"file_path":"assets/character.prefab","path_id":31},
                    "source_object":{"file_path":"assets/character.prefab","path_id":4},
                    "class_id":1,
                    "object_overlay":{"applied_properties":[]}
                }
            ]}
        });
        let composed = serde_json::json!({
            "fully_composed":true,
            "mappings":[
                {"intermediate_instance_object":{"file_path":"assets/character.prefab","path_id":30},"instance_object":{"file_path":"level0","path_id":300}},
                {"intermediate_instance_object":{"file_path":"assets/character.prefab","path_id":31},"instance_object":{"file_path":"level0","path_id":301}}
            ]
        });
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":200,
            "components":[{
                "file_path":"level0","path_id":300,
                "references":[{"property_path":"m_Target","target_file_path":"assets/character.prefab","target_path_id":4,"target_resolved":true}]
            }]
        })];
        let report = materialize_unity_nested_prefab_overlays(&nested_export, &composed, &mut scene);
        assert_eq!(report["reference_overrides_applied"], 1);
        assert_eq!(report["unresolved_reference_override_count"], 0);
        assert_eq!(report["reference_overrides_materialized"], true);
        assert_eq!(scene[0]["components"][0]["references"][0]["target_file_path"], "level0");
        assert_eq!(scene[0]["components"][0]["references"][0]["target_path_id"], 301);
    }

    #[test]
    fn removes_uniquely_mapped_nested_prefab_game_object_subtree_and_component() {
        let nested_export = serde_json::json!({
            "instance_snapshot": {
                "objects": [],
                "removed_game_objects": [{
                    "target":{"file_path":"assets/parent.prefab","path_id":10},
                    "resolved":true
                }],
                "removed_components": [{
                    "target":{"file_path":"assets/parent.prefab","path_id":31},
                    "resolved":true
                }],
                "added_game_objects": [],
                "added_components": []
            }
        });
        let composed = serde_json::json!({
            "fully_composed":true,
            "mappings":[
                {"intermediate_instance_object":{"file_path":"assets/parent.prefab","path_id":10},"instance_object":{"file_path":"level0","path_id":100}},
                {"intermediate_instance_object":{"file_path":"assets/parent.prefab","path_id":31},"instance_object":{"file_path":"level0","path_id":301}}
            ]
        });
        let mut scene = vec![
            serde_json::json!({
                "file_path":"level0","path_id":100,
                "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[{"file_path":"level0","path_id":201}]},
                "components":[]
            }),
            serde_json::json!({
                "file_path":"level0","path_id":200,
                "transform":{"file_path":"level0","path_id":201,"parent":{"file_path":"level0","path_id":101},"children":[]},
                "components":[{"file_path":"level0","path_id":301}]
            }),
            serde_json::json!({
                "file_path":"level0","path_id":300,
                "transform":{"file_path":"level0","path_id":302,"parent":null,"children":[]},
                "components":[{"file_path":"level0","path_id":303}]
            })
        ];
        let report = materialize_unity_nested_prefab_overlays(&nested_export, &composed, &mut scene);
        assert_eq!(report["removed_game_objects_materialized"], 2);
        assert_eq!(report["removed_components_materialized"], 1);
        assert_eq!(scene.len(), 1);
        assert_eq!(scene[0]["path_id"], 300);
        assert_eq!(scene[0]["components"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn materializes_nested_prefab_added_game_objects_and_components_with_unique_mappings() {
        let nested_export = serde_json::json!({
            "instance_snapshot": {
                "objects": [],
                "added_game_objects": [{
                    "target":{"file_path":"assets/parent.prefab","path_id":50},
                    "resolved":true,
                    "game_object":{
                        "file_path":"assets/parent.prefab","path_id":50,
                        "name":"Nested addition","active":true,"layer":0,"tag":"Untagged",
                        "transform":{"file_path":"assets/parent.prefab","path_id":51},
                        "local_position":[1.0,2.0,3.0],
                        "local_rotation":[0.0,0.0,0.0,1.0],
                        "local_scale":[1.0,1.0,1.0],
                        "parent":null,"children":[],"components":[]
                    }
                }],
                "added_components": [{
                    "target":{"file_path":"assets/parent.prefab","path_id":61},
                    "resolved":true,
                    "component":{
                        "file_path":"assets/parent.prefab","path_id":61,
                        "owner":{"file_path":"assets/parent.prefab","path_id":50},
                        "kind":"MeshRenderer","enabled":true,"properties":[],"references":[]
                    }
                }],
                "removed_game_objects":[],
                "removed_components":[]
            }
        });
        let composed = serde_json::json!({
            "fully_composed":true,
            "mappings":[
                {"intermediate_instance_object":{"file_path":"assets/parent.prefab","path_id":50},"instance_object":{"file_path":"level0","path_id":500}},
                {"intermediate_instance_object":{"file_path":"assets/parent.prefab","path_id":51},"instance_object":{"file_path":"level0","path_id":501}},
                {"intermediate_instance_object":{"file_path":"assets/parent.prefab","path_id":61},"instance_object":{"file_path":"level0","path_id":601}}
            ]
        });
        let mut scene = Vec::new();
        let report = materialize_unity_nested_prefab_overlays(&nested_export, &composed, &mut scene);
        assert_eq!(report["added_game_objects_materialized"], 1);
        assert_eq!(report["added_components_materialized"], 1);
        assert_eq!(report["unresolved_operation_count"], 0);
        assert_eq!(report["unmaterialized_add_remove_operation_count"], 0);
        assert_eq!(scene.len(), 1);
        assert_eq!(scene[0]["path_id"], 500);
        assert_eq!(scene[0]["name"], "Nested addition");
        assert_eq!(scene[0]["transform"]["path_id"], 501);
        assert_eq!(scene[0]["components"][0]["path_id"], 601);
        assert_eq!(scene[0]["components"][0]["owner"]["path_id"], 500);
    }

    #[test]
    fn refuses_added_nested_game_object_when_its_parent_was_removed() {
        let nested_export = serde_json::json!({
            "instance_snapshot": {
                "objects": [],
                "removed_game_objects": [{
                    "target":{"file_path":"assets/source.prefab","path_id":10},
                    "resolved":true
                }],
                "removed_components": [],
                "added_game_objects": [{
                    "target":{"file_path":"assets/source.prefab","path_id":50},
                    "resolved":true,
                    "game_object":{
                        "file_path":"assets/source.prefab","path_id":50,
                        "name":"Orphaned addition","active":true,"layer":0,"tag":"Untagged",
                        "transform":{"file_path":"assets/source.prefab","path_id":51},
                        "local_position":[0.0,0.0,0.0],
                        "local_rotation":[0.0,0.0,0.0,1.0],
                        "local_scale":[1.0,1.0,1.0],
                        "parent":{"file_path":"assets/source.prefab","path_id":11},
                        "children":[],"components":[]
                    }
                }],
                "added_components": []
            }
        });
        let composed = serde_json::json!({
            "mappings":[
                {"intermediate_instance_object":{"file_path":"assets/source.prefab","path_id":10},"instance_object":{"file_path":"level0","path_id":100}},
                {"intermediate_instance_object":{"file_path":"assets/source.prefab","path_id":11},"instance_object":{"file_path":"level0","path_id":101}},
                {"intermediate_instance_object":{"file_path":"assets/source.prefab","path_id":50},"instance_object":{"file_path":"level0","path_id":500}},
                {"intermediate_instance_object":{"file_path":"assets/source.prefab","path_id":51},"instance_object":{"file_path":"level0","path_id":501}}
            ]
        });
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":100,
            "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[]},
            "components":[]
        })];

        let report = materialize_unity_nested_prefab_overlays(&nested_export, &composed, &mut scene);
        assert!(scene.is_empty());
        assert_eq!(report["removed_game_objects_materialized"], 1);
        assert_eq!(report["added_game_objects_materialized"], 0);
        assert_eq!(report["fully_materialized"], false);
        assert!(report["unresolved_operations"].as_array().unwrap().iter().any(|operation| {
            operation["reason"] == "added GameObject parent was removed by another operation"
        }));
    }

    #[test]
    fn marks_added_game_object_reference_unresolved_when_pending_target_is_rejected() {
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":100,"name":"Parent",
            "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[]},
            "components":[]
        })];
        let export = serde_json::json!({
            "instance_snapshot":{
                "objects":[],
                "removed_game_objects":[{
                    "target":{"file_path":"Assets/Batch.prefab","path_id":10},
                    "resolved":true
                }],
                "removed_components":[],
                "added_components":[],
                "added_game_objects":[
                    {
                        "resolved":true,
                        "target":{"file_path":"Assets/Batch.prefab","path_id":40},
                        "game_object":{
                            "file_path":"Assets/Batch.prefab","path_id":40,
                            "name":"Surviving owner","active":true,"layer":0,"tag":"Untagged",
                            "transform":{"file_path":"Assets/Batch.prefab","path_id":41},
                            "parent":null,"children":[],
                            "components":[{
                                "file_path":"Assets/Batch.prefab","path_id":42,
                                "kind":"MonoBehaviour","enabled":true,"properties":[],
                                "references":[{
                                    "property_path":"m_Target",
                                    "target_file_path":"Assets/Batch.prefab",
                                    "target_path_id":50,"target_resolved":true
                                }]
                            }]
                        }
                    },
                    {
                        "resolved":true,
                        "target":{"file_path":"Assets/Batch.prefab","path_id":50},
                        "game_object":{
                            "file_path":"Assets/Batch.prefab","path_id":50,
                            "name":"Rejected child","active":true,"layer":0,"tag":"Untagged",
                            "transform":{"file_path":"Assets/Batch.prefab","path_id":51},
                            "parent":{"file_path":"Assets/Batch.prefab","path_id":11},
                            "children":[],"components":[]
                        }
                    }
                ]
            }
        });
        let mapping = serde_json::json!({
            "mappings":[
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":10},
                 "instance_object":{"file_path":"level0","path_id":100}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":11},
                 "instance_object":{"file_path":"level0","path_id":101}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":40},
                 "instance_object":{"file_path":"level0","path_id":400}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":41},
                 "instance_object":{"file_path":"level0","path_id":401}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":42},
                 "instance_object":{"file_path":"level0","path_id":402}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":50},
                 "instance_object":{"file_path":"level0","path_id":500}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":51},
                 "instance_object":{"file_path":"level0","path_id":501}}
            ]
        });

        let report = materialize_unity_nested_prefab_overlays(&export, &mapping, &mut scene);

        assert_eq!(scene.len(), 1);
        assert_eq!(scene[0]["path_id"], 400);
        assert_eq!(scene[0]["components"][0]["references"][0]["target_path_id"], 500);
        assert_eq!(scene[0]["components"][0]["references"][0]["target_resolved"], false);
        assert_eq!(report["added_game_objects_materialized"], 1);
        assert_eq!(report["fully_materialized"], false);
        assert!(report["unresolved_operations"].as_array().unwrap().iter().any(|operation| {
            operation["reason"] == "added GameObject reference targets another added object that did not materialize"
        }));
    }

    #[test]
    fn refuses_variant_added_game_object_when_an_earlier_variant_removed_its_parent() {
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":100,"name":"Base parent","components":[],
            "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[]}
        })];
        let base_removal = serde_json::json!({
            "instance_snapshot":{
                "objects":[],
                "removed_game_objects":[{
                    "target":{"file_path":"Assets/Base.prefab","path_id":10},
                    "resolved":true
                }],
                "removed_components":[],
                "added_game_objects":[],
                "added_components":[]
            }
        });
        let base_mapping = serde_json::json!({
            "mappings":[{
                "intermediate_instance_object":{"file_path":"Assets/Base.prefab","path_id":10},
                "instance_object":{"file_path":"level0","path_id":100}
            }]
        });
        let base_report = materialize_unity_nested_prefab_overlays(
            &base_removal,&base_mapping,&mut scene
        );
        assert_eq!(base_report["removed_game_objects_materialized"],1);
        assert!(scene.is_empty());

        let derived_addition = serde_json::json!({
            "instance_snapshot":{
                "objects":[],
                "removed_game_objects":[],
                "removed_components":[],
                "added_game_objects":[{
                    "target":{"file_path":"Assets/Derived.prefab","path_id":50},
                    "resolved":true,
                    "game_object":{
                        "file_path":"Assets/Derived.prefab","path_id":50,
                        "name":"Orphaned child","active":true,"layer":0,"tag":"Untagged",
                        "transform":{"file_path":"Assets/Derived.prefab","path_id":51},
                        "local_position":[0.0,0.0,0.0],
                        "local_rotation":[0.0,0.0,0.0,1.0],
                        "local_scale":[1.0,1.0,1.0],
                        "parent":{"file_path":"Assets/Derived.prefab","path_id":11},
                        "children":[],"components":[]
                    }
                }],
                "added_components":[]
            }
        });
        let derived_mapping = serde_json::json!({
            "mappings":[
                {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":50},"instance_object":{"file_path":"level0","path_id":500}},
                {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":51},"instance_object":{"file_path":"level0","path_id":501}},
                {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":11},"instance_object":{"file_path":"level0","path_id":101}}
            ]
        });
        let derived_report = materialize_unity_nested_prefab_overlays(
            &derived_addition,&derived_mapping,&mut scene
        );
        assert!(scene.is_empty());
        assert_eq!(derived_report["added_game_objects_materialized"],0);
        assert_eq!(derived_report["fully_materialized"],false);
        assert!(derived_report["unresolved_operations"].as_array().unwrap().iter().any(|operation| {
            operation["reason"] == "added GameObject parent is absent from the scene after earlier materialization"
        }));
    }

    #[test]
    fn derived_variant_removes_game_object_added_by_base_variant() {
        let mut scene = Vec::new();
        let base_addition = serde_json::json!({
            "instance_snapshot":{
                "objects":[],
                "removed_game_objects":[],
                "removed_components":[],
                "added_game_objects":[{
                    "resolved":true,
                    "target":{"file_path":"Assets/Base.prefab","path_id":10},
                    "game_object":{
                        "file_path":"Assets/Base.prefab","path_id":10,
                        "name":"Added by base","active":true,"layer":0,"tag":"Untagged",
                        "transform":{"file_path":"Assets/Base.prefab","path_id":11},
                        "local_position":[0.0,0.0,0.0],
                        "local_rotation":[0.0,0.0,0.0,1.0],
                        "local_scale":[1.0,1.0,1.0],
                        "parent":null,"children":[],
                        "components":[{"file_path":"Assets/Base.prefab","path_id":12,"owner":{"file_path":"Assets/Base.prefab","path_id":10},"references":[]}]
                    }
                }],
                "added_components":[]
            }
        });
        let base_mapping = serde_json::json!({"mappings":[
            {"intermediate_instance_object":{"file_path":"Assets/Base.prefab","path_id":10},"instance_object":{"file_path":"level0","path_id":100}},
            {"intermediate_instance_object":{"file_path":"Assets/Base.prefab","path_id":11},"instance_object":{"file_path":"level0","path_id":101}},
            {"intermediate_instance_object":{"file_path":"Assets/Base.prefab","path_id":12},"instance_object":{"file_path":"level0","path_id":102}}
        ]});
        let base_report = materialize_unity_nested_prefab_overlays(
            &base_addition,&base_mapping,&mut scene
        );
        assert_eq!(base_report["added_game_objects_materialized"],1);
        assert_eq!(scene.len(),1);
        assert_eq!(scene[0]["components"][0]["path_id"],102);

        let derived_removal = serde_json::json!({
            "instance_snapshot":{
                "objects":[],
                "removed_game_objects":[{
                    "resolved":true,
                    "target":{"file_path":"Assets/Derived.prefab","path_id":20}
                }],
                "removed_components":[],
                "added_game_objects":[],
                "added_components":[]
            }
        });
        let derived_mapping = serde_json::json!({"mappings":[
            {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":20},"instance_object":{"file_path":"level0","path_id":100}}
        ]});
        let derived_report = materialize_unity_nested_prefab_overlays(
            &derived_removal,&derived_mapping,&mut scene
        );
        assert!(scene.is_empty());
        assert_eq!(derived_report["removed_game_objects_materialized"],1);
        assert_eq!(derived_report["removed_components_materialized"],1);
        assert_eq!(derived_report["fully_materialized"],true);
    }

    #[test]
    fn reports_surviving_component_references_to_removed_component_without_game_object_removal() {
        let nested_export = serde_json::json!({
            "instance_snapshot":{
                "objects":[],"removed_game_objects":[],
                "removed_components":[{
                    "resolved":true,
                    "target":{"file_path":"Assets/Source.prefab","path_id":20}
                }],
                "added_game_objects":[],"added_components":[]
            }
        });
        let composed = serde_json::json!({"mappings":[
            {"intermediate_instance_object":{"file_path":"Assets/Source.prefab","path_id":20},
             "instance_object":{"file_path":"level0","path_id":200}}
        ]});
        let mut scene = vec![
            serde_json::json!({
                "file_path":"level0","path_id":100,
                "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[]},
                "components":[{"file_path":"level0","path_id":200,"references":[]}]
            }),
            serde_json::json!({
                "file_path":"level0","path_id":300,
                "transform":{"file_path":"level0","path_id":301,"parent":null,"children":[]},
                "components":[{
                    "file_path":"level0","path_id":302,
                    "references":[{
                        "property_path":"m_TargetComponent",
                        "target_file_path":"level0","target_path_id":200,
                        "target_resolved":true
                    }]
                }]
            })
        ];
        let report = materialize_unity_nested_prefab_overlays(&nested_export,&composed,&mut scene);
        assert_eq!(scene.len(),2);
        assert!(scene[0]["components"].as_array().unwrap().is_empty());
        assert_eq!(scene[1]["components"][0]["references"][0]["target_resolved"],false);
        assert_eq!(report["removed_components_materialized"],1);
        assert_eq!(report["fully_materialized"],false);
        assert!(report["unresolved_operations"].as_array().unwrap().iter().any(|entry| {
            entry["removed_target"]["path_id"] == 200
                && entry["reason"] == "surviving component still references a removed GameObject, Transform, or component"
        }));
    }

    #[test]
    fn derived_variant_removes_component_added_by_base_variant() {
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":100,"name":"Owner",
            "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[]},
            "components":[]
        })];
        let base_addition = serde_json::json!({
            "instance_snapshot":{
                "objects":[],"removed_game_objects":[],"removed_components":[],
                "added_game_objects":[],
                "added_components":[{
                    "resolved":true,
                    "target":{"file_path":"Assets/Base.prefab","path_id":20},
                    "component":{
                        "file_path":"Assets/Base.prefab","path_id":20,
                        "owner":{"file_path":"Assets/Base.prefab","path_id":10},
                        "kind":"MeshRenderer","enabled":true,"properties":[],"references":[]
                    }
                }]
            }
        });
        let base_mapping = serde_json::json!({"mappings":[
            {"intermediate_instance_object":{"file_path":"Assets/Base.prefab","path_id":10},"instance_object":{"file_path":"level0","path_id":100}},
            {"intermediate_instance_object":{"file_path":"Assets/Base.prefab","path_id":20},"instance_object":{"file_path":"level0","path_id":200}}
        ]});
        let base_report = materialize_unity_nested_prefab_overlays(&base_addition,&base_mapping,&mut scene);
        assert_eq!(base_report["added_components_materialized"],1);
        assert_eq!(scene[0]["components"][0]["path_id"],200);

        let derived_removal = serde_json::json!({
            "instance_snapshot":{
                "objects":[],"removed_game_objects":[],
                "removed_components":[{"resolved":true,"target":{"file_path":"Assets/Derived.prefab","path_id":30}}],
                "added_game_objects":[],"added_components":[]
            }
        });
        let derived_mapping = serde_json::json!({"mappings":[
            {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":30},"instance_object":{"file_path":"level0","path_id":200}}
        ]});
        let derived_report = materialize_unity_nested_prefab_overlays(&derived_removal,&derived_mapping,&mut scene);
        assert!(scene[0]["components"].as_array().unwrap().is_empty());
        assert_eq!(derived_report["removed_components_materialized"],1);
        assert_eq!(derived_report["fully_materialized"],true);
    }

    #[test]
    fn resolves_added_game_object_references_independent_of_operation_order() {
        let mut scene = vec![];
        let export = serde_json::json!({
            "instance_snapshot": {
                "objects": [],
                "removed_game_objects": [],
                "removed_components": [],
                "added_components": [],
                "added_game_objects": [
                    {
                        "resolved": true,
                        "target": {"file_path":"Assets/Batch.prefab","path_id":10},
                        "game_object": {
                            "file_path":"Assets/Batch.prefab","path_id":10,
                            "name":"First","active":true,"layer":0,"tag":"Untagged",
                            "transform":{"file_path":"Assets/Batch.prefab","path_id":11},
                            "parent":null,"children":[],
                            "components":[{
                                "file_path":"Assets/Batch.prefab","path_id":12,
                                "kind":"MonoBehaviour","enabled":true,"properties":[],
                                "references":[{
                                    "property_path":"m_Other",
                                    "target_file_path":"Assets/Batch.prefab",
                                    "target_path_id":20,"target_resolved":true
                                },{
                                    "property_path":"m_OtherTransform",
                                    "target_file_path":"Assets/Batch.prefab",
                                    "target_path_id":21,"target_resolved":true
                                },{
                                    "property_path":"m_OtherComponent",
                                    "target_file_path":"Assets/Batch.prefab",
                                    "target_path_id":22,"target_resolved":true
                                }]
                            }]
                        }
                    },
                    {
                        "resolved": true,
                        "target": {"file_path":"Assets/Batch.prefab","path_id":20},
                        "game_object": {
                            "file_path":"Assets/Batch.prefab","path_id":20,
                            "name":"Second","active":true,"layer":0,"tag":"Untagged",
                            "transform":{"file_path":"Assets/Batch.prefab","path_id":21},
                            "parent":null,"children":[],"components":[{
                                "file_path":"Assets/Batch.prefab","path_id":22,
                                "kind":"BoxCollider","enabled":true,"properties":[],"references":[]
                            }]
                        }
                    }
                ]
            }
        });
        let mapping = serde_json::json!({
            "mappings": [
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":10},
                 "instance_object":{"file_path":"level0","path_id":100}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":11},
                 "instance_object":{"file_path":"level0","path_id":101}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":12},
                 "instance_object":{"file_path":"level0","path_id":102}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":20},
                 "instance_object":{"file_path":"level0","path_id":200}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":21},
                 "instance_object":{"file_path":"level0","path_id":201}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":22},
                 "instance_object":{"file_path":"level0","path_id":202}}
            ]
        });

        let report = materialize_unity_nested_prefab_overlays(&export, &mapping, &mut scene);

        assert_eq!(scene.len(), 2);
        assert_eq!(scene[0]["path_id"], 100);
        assert_eq!(scene[0]["components"][0]["references"][0]["target_file_path"], "level0");
        assert_eq!(scene[0]["components"][0]["references"][0]["target_path_id"], 200);
        assert_eq!(scene[0]["components"][0]["references"][0]["target_resolved"], true);
        assert_eq!(scene[0]["components"][0]["references"][1]["target_path_id"], 201);
        assert_eq!(scene[0]["components"][0]["references"][1]["target_resolved"], true);
        assert_eq!(scene[0]["components"][0]["references"][2]["target_path_id"], 202);
        assert_eq!(scene[0]["components"][0]["references"][2]["target_resolved"], true);
        assert_eq!(scene[1]["path_id"], 200);
        assert_eq!(scene[1]["components"][0]["path_id"], 202);
        assert_eq!(report["added_game_objects_materialized"], 2);
        assert_eq!(report["fully_materialized"], true);
        assert_eq!(report["unresolved_operation_count"], 0);
    }

    #[test]
    fn reports_added_game_object_parent_when_pending_parent_is_rejected() {
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":100,"name":"Removed parent",
            "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[]},
            "components":[]
        })];
        let export = serde_json::json!({
            "instance_snapshot": {
                "objects": [],
                "removed_game_objects": [{
                    "target":{"file_path":"Assets/Batch.prefab","path_id":10},
                    "resolved":true
                }],
                "removed_components": [],
                "added_components": [],
                "added_game_objects": [
                    {
                        "resolved":true,
                        "target":{"file_path":"Assets/Batch.prefab","path_id":40},
                        "game_object":{
                            "file_path":"Assets/Batch.prefab","path_id":40,
                            "name":"Child added before its parent","active":true,"layer":0,"tag":"Untagged",
                            "transform":{"file_path":"Assets/Batch.prefab","path_id":41},
                            "parent":{"file_path":"Assets/Batch.prefab","path_id":51},
                            "children":[],"components":[]
                        }
                    },
                    {
                        "resolved":true,
                        "target":{"file_path":"Assets/Batch.prefab","path_id":50},
                        "game_object":{
                            "file_path":"Assets/Batch.prefab","path_id":50,
                            "name":"Rejected parent","active":true,"layer":0,"tag":"Untagged",
                            "transform":{"file_path":"Assets/Batch.prefab","path_id":51},
                            "parent":{"file_path":"Assets/Batch.prefab","path_id":11},
                            "children":[],"components":[]
                        }
                    }
                ]
            }
        });
        let mapping = serde_json::json!({
            "mappings":[
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":10},
                 "instance_object":{"file_path":"level0","path_id":100}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":11},
                 "instance_object":{"file_path":"level0","path_id":101}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":40},
                 "instance_object":{"file_path":"level0","path_id":400}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":41},
                 "instance_object":{"file_path":"level0","path_id":401}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":50},
                 "instance_object":{"file_path":"level0","path_id":500}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":51},
                 "instance_object":{"file_path":"level0","path_id":501}}
            ]
        });

        let report = materialize_unity_nested_prefab_overlays(&export, &mapping, &mut scene);

        assert_eq!(scene.len(), 1);
        assert_eq!(scene[0]["path_id"], 400);
        assert_eq!(scene[0]["transform"]["parent"]["path_id"], 501);
        assert_eq!(scene[0]["transform"]["parent_resolved"], false);
        assert_eq!(report["added_game_objects_materialized"], 1);
        assert_eq!(report["fully_materialized"], false);
        assert!(report["unresolved_operations"].as_array().unwrap().iter().any(|operation| {
            operation["hierarchy_edge"] == "parent"
                && operation["reason"] == "added GameObject hierarchy parent target did not materialize"
        }));
    }

    #[test]
    fn reports_added_game_object_child_when_pending_child_is_rejected() {
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":100,"name":"Removed parent",
            "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[]},
            "components":[]
        })];
        let export = serde_json::json!({
            "instance_snapshot": {
                "objects": [],
                "removed_game_objects": [{
                    "target":{"file_path":"Assets/Batch.prefab","path_id":10},
                    "resolved":true
                }],
                "removed_components": [],
                "added_components": [],
                "added_game_objects": [
                    {
                        "resolved":true,
                        "target":{"file_path":"Assets/Batch.prefab","path_id":40},
                        "game_object":{
                            "file_path":"Assets/Batch.prefab","path_id":40,
                            "name":"Parent with deferred child","active":true,"layer":0,"tag":"Untagged",
                            "transform":{"file_path":"Assets/Batch.prefab","path_id":41},
                            "parent":null,
                            "children":[{"file_path":"Assets/Batch.prefab","path_id":51}],
                            "components":[]
                        }
                    },
                    {
                        "resolved":true,
                        "target":{"file_path":"Assets/Batch.prefab","path_id":50},
                        "game_object":{
                            "file_path":"Assets/Batch.prefab","path_id":50,
                            "name":"Rejected child","active":true,"layer":0,"tag":"Untagged",
                            "transform":{"file_path":"Assets/Batch.prefab","path_id":51},
                            "parent":{"file_path":"Assets/Batch.prefab","path_id":11},
                            "children":[],"components":[]
                        }
                    }
                ]
            }
        });
        let mapping = serde_json::json!({
            "mappings":[
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":10},
                 "instance_object":{"file_path":"level0","path_id":100}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":11},
                 "instance_object":{"file_path":"level0","path_id":101}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":40},
                 "instance_object":{"file_path":"level0","path_id":400}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":41},
                 "instance_object":{"file_path":"level0","path_id":401}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":50},
                 "instance_object":{"file_path":"level0","path_id":500}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":51},
                 "instance_object":{"file_path":"level0","path_id":501}}
            ]
        });

        let report = materialize_unity_nested_prefab_overlays(&export, &mapping, &mut scene);

        assert_eq!(scene.len(), 1);
        let added_parent = scene.iter().find(|object| object["path_id"] == 400).unwrap();
        assert_eq!(added_parent["transform"]["children"][0]["path_id"], 501);
        assert_eq!(added_parent["transform"]["children"][0]["target_resolved"], false);
        assert_eq!(report["added_game_objects_materialized"], 1);
        assert_eq!(report["fully_materialized"], false);
        assert!(report["unresolved_operations"].as_array().unwrap().iter().any(|operation| {
            operation["hierarchy_edge"] == "child"
                && operation["reason"] == "added GameObject hierarchy child target did not materialize"
        }));
    }

    #[test]
    fn resolves_added_component_references_independent_of_operation_order() {
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":100,"name":"Owner",
            "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[]},
            "components":[]
        })];
        let export = serde_json::json!({
            "instance_snapshot": {
                "objects": [],
                "removed_game_objects": [],
                "removed_components": [],
                "added_game_objects": [],
                "added_components": [
                    {
                        "resolved": true,
                        "target":{"file_path":"Assets/Batch.prefab","path_id":30},
                        "component":{
                            "file_path":"Assets/Batch.prefab","path_id":30,
                            "owner":{"file_path":"Assets/Batch.prefab","path_id":10},
                            "kind":"MonoBehaviour","enabled":true,"properties":[],
                            "references":[{
                                "property_path":"m_Other",
                                "target_file_path":"Assets/Batch.prefab",
                                "target_path_id":31,"target_resolved":true
                            }]
                        }
                    },
                    {
                        "resolved": true,
                        "target":{"file_path":"Assets/Batch.prefab","path_id":31},
                        "component":{
                            "file_path":"Assets/Batch.prefab","path_id":31,
                            "owner":{"file_path":"Assets/Batch.prefab","path_id":10},
                            "kind":"BoxCollider","enabled":true,"properties":[],"references":[]
                        }
                    }
                ]
            }
        });
        let mapping = serde_json::json!({
            "mappings": [
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":10},
                 "instance_object":{"file_path":"level0","path_id":100}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":30},
                 "instance_object":{"file_path":"level0","path_id":300}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":31},
                 "instance_object":{"file_path":"level0","path_id":301}}
            ]
        });

        let report = materialize_unity_nested_prefab_overlays(&export, &mapping, &mut scene);

        assert_eq!(scene[0]["components"].as_array().unwrap().len(), 2);
        assert_eq!(scene[0]["components"][0]["path_id"], 300);
        assert_eq!(scene[0]["components"][0]["references"][0]["target_file_path"], "level0");
        assert_eq!(scene[0]["components"][0]["references"][0]["target_path_id"], 301);
        assert_eq!(scene[0]["components"][0]["references"][0]["target_resolved"], true);
        assert_eq!(scene[0]["components"][1]["path_id"], 301);
        assert_eq!(report["added_components_materialized"], 2);
        assert_eq!(report["fully_materialized"], true);
        assert_eq!(report["unresolved_operation_count"], 0);
    }

    #[test]
    fn marks_added_component_reference_unresolved_when_pending_component_owner_was_removed() {
        let mut scene = vec![
            serde_json::json!({
                "file_path":"level0","path_id":100,"name":"Surviving owner",
                "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[]},
                "components":[]
            }),
            serde_json::json!({
                "file_path":"level0","path_id":200,"name":"Removed owner",
                "transform":{"file_path":"level0","path_id":201,"parent":null,"children":[]},
                "components":[]
            })
        ];
        let export = serde_json::json!({
            "instance_snapshot": {
                "objects": [],
                "removed_game_objects": [{
                    "resolved":true,
                    "target":{"file_path":"Assets/Batch.prefab","path_id":20}
                }],
                "removed_components": [],
                "added_game_objects": [],
                "added_components": [
                    {
                        "resolved":true,
                        "target":{"file_path":"Assets/Batch.prefab","path_id":30},
                        "component":{
                            "file_path":"Assets/Batch.prefab","path_id":30,
                            "owner":{"file_path":"Assets/Batch.prefab","path_id":10},
                            "kind":"MonoBehaviour","enabled":true,"properties":[],
                            "references":[{
                                "property_path":"m_Other",
                                "target_file_path":"Assets/Batch.prefab",
                                "target_path_id":31,"target_resolved":true
                            }]
                        }
                    },
                    {
                        "resolved":true,
                        "target":{"file_path":"Assets/Batch.prefab","path_id":31},
                        "component":{
                            "file_path":"Assets/Batch.prefab","path_id":31,
                            "owner":{"file_path":"Assets/Batch.prefab","path_id":20},
                            "kind":"BoxCollider","enabled":true,"properties":[],"references":[]
                        }
                    }
                ]
            }
        });
        let mapping = serde_json::json!({
            "mappings": [
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":10},
                 "instance_object":{"file_path":"level0","path_id":100}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":20},
                 "instance_object":{"file_path":"level0","path_id":200}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":30},
                 "instance_object":{"file_path":"level0","path_id":300}},
                {"intermediate_instance_object":{"file_path":"Assets/Batch.prefab","path_id":31},
                 "instance_object":{"file_path":"level0","path_id":301}}
            ]
        });

        let report = materialize_unity_nested_prefab_overlays(&export, &mapping, &mut scene);

        assert_eq!(scene.len(), 1);
        assert_eq!(scene[0]["path_id"], 100);
        assert_eq!(scene[0]["components"].as_array().unwrap().len(), 1);
        assert_eq!(scene[0]["components"][0]["path_id"], 300);
        let reference = &scene[0]["components"][0]["references"][0];
        assert_eq!(reference["target_file_path"], "level0");
        assert_eq!(reference["target_path_id"], 301);
        assert_eq!(reference["target_resolved"], false);
        assert_eq!(report["removed_game_objects_materialized"], 1);
        assert_eq!(report["added_components_materialized"], 1);
        assert_eq!(report["fully_materialized"], false);
        assert!(report["unresolved_operations"].as_array().unwrap().iter().any(|entry| {
            entry["operation"] == "add_component"
                && entry["component"]["path_id"] == 300
                && entry["unresolved_target"]["path_id"] == 301
                && entry["reason"] == "added component reference targets another added component that did not materialize"
        }));
        assert!(report["unresolved_operations"].as_array().unwrap().iter().any(|entry| {
            entry["operation"] == "add_component"
                && entry["target"]["path_id"] == 31
                && entry["reason"] == "added component owner was removed by another operation"
        }));
    }

    #[test]
    fn refuses_added_component_reference_to_target_removed_by_an_earlier_variant() {
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":100,"name":"Owner",
            "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[]},
            "components":[]
        })];
        let removed_target = serde_json::json!({
            "instance_snapshot":{
                "objects":[],"removed_game_objects":[{
                    "resolved":true,"target":{"file_path":"Assets/Base.prefab","path_id":10}
                }],
                "removed_components":[],"added_game_objects":[],"added_components":[]
            }
        });
        let removal_mapping = serde_json::json!({"mappings":[
            {"intermediate_instance_object":{"file_path":"Assets/Base.prefab","path_id":10},
             "instance_object":{"file_path":"level0","path_id":200}}
        ]});
        scene.push(serde_json::json!({
            "file_path":"level0","path_id":200,"name":"Will be removed",
            "transform":{"file_path":"level0","path_id":201,"parent":null,"children":[]},
            "components":[]
        }));
        let removal = materialize_unity_nested_prefab_overlays(
            &removed_target,&removal_mapping,&mut scene
        );
        assert_eq!(removal["removed_game_objects_materialized"],1);
        assert_eq!(scene.len(),1);

        let derived_addition = serde_json::json!({
            "instance_snapshot":{
                "objects":[],"removed_game_objects":[],"removed_components":[],
                "added_game_objects":[],
                "added_components":[{
                    "resolved":true,
                    "target":{"file_path":"Assets/Derived.prefab","path_id":30},
                    "component":{
                        "file_path":"Assets/Derived.prefab","path_id":30,
                        "owner":{"file_path":"Assets/Derived.prefab","path_id":1},
                        "kind":"MonoBehaviour","enabled":true,"properties":[],
                        "references":[{
                            "property_path":"m_Target",
                            "target_file_path":"Assets/Derived.prefab",
                            "target_path_id":10,"target_resolved":true
                        }]
                    }
                }]
            }
        });
        let derived_mapping = serde_json::json!({"mappings":[
            {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":1},
             "instance_object":{"file_path":"level0","path_id":100}},
            {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":30},
             "instance_object":{"file_path":"level0","path_id":300}},
            {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":10},
             "instance_object":{"file_path":"level0","path_id":200}}
        ]});
        let report = materialize_unity_nested_prefab_overlays(
            &derived_addition,&derived_mapping,&mut scene
        );
        assert!(scene[0]["components"].as_array().unwrap().is_empty());
        assert_eq!(report["added_components_materialized"],0);
        assert_eq!(report["fully_materialized"],false);
        assert!(report["unresolved_operations"].as_array().unwrap().iter().any(|entry| {
            entry["operation"] == "add_component"
                && entry["reason"] == "added component contains a reference without a unique scene mapping"
        }));
    }

    #[test]
    fn derived_variant_readds_component_removed_by_base_variant() {
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":100,"name":"Owner",
            "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[]},
            "components":[{
                "file_path":"level0","path_id":200,"owner":{"file_path":"level0","path_id":100},
                "kind":"MeshRenderer","enabled":true,"properties":[],"references":[]
            }]
        })];
        let base_removal = serde_json::json!({
            "instance_snapshot":{
                "objects":[],"removed_game_objects":[],
                "removed_components":[{"resolved":true,"target":{"file_path":"Assets/Base.prefab","path_id":20}}],
                "added_game_objects":[],"added_components":[]
            }
        });
        let base_mapping = serde_json::json!({"mappings":[
            {"intermediate_instance_object":{"file_path":"Assets/Base.prefab","path_id":20},"instance_object":{"file_path":"level0","path_id":200}}
        ]});
        let base_report = materialize_unity_nested_prefab_overlays(&base_removal,&base_mapping,&mut scene);
        assert!(scene[0]["components"].as_array().unwrap().is_empty());
        assert_eq!(base_report["removed_components_materialized"],1);

        let derived_addition = serde_json::json!({
            "instance_snapshot":{
                "objects":[],"removed_game_objects":[],"removed_components":[],
                "added_game_objects":[],
                "added_components":[{
                    "resolved":true,
                    "target":{"file_path":"Assets/Derived.prefab","path_id":30},
                    "component":{
                        "file_path":"Assets/Derived.prefab","path_id":30,
                        "owner":{"file_path":"Assets/Derived.prefab","path_id":10},
                        "kind":"BoxCollider","enabled":true,"properties":[],"references":[]
                    }
                }]
            }
        });
        let derived_mapping = serde_json::json!({"mappings":[
            {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":10},"instance_object":{"file_path":"level0","path_id":100}},
            {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":30},"instance_object":{"file_path":"level0","path_id":200}}
        ]});
        let derived_report = materialize_unity_nested_prefab_overlays(&derived_addition,&derived_mapping,&mut scene);
        assert_eq!(scene[0]["components"].as_array().unwrap().len(),1);
        assert_eq!(scene[0]["components"][0]["path_id"],200);
        assert_eq!(scene[0]["components"][0]["kind"],"BoxCollider");
        assert_eq!(scene[0]["components"][0]["owner"]["path_id"],100);
        assert_eq!(derived_report["added_components_materialized"],1);
        assert_eq!(derived_report["fully_materialized"],true);
    }

    #[test]
    fn derived_variant_restores_surviving_pptr_only_with_an_explicit_composed_mapping() {
        let mut scene = vec![
            serde_json::json!({
                "file_path":"level0","path_id":100,"name":"Original","components":[],
                "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[]}
            }),
            serde_json::json!({
                "file_path":"level0","path_id":200,"name":"Reference owner",
                "transform":{"file_path":"level0","path_id":201,"parent":null,"children":[]},
                "components":[{
                    "file_path":"level0","path_id":202,
                    "references":[{
                        "property_path":"m_Target",
                        "target_file_path":"level0","target_path_id":100,
                        "target_resolved":true
                    }]
                }]
            })
        ];
        let base_removal = serde_json::json!({
            "instance_snapshot":{
                "objects":[],
                "removed_game_objects":[{
                    "resolved":true,
                    "target":{"file_path":"Assets/Base.prefab","path_id":10}
                }],
                "removed_components":[],"added_game_objects":[],"added_components":[]
            }
        });
        let base_mapping = serde_json::json!({"mappings":[
            {"intermediate_instance_object":{"file_path":"Assets/Base.prefab","path_id":10},
             "instance_object":{"file_path":"level0","path_id":100}}
        ]});
        let base_report = materialize_unity_nested_prefab_overlays(
            &base_removal,&base_mapping,&mut scene
        );
        assert_eq!(base_report["fully_materialized"],false);
        assert_eq!(scene[0]["path_id"],200);
        assert_eq!(scene[0]["components"][0]["references"][0]["target_resolved"],false);

        let derived_readd_and_override = serde_json::json!({
            "instance_snapshot":{
                "objects":[{
                    "source_object":{"file_path":"Assets/Derived.prefab","path_id":30},
                    "instance_object":{"file_path":"Assets/Derived.prefab","path_id":30},
                    "class_id":23,
                    "component_overlay":{"applied_properties":[{
                        "property_path":"m_Target",
                        "object_reference":{"file_path":"Assets/Derived.prefab","path_id":20}
                    }]}
                }],
                "removed_game_objects":[],"removed_components":[],
                "added_game_objects":[{
                    "resolved":true,
                    "target":{"file_path":"Assets/Derived.prefab","path_id":20},
                    "game_object":{
                        "file_path":"Assets/Derived.prefab","path_id":20,
                        "name":"Reintroduced by derived","active":true,"layer":0,"tag":"Untagged",
                        "transform":{"file_path":"Assets/Derived.prefab","path_id":21},
                        "local_position":[0.0,0.0,0.0],
                        "local_rotation":[0.0,0.0,0.0,1.0],
                        "local_scale":[1.0,1.0,1.0],
                        "parent":null,"children":[],"components":[]
                    }
                }],
                "added_components":[]
            }
        });
        let derived_mapping = serde_json::json!({"mappings":[
            {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":20},
             "instance_object":{"file_path":"level0","path_id":100}},
            {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":21},
             "instance_object":{"file_path":"level0","path_id":101}},
            {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":30},
             "instance_object":{"file_path":"level0","path_id":202}}
        ]});
        let derived_report = materialize_unity_nested_prefab_overlays(
            &derived_readd_and_override,&derived_mapping,&mut scene
        );
        assert_eq!(scene.len(),2);
        assert_eq!(scene[1]["name"],"Reintroduced by derived");
        assert_eq!(scene[0]["components"][0]["references"][0]["target_file_path"],"level0");
        assert_eq!(scene[0]["components"][0]["references"][0]["target_path_id"],100);
        assert_eq!(scene[0]["components"][0]["references"][0]["target_resolved"],true);
        assert_eq!(derived_report["reference_overrides_applied"],1);
        assert_eq!(derived_report["added_game_objects_materialized"],1);
        assert_eq!(derived_report["fully_materialized"],true);
    }

    #[test]
    fn derived_variant_readds_game_object_removed_by_base_variant() {
        let mut scene = vec![serde_json::json!({
            "file_path":"level0","path_id":100,"name":"Original","components":[],
            "transform":{"file_path":"level0","path_id":101,"parent":null,"children":[]}
        })];
        let base_removal = serde_json::json!({
            "instance_snapshot":{
                "objects":[],
                "removed_game_objects":[{
                    "resolved":true,
                    "target":{"file_path":"Assets/Base.prefab","path_id":10}
                }],
                "removed_components":[],
                "added_game_objects":[],
                "added_components":[]
            }
        });
        let base_mapping = serde_json::json!({"mappings":[
            {"intermediate_instance_object":{"file_path":"Assets/Base.prefab","path_id":10},"instance_object":{"file_path":"level0","path_id":100}}
        ]});
        let base_report = materialize_unity_nested_prefab_overlays(
            &base_removal,&base_mapping,&mut scene
        );
        assert!(scene.is_empty());
        assert_eq!(base_report["removed_game_objects_materialized"],1);

        let derived_addition = serde_json::json!({
            "instance_snapshot":{
                "objects":[],
                "removed_game_objects":[],
                "removed_components":[],
                "added_game_objects":[{
                    "resolved":true,
                    "target":{"file_path":"Assets/Derived.prefab","path_id":20},
                    "game_object":{
                        "file_path":"Assets/Derived.prefab","path_id":20,
                        "name":"Reintroduced by derived","active":true,"layer":0,"tag":"Untagged",
                        "transform":{"file_path":"Assets/Derived.prefab","path_id":21},
                        "local_position":[0.0,0.0,0.0],
                        "local_rotation":[0.0,0.0,0.0,1.0],
                        "local_scale":[1.0,1.0,1.0],
                        "parent":null,"children":[],"components":[]
                    }
                }],
                "added_components":[]
            }
        });
        let derived_mapping = serde_json::json!({"mappings":[
            {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":20},"instance_object":{"file_path":"level0","path_id":100}},
            {"intermediate_instance_object":{"file_path":"Assets/Derived.prefab","path_id":21},"instance_object":{"file_path":"level0","path_id":101}}
        ]});
        let derived_report = materialize_unity_nested_prefab_overlays(
            &derived_addition,&derived_mapping,&mut scene
        );
        assert_eq!(scene.len(),1);
        assert_eq!(scene[0]["name"],"Reintroduced by derived");
        assert_eq!(scene[0]["transform"]["path_id"],101);
        assert_eq!(derived_report["added_game_objects_materialized"],1);
        assert_eq!(derived_report["fully_materialized"],true);
    }

    #[test]
    fn refuses_nested_prefab_scalar_overlay_when_scene_mapping_is_missing() {
        let nested_export = serde_json::json!({
            "instance_snapshot": {"objects":[{
                "instance_object":{"file_path":"assets/character.prefab","path_id":20},
                "class_id":1,
                "object_overlay":{"applied_properties":[
                    {"property_path":"m_Name","value":{"String":"Must not apply"}}
                ]}
            }]}
        });
        let composed = serde_json::json!({"fully_composed":true,"mappings":[]});
        let mut scene = vec![serde_json::json!({"file_path":"level0","path_id":200,"name":"Keep"})];
        let report = materialize_unity_nested_prefab_overlays(&nested_export, &composed, &mut scene);
        assert_eq!(report["scalar_overlays_applied"], 0);
        assert_eq!(report["unresolved_target_count"], 1);
        assert_eq!(report["scalar_overlays_materialized"], false);
        assert_eq!(report["fully_materialized"], false);
        assert_eq!(report["remaining_work"].as_array().unwrap().len(), 1);
        assert_eq!(scene[0]["name"], "Keep");
    }

    #[test]
    fn composes_nested_prefab_mappings_through_the_parent_instance_without_guessing() {
        use reconstruction_analysis::{
            UnityAssetObjectReference as Ref,
            UnityPrefabInstanceNode as Prefab,
            UnityPrefabObjectMapping as Mapping,
        };

        let parent = Prefab {
            file_path: "level0".into(), path_id: 100,
            source_prefab: Some(Ref { file_path: "assets/character.prefab".into(), path_id: 1 }),
            transform_parent: None, modifications: Vec::new(), added_components: Vec::new(),
            added_game_objects: Vec::new(), removed_components: Vec::new(),
            removed_game_objects: Vec::new(), unresolved_references: Vec::new(),
        };
        let nested = Prefab {
            file_path: "assets/character.prefab".into(), path_id: 200,
            source_prefab: Some(Ref { file_path: "assets/weapon.prefab".into(), path_id: 7 }),
            transform_parent: Some(Ref { file_path: "assets/character.prefab".into(), path_id: 30 }),
            modifications: Vec::new(),
            added_components: vec![Ref { file_path: "assets/character.prefab".into(), path_id: 41 }],
            added_game_objects: vec![Ref { file_path: "assets/character.prefab".into(), path_id: 40 }],
            removed_components: Vec::new(), removed_game_objects: Vec::new(),
            unresolved_references: Vec::new(),
        };
        let mappings = vec![
            Mapping {
                instance_object: Ref { file_path: "level0".into(), path_id: 300 },
                source_object: Ref { file_path: "assets/character.prefab".into(), path_id: 30 },
                prefab_instance: Ref { file_path: "level0".into(), path_id: 100 },
                class_id: Some(1),
            },
            Mapping {
                instance_object: Ref { file_path: "assets/character.prefab".into(), path_id: 30 },
                source_object: Ref { file_path: "assets/weapon.prefab".into(), path_id: 7 },
                prefab_instance: Ref { file_path: "assets/character.prefab".into(), path_id: 200 },
                class_id: Some(1),
            },
            Mapping {
                instance_object: Ref { file_path: "level0".into(), path_id: 400 },
                source_object: Ref { file_path: "assets/character.prefab".into(), path_id: 40 },
                prefab_instance: Ref { file_path: "level0".into(), path_id: 100 },
                class_id: Some(1),
            },
            Mapping {
                instance_object: Ref { file_path: "level0".into(), path_id: 401 },
                source_object: Ref { file_path: "assets/character.prefab".into(), path_id: 41 },
                prefab_instance: Ref { file_path: "level0".into(), path_id: 100 },
                class_id: Some(23),
            },
        ];

        let composed = compose_unity_nested_prefab_mappings(&parent, &nested, &mappings);
        assert_eq!(composed["mapping_count"], 1);
        assert_eq!(composed["composed_count"], 3);
        assert_eq!(composed["unresolved_count"], 0);
        assert_eq!(composed["operation_mapping_count"], 2);
        assert_eq!(composed["unresolved_operation_mapping_count"], 0);
        assert_eq!(composed["mappings"][1]["mapping_kind"], "nested_added_operation");
        assert_eq!(composed["mappings"][1]["instance_object"]["path_id"], 400);
        assert_eq!(composed["mappings"][2]["instance_object"]["path_id"], 401);
        assert_eq!(composed["fully_composed"], true);
        assert_eq!(composed["mappings"][0]["source_object"]["path_id"], 7);
        assert_eq!(composed["mappings"][0]["intermediate_instance_object"]["path_id"], 30);
        assert_eq!(composed["mappings"][0]["instance_object"]["path_id"], 300);
        assert_eq!(composed["materialized"], false);

        let ambiguous = vec![
            mappings[0].clone(),
            mappings[0].clone(),
            mappings[1].clone(),
        ];
        let ambiguous_result = compose_unity_nested_prefab_mappings(&parent, &nested, &ambiguous);
        assert_eq!(ambiguous_result["fully_composed"], false);
        assert_eq!(ambiguous_result["composed_count"], 0);
        assert_eq!(ambiguous_result["unresolved_count"], 1);
        assert!(ambiguous_result["unresolved_mappings"][0]["reason"]
            .as_str().unwrap().contains("multiple"));
    }

    #[test]
    fn reconciles_prefab_transform_parent_child_links_and_detects_cycles() {
        let mut objects = vec![
            serde_json::json!({
                "file_path": "level0",
                "path_id": 1,
                "transform": {
                    "path_id": 10,
                    "parent": null,
                    "children": [{"file_path":"level0","path_id":20}]
                }
            }),
            serde_json::json!({
                "file_path": "level0",
                "path_id": 2,
                "transform": {
                    "path_id": 20,
                    "parent": {"file_path":"level0","path_id":10},
                    "children": []
                }
            }),
        ];
        let report = reconcile_unity_scene_transform_hierarchy(&mut objects);
        assert_eq!(report["reconciled"], true);
        assert_eq!(report["parent_child_links_rebuilt"], 1);
        assert_eq!(objects[0]["transform"]["children"].as_array().unwrap().len(), 1);
        assert_eq!(objects[0]["transform"]["children"][0]["path_id"], 20);

        // A parent override must remove the stale edge from the old parent and
        // rebuild the new parent's child list exactly once.
        objects[1]["transform"]["parent"] = serde_json::json!({"file_path":"level0","path_id":30});
        objects.push(serde_json::json!({
            "file_path":"level0","path_id":3,
            "transform":{"path_id":30,"parent":null,"children":[]}
        }));
        let report = reconcile_unity_scene_transform_hierarchy(&mut objects);
        assert_eq!(objects[0]["transform"]["children"].as_array().unwrap().len(), 0);
        assert_eq!(objects[2]["transform"]["children"][0]["path_id"], 20);
        assert_eq!(report["stale_child_edges_removed"], 1);
        assert!(report["warnings"].as_array().unwrap().iter()
            .any(|warning| warning["kind"] == "child_parent_conflict"));

        objects[0]["transform"]["parent"] = serde_json::json!({"file_path":"level0","path_id":30});
        objects[2]["transform"]["parent"] = serde_json::json!({"file_path":"level0","path_id":10});
        let report = reconcile_unity_scene_transform_hierarchy(&mut objects);
        assert!(report["warnings"].as_array().unwrap().iter().any(|warning| warning["kind"] == "transform_parent_cycle"));
        assert_eq!(report["cyclic_transform_count"], 2);
        // The two cyclic edges are not materialized; the non-cyclic child remains attached.
        assert_eq!(report["parent_child_links_rebuilt"], 1);
        assert!(objects[0]["transform"]["children"].as_array().unwrap().is_empty());
        assert_eq!(objects[2]["transform"]["children"][0]["path_id"], 20);
    }

    #[test]
    fn removes_hierarchy_edges_by_removed_transform_identity_not_game_object_path_id() {
        let mut objects = vec![
            serde_json::json!({
                "file_path":"level0","path_id":1,
                "transform":{"file_path":"level0","path_id":10,"parent":null,
                    "children":[
                        {"file_path":"level0","path_id":20},
                        {"file_path":"sharedassets0.assets","path_id":900}
                    ]}
            }),
            serde_json::json!({
                "file_path":"level0","path_id":2,
                "transform":{"file_path":"level0","path_id":30,
                    "parent":{"file_path":"level0","path_id":20},"children":[]}
            })
        ];
        let removed = [("level0".to_owned(), 20_i64)].into_iter().collect();
        let report = prune_unity_removed_transform_links(&mut objects, &removed);

        assert_eq!(report["removed_transform_count"], 1);
        assert_eq!(report["removed_child_edges"], 1);
        assert_eq!(report["cleared_parent_edges"], 1);
        assert_eq!(objects[0]["transform"]["children"], serde_json::json!([
            {"file_path":"sharedassets0.assets","path_id":900}
        ]));
        assert_eq!(objects[1]["transform"]["parent"], serde_json::Value::Null);

        let hierarchy = reconcile_unity_scene_transform_hierarchy(&mut objects);
        assert_eq!(hierarchy["parent_child_links_rebuilt"], 0);
        assert!(objects[0]["transform"]["children"].as_array().unwrap().is_empty()
            || objects[0]["transform"]["children"][0]["path_id"] == 900);
    }

    #[test]
    fn restores_deferred_parent_when_removed_prefab_transform_is_reintroduced() {
        let mut objects = vec![
            serde_json::json!({
                "file_path":"level0","path_id":2,
                "transform":{"file_path":"level0","path_id":30,
                    "parent":{"file_path":"Assets/Base.prefab","path_id":21},"children":[]}
            })
        ];
        let removed = [("assets/base.prefab".to_owned(), 21_i64)].into_iter().collect();
        let pruned = prune_unity_removed_transform_links(&mut objects, &removed);
        assert_eq!(pruned["cleared_parent_edges"], 1);
        assert_eq!(objects[0]["transform"]["parent"], serde_json::Value::Null);
        assert_eq!(objects[0]["transform"]["removed_parent_reference"]["path_id"], 21);

        // Simulate a derived variant reintroducing the parent GameObject/Transform.
        objects.push(serde_json::json!({
            "file_path":"level0","path_id":1,
            "transform":{"file_path":"Assets/Base.prefab","path_id":21,"parent":null,"children":[]}
        }));
        let restored = restore_unity_removed_parent_links(&mut objects);
        assert_eq!(restored["restored_parent_links"], 1);
        assert_eq!(restored["unresolved_parent_link_count"], 0);
        assert_eq!(objects[0]["transform"]["parent"]["path_id"], 21);
        assert!(objects[0]["transform"].get("removed_parent_reference").is_none());

        let hierarchy = reconcile_unity_scene_transform_hierarchy(&mut objects);
        assert_eq!(hierarchy["parent_child_links_rebuilt"], 1);
        assert_eq!(objects[1]["transform"]["children"][0]["path_id"], 30);
    }

    #[test]
    fn refuses_deferred_parent_restoration_when_transform_owner_is_ambiguous() {
        let mut objects = vec![
            serde_json::json!({
                "file_path":"level0","path_id":3,
                "transform":{"file_path":"level0","path_id":31,
                    "parent":{"file_path":"Assets/Base.prefab","path_id":21},"children":[]}
            }),
            serde_json::json!({
                "file_path":"level0","path_id":1,
                "transform":{"file_path":"Assets/Base.prefab","path_id":21,"parent":null,"children":[]}
            }),
            serde_json::json!({
                "file_path":"other.assets","path_id":2,
                "transform":{"file_path":"Assets/Base.prefab","path_id":21,"parent":null,"children":[]}
            })
        ];
        let removed = [("assets/base.prefab".to_owned(), 21_i64)].into_iter().collect();
        prune_unity_removed_transform_links(&mut objects[..1], &removed);
        let restored = restore_unity_removed_parent_links(&mut objects);
        assert_eq!(restored["restored_parent_links"], 0);
        assert_eq!(restored["ambiguous_parent_transform_count"], 1);
        assert_eq!(restored["unresolved_parent_link_count"], 1);
        assert_eq!(objects[0]["transform"]["parent"], serde_json::Value::Null);
        assert_eq!(objects[0]["transform"]["removed_parent_reference"]["path_id"], 21);
    }

    #[test]
    fn preserves_derived_reparenting_away_from_a_removed_base_parent() {
        let mut objects = vec![
            serde_json::json!({
                "file_path":"level0","path_id":2,
                "transform":{"file_path":"level0","path_id":30,
                    "parent":{"file_path":"Assets/Derived.prefab","path_id":41},"children":[]}
            }),
            serde_json::json!({
                "file_path":"level0","path_id":3,
                "transform":{"file_path":"Assets/Derived.prefab","path_id":41,"parent":null,"children":[]}
            })
        ];
        let removed = [("assets/base.prefab".to_owned(), 21_i64)].into_iter().collect();
        let pruned = prune_unity_removed_transform_links(&mut objects, &removed);
        assert_eq!(pruned["cleared_parent_edges"], 0);
        assert!(objects[0]["transform"].get("removed_parent_reference").is_none());

        let restored = restore_unity_removed_parent_links(&mut objects);
        assert_eq!(restored["restored_parent_links"], 0);
        assert_eq!(restored["unresolved_parent_link_count"], 0);
        let hierarchy = reconcile_unity_scene_transform_hierarchy(&mut objects);
        assert_eq!(hierarchy["parent_child_links_rebuilt"], 1);
        assert_eq!(objects[1]["transform"]["children"][0]["path_id"], 30);
    }

    #[test]
    fn keeps_deferred_parent_unresolved_when_removed_transform_is_not_reintroduced() {
        let mut objects = vec![serde_json::json!({
            "file_path":"level0","path_id":2,
            "transform":{"file_path":"level0","path_id":30,
                "parent":{"file_path":"Assets/Base.prefab","path_id":21},"children":[]}
        })];
        let removed = [("assets/base.prefab".to_owned(), 21_i64)].into_iter().collect();
        prune_unity_removed_transform_links(&mut objects, &removed);
        let restored = restore_unity_removed_parent_links(&mut objects);
        assert_eq!(restored["restored_parent_links"], 0);
        assert_eq!(restored["unresolved_parent_link_count"], 1);
        assert_eq!(objects[0]["transform"]["parent"], serde_json::Value::Null);
        assert_eq!(objects[0]["transform"]["removed_parent_reference"]["path_id"], 21);
    }

    #[test]
    fn reconciles_hierarchy_using_externalized_transform_file_identity() {
        let mut objects = vec![
            serde_json::json!({
                "file_path": "level0",
                "path_id": 1,
                "transform": {
                    "file_path": "sharedassets0.assets",
                    "path_id": 100,
                    "parent": null,
                    "children": []
                }
            }),
            serde_json::json!({
                "file_path": "level0",
                "path_id": 2,
                "transform": {
                    "file_path": "sharedassets0.assets",
                    "path_id": 200,
                    "parent": {
                        "file_path": "sharedassets0.assets",
                        "path_id": 100
                    },
                    "children": []
                }
            }),
        ];

        let report = reconcile_unity_scene_transform_hierarchy(&mut objects);

        assert_eq!(report["scene_transform_count"], 2);
        assert_eq!(report["unique_transform_owner_count"], 2);
        assert_eq!(report["ambiguous_transform_owner_count"], 0);
        assert_eq!(report["parent_child_links_rebuilt"], 1);
        assert_eq!(
            objects[0]["transform"]["children"],
            serde_json::json!([{
                "file_path": "sharedassets0.assets",
                "path_id": 200
            }])
        );
        assert!(!report["warnings"].as_array().unwrap().iter().any(|warning| {
            warning["kind"] == "unresolved_parent_transform"
                || warning["kind"] == "ambiguous_parent_transform_owner"
        }));
    }

    #[test]
    fn reports_and_removes_conflicting_reverse_child_edges() {
        let mut objects = vec![
            serde_json::json!({
                "file_path": "level0", "path_id": 1,
                "transform": {
                    "path_id": 10, "parent": null,
                    "children": [{"file_path": "level0", "path_id": 20}]
                }
            }),
            serde_json::json!({
                "file_path": "level0", "path_id": 2,
                "transform": {
                    "path_id": 20,
                    "parent": {"file_path": "level0", "path_id": 30},
                    "children": []
                }
            }),
            serde_json::json!({
                "file_path": "level0", "path_id": 3,
                "transform": {
                    "path_id": 30, "parent": null, "children": []
                }
            }),
        ];
        let report = reconcile_unity_scene_transform_hierarchy(&mut objects);
        assert_eq!(report["stale_child_edges_removed"], 1);
        assert!(objects[0]["transform"]["children"].as_array().unwrap().is_empty());
        assert_eq!(objects[2]["transform"]["children"][0]["path_id"], 20);
        assert!(report["warnings"].as_array().unwrap().iter()
            .any(|warning| warning["kind"] == "child_parent_conflict"));
    }

    #[test]
    fn reconstructs_missing_children_array_from_unique_parent_pointers() {
        let mut objects = vec![
            serde_json::json!({
                "file_path": "level0", "path_id": 1,
                "transform": {"path_id": 10, "parent": null}
            }),
            serde_json::json!({
                "file_path": "level0", "path_id": 2,
                "transform": {
                    "path_id": 20,
                    "parent": {"file_path": "level0", "path_id": 10},
                    "children": []
                }
            }),
        ];

        let report = reconcile_unity_scene_transform_hierarchy(&mut objects);
        assert_eq!(report["parent_child_links_rebuilt"], 1);
        assert_eq!(objects[0]["transform"]["children"][0]["file_path"], "level0");
        assert_eq!(objects[0]["transform"]["children"][0]["path_id"], 20);
        assert!(!report["warnings"].as_array().unwrap().iter()
            .any(|warning| warning["kind"] == "missing_children_array"));
    }

    #[test]
    fn preserves_child_edges_when_the_child_parent_metadata_is_missing() {
        let mut objects = vec![
            serde_json::json!({
                "file_path": "level0", "path_id": 1,
                "transform": {
                    "path_id": 10, "parent": null,
                    "children": [{"file_path": "level0", "path_id": 20}]
                }
            }),
            serde_json::json!({
                "file_path": "level0", "path_id": 2,
                "transform": {"path_id": 20, "children": []}
            }),
        ];

        let report = reconcile_unity_scene_transform_hierarchy(&mut objects);
        assert_eq!(report["parent_child_links_rebuilt"], 0);
        assert_eq!(objects[0]["transform"]["children"].as_array().unwrap().len(), 1);
        assert_eq!(objects[0]["transform"]["children"][0]["path_id"], 20);
    }

    #[test]
    fn refuses_to_guess_when_a_transform_has_multiple_game_object_owners() {
        let mut objects = vec![
            serde_json::json!({
                "file_path": "level0", "path_id": 1,
                "transform": {
                    "path_id": 10, "parent": null,
                    "children": [{"file_path": "level0", "path_id": 11}]
                }
            }),
            serde_json::json!({
                "file_path": "level0", "path_id": 2,
                "transform": {
                    "path_id": 11,
                    "parent": {"file_path": "level0", "path_id": 10},
                    "children": [{"file_path": "level0", "path_id": 10}]                }
            }),
            serde_json::json!({
                "file_path": "level0", "path_id": 3,
                "transform": {"path_id": 10, "parent": null, "children": []}
            }),
        ];

        let report = reconcile_unity_scene_transform_hierarchy(&mut objects);
        assert_eq!(report["unique_transform_owner_count"], 1);
        assert_eq!(report["ambiguous_transform_owner_count"], 1);
        let warnings = report["warnings"].as_array().unwrap();
        assert!(warnings.iter().any(|warning| warning["kind"] == "ambiguous_transform_owner"));
        assert!(warnings.iter().any(|warning| warning["kind"] == "ambiguous_parent_transform_owner"));
        // No new parent/child edge is invented while the parent owner is ambiguous.
        assert_eq!(report["parent_child_links_rebuilt"], 0);
        // Existing references are retained because the data is ambiguous, not proven stale.        assert_eq!(objects[0]["transform"]["children"][0]["path_id"], 11);
        assert!(objects[2]["transform"]["children"].as_array().unwrap().is_empty());
        assert_eq!(objects[1]["transform"]["children"][0]["path_id"], 10);
        assert_eq!(objects[1]["transform"]["parent"]["path_id"], 10);
    }

    #[test]
    fn merges_prefab_game_object_and_transform_overrides_into_scene_export() {
        use reconstruction_analysis::{
            UnityAssetGraph as Graph, UnityAssetObjectNode as ObjectNode,
            UnityAssetObjectReference as Ref, UnityGameObjectHierarchyNode as GameObject,
            UnityPrefabInstanceNode as Prefab, UnityPrefabModification as Modification,
            UnityPrefabObjectMapping as Mapping,
        };
        use reconstruction_formats::UnityScalarValue as Scalar;
        let source_go = Ref { file_path: "sharedassets0.assets".into(), path_id: 1 };
        let source_transform = Ref { file_path: "sharedassets0.assets".into(), path_id: 2 };
        let instance_go = Ref { file_path: "level0".into(), path_id: 11 };
        let instance_transform = Ref { file_path: "level0".into(), path_id: 12 };
        let added_go_ref = Ref { file_path: "level0".into(), path_id: 22 };
        let added_transform_ref = Ref { file_path: "level0".into(), path_id: 23 };
        let prefab_ref = Ref { file_path: "level0".into(), path_id: 99 };
        let prefab = Prefab {
            file_path: "level0".into(), path_id: 99, source_prefab: None,
            transform_parent: None,
            modifications: vec![
                Modification {
                    target: Some(source_go.clone()), property_path: Some("m_Name".into()),
                    value: Some(Scalar::String("Overridden".into())), object_reference: None,
                },
                Modification {
                    target: Some(source_transform.clone()), property_path: Some("m_LocalPosition.x".into()),
                    value: Some(Scalar::Float(42.0)), object_reference: None,
                },
            ],
            added_components: Vec::new(), added_game_objects: vec![added_go_ref.clone()],
            removed_components: Vec::new(), removed_game_objects: Vec::new(),
            unresolved_references: Vec::new(),
        };
        let mappings = vec![
            Mapping {
                instance_object: instance_go.clone(), source_object: source_go,
                prefab_instance: prefab_ref.clone(), class_id: Some(1),
            },
            Mapping {
                instance_object: instance_transform.clone(), source_object: source_transform,
                prefab_instance: prefab_ref, class_id: Some(4),
            },
        ];
        let game_object = GameObject {
            file_path: "level0".into(), path_id: 11,
            transform: Some(instance_transform.clone()), components: Vec::new(),
            parent: None, children: Vec::new(), name: Some("Original".into()),
            layer: Some(0), tag: Some("Untagged".into()), active: Some(true),
            scene_file: Some("level0".into()), local_position: Some([0.0, 0.0, 0.0]),
            local_rotation: Some([0.0, 0.0, 0.0, 1.0]), local_scale: Some([1.0, 1.0, 1.0]),
        };
        let added_game_object = GameObject {
            file_path: "level0".into(), path_id: 22,
            transform: Some(added_transform_ref), components: Vec::new(),
            parent: Some(instance_transform.clone()), children: Vec::new(),
            name: Some("Added child".into()), layer: Some(0), tag: Some("Untagged".into()),
            active: Some(true), scene_file: None, local_position: Some([1.0, 0.0, 0.0]),
            local_rotation: Some([0.0, 0.0, 0.0, 1.0]), local_scale: Some([1.0, 1.0, 1.0]),
        };
        let object_node = |reference: &Ref, class_id: i32, type_name: &str| ObjectNode {
            file_path: reference.file_path.clone(), path_id: reference.path_id,
            class_id: Some(class_id), type_index: 0, type_name: Some(type_name.into()),
            script_type_index: None, script_id: None, type_tree_format_version: None,
            payload_offset: 0, payload_size: 0, properties: Vec::new(),
        };        let graph = Graph {
            files: Vec::new(), objects: vec![
                object_node(&instance_go, 1, "GameObject"),
                object_node(&instance_transform, 4, "Transform"),
                object_node(&added_go_ref, 1, "GameObject"),
                object_node(&Ref { file_path: "level0".into(), path_id: 23 }, 4, "Transform"),
                object_node(&Ref { file_path: "level0".into(), path_id: 99 }, 1001, "PrefabInstance"),
            ],
            dependencies: Vec::new(), object_dependencies: Vec::new(),
            game_objects: vec![game_object, added_game_object], components: Vec::new(),
            scene_roots: Vec::new(), prefab_instances: vec![prefab],
            prefab_object_mappings: mappings, resources: Vec::new(),
            hierarchy_warnings: Vec::new(), warnings: Vec::new(),
        };
        let exported = build_unity_scene_export(&graph);
        let scene = &exported["scenes"][0];
        let objects = scene["game_objects"].as_array().unwrap();
        assert_eq!(objects.len(), 2);
        let parent = objects.iter().find(|value| value["path_id"] == 11).unwrap();
        assert_eq!(parent["name"], "Overridden");
        assert_eq!(parent["transform"]["local_position"][0], 42.0);
        assert_eq!(parent["transform"]["children"][0]["path_id"], 23);
        let added = objects.iter().find(|value| value["path_id"] == 22).unwrap();
        assert_eq!(added["name"], "Added child");
        assert_eq!(added["transform"]["parent"]["path_id"], 12);
        assert_eq!(scene["prefab_instance_merge"]["applied_prefab_instances"], 1);
        assert_eq!(scene["prefab_instance_merge"]["merged_added_game_objects"], 1);
        assert_eq!(scene["prefab_instance_merge"]["fully_materialized"], false);
    }
    #[test]
    fn resolves_audio_resource_stream_metadata_and_legacy_fallback() {
        let resource = |properties| UnityResourceNode {
            file_path: "Data/sharedassets0.assets".into(),
            path_id: 7,
            class_id: 83,
            kind: reconstruction_analysis::UnityResourceKind::AudioClip,
            type_name: Some("AudioClip".into()),
            payload_offset: 0,
            payload_size: 0,
            properties,
            references: Vec::new(),
        };
        let modern = resource(vec![
            reconstruction_formats::UnityObjectProperty {
                property_path: "m_Resource.m_Source".into(),
                value: reconstruction_formats::UnityScalarValue::String("sharedassets0.resource".into()),
            },
            reconstruction_formats::UnityObjectProperty {
                property_path: "m_Resource.m_Offset".into(),
                value: reconstruction_formats::UnityScalarValue::Unsigned(128),
            },
            reconstruction_formats::UnityObjectProperty {
                property_path: "m_Resource.m_Size".into(),
                value: reconstruction_formats::UnityScalarValue::Unsigned(4096),
            },
        ]);
        assert_eq!(
            unity_external_stream_metadata(&modern),
            (Some("sharedassets0.resource".into()), Some(128), Some(4096))
        );

        let legacy = resource(vec![
            reconstruction_formats::UnityObjectProperty {
                property_path: "m_StreamData.path".into(),
                value: reconstruction_formats::UnityScalarValue::String("legacy.resource".into()),
            },
            reconstruction_formats::UnityObjectProperty {
                property_path: "m_StreamData.offset".into(),
                value: reconstruction_formats::UnityScalarValue::Signed(64),
            },
            reconstruction_formats::UnityObjectProperty {
                property_path: "m_StreamData.size".into(),
                value: reconstruction_formats::UnityScalarValue::Signed(2048),
            },
        ]);
        assert_eq!(
            unity_external_stream_metadata(&legacy),
            (Some("legacy.resource".into()), Some(64), Some(2048))
        );
    }


    #[test]
    fn writes_pcm_wav_header_and_payload() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("reconstruction-audio-{nonce}.wav"));
        write_pcm_wav(&path, &[1, 2, 3, 4], 2, 44_100, 16).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert_eq!(&bytes[..4], b"RIFF");
        assert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()), 40);
        assert_eq!(&bytes[8..16], b"WAVEfmt ");
        assert_eq!(u16::from_le_bytes(bytes[22..24].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(bytes[24..28].try_into().unwrap()), 44_100);
        assert_eq!(u16::from_le_bytes(bytes[32..34].try_into().unwrap()), 4);
        assert_eq!(&bytes[36..40], b"data");
        assert_eq!(&bytes[44..], &[1, 2, 3, 4]);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_incomplete_pcm_sample_frames() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("reconstruction-audio-invalid-{nonce}.wav"));
        assert!(write_pcm_wav(&path, &[1, 2, 3], 2, 44_100, 16).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn writes_top_left_tga_with_bgra_pixels() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("reconstruction-texture-{nonce}.tga"));
        write_tga(&path, 1, 1, &[1, 2, 3, 4]).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.len(), 22);
        assert_eq!(bytes[2], 2);
        assert_eq!(&bytes[12..16], &[1, 0, 1, 0]);
        assert_eq!(bytes[16], 32);
        assert_eq!(bytes[17], 0x28);
        assert_eq!(&bytes[18..22], &[3, 2, 1, 4]);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn tga_writer_does_not_overwrite_existing_files() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("reconstruction-texture-existing-{nonce}.tga"));
        fs::write(&path, b"preserve").unwrap();
        assert!(write_tga(&path, 1, 1, &[1, 2, 3, 4]).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"preserve");
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn writes_valid_rgba8_png_chunks_and_pixel_stream() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("reconstruction-texture-{nonce}.png"));
        write_png(&path, 1, 1, &[1, 2, 3, 4]).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(u32::from_be_bytes(bytes[8..12].try_into().unwrap()), 13);
        assert_eq!(&bytes[12..16], b"IHDR");
        assert_eq!(u32::from_be_bytes(bytes[16..20].try_into().unwrap()), 1);
        assert_eq!(u32::from_be_bytes(bytes[20..24].try_into().unwrap()), 1);
        assert_eq!(&bytes[24..29], &[8, 6, 0, 0, 0]);

        let mut offset = 8;
        let mut chunks = Vec::new();
        while offset < bytes.len() {
            let length = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            let kind = &bytes[offset + 4..offset + 8];
            let data_start = offset + 8;
            let data_end = data_start + length;
            let crc_end = data_end + 4;
            let mut crc = 0xFFFF_FFFF_u32;
            for byte in bytes[offset + 4..data_end].iter() {
                crc ^= u32::from(*byte);
                for _ in 0..8 {
                    crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
                }
            }
            assert_eq!(u32::from_be_bytes(bytes[data_end..crc_end].try_into().unwrap()), !crc);
            chunks.push((kind.to_vec(), bytes[data_start..data_end].to_vec()));
            offset = crc_end;
        }
        assert_eq!(chunks.iter().map(|(kind, _)| kind.as_slice()).collect::<Vec<_>>(), vec![b"IHDR".as_slice(), b"IDAT".as_slice(), b"IEND".as_slice()]);
        let idat = &chunks[1].1;
        assert_eq!(&idat[..2], &[0x78, 0x01]);
        assert_eq!(&idat[2..12], &[1, 5, 0, 250, 255, 0, 1, 2, 3, 4]);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn reconnects_added_game_objects_by_transform_identity_and_is_idempotent() {
        let mut objects = vec![
            serde_json::json!({
                "file_path":"level0","path_id":10,
                "transform":{"file_path":"level0","path_id":100,"parent":null,"children":[]}
            }),
            serde_json::json!({
                "file_path":"level0","path_id":20,"prefab_instance_path_id":900,
                "transform":{
                    "file_path":"level0","path_id":200,
                    "parent":{"file_path":"level0","path_id":100},"children":[]
                }
            }),
        ];

        let (roots, unresolved) = reconnect_unity_added_game_object_parent_links(&mut objects);
        assert!(roots.is_empty());
        assert!(unresolved.is_empty());
        assert_eq!(objects[0]["transform"]["children"].as_array().unwrap().len(), 1);
        assert_eq!(objects[0]["transform"]["children"][0]["path_id"], 200);
        assert_ne!(objects[0]["transform"]["children"][0]["path_id"], 20);

        let _ = reconnect_unity_added_game_object_parent_links(&mut objects);
        assert_eq!(objects[0]["transform"]["children"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn reconnects_added_game_objects_when_parent_transform_is_in_another_asset() {
        let mut objects = vec![
            serde_json::json!({
                "file_path":"level0","path_id":10,
                "transform":{
                    "file_path":"sharedassets0.assets","path_id":100,
                    "parent":null,"children":[]
                }
            }),
            serde_json::json!({
                "file_path":"level0","path_id":20,"prefab_instance_path_id":900,
                "transform":{
                    "file_path":"level0","path_id":200,
                    "parent":{"file_path":"sharedassets0.assets","path_id":100},
                    "children":[]
                }
            }),
        ];

        let (roots, unresolved) = reconnect_unity_added_game_object_parent_links(&mut objects);
        assert!(roots.is_empty());
        assert!(unresolved.is_empty());
        assert_eq!(
            objects[0]["transform"]["children"][0],
            serde_json::json!({"file_path":"level0","path_id":200})
        );
    }

    #[test]
    fn refuses_ambiguous_added_game_object_parent_transform_owners() {
        let mut objects = vec![
            serde_json::json!({
                "file_path":"level0","path_id":10,
                "transform":{"file_path":"level0","path_id":100,"parent":null,"children":[]}
            }),
            serde_json::json!({
                "file_path":"level0","path_id":11,
                "transform":{"file_path":"level0","path_id":100,"parent":null,"children":[]}
            }),
            serde_json::json!({
                "file_path":"level0","path_id":20,"prefab_instance_path_id":900,
                "transform":{
                    "file_path":"level0","path_id":200,
                    "parent":{"file_path":"level0","path_id":100},"children":[]
                }
            }),
        ];

        let (roots, unresolved) = reconnect_unity_added_game_object_parent_links(&mut objects);
        assert!(roots.is_empty());
        assert_eq!(unresolved.len(), 1);
        assert!(unresolved[0]["reason"].as_str().unwrap().contains("multiple"));
        assert!(objects[0]["transform"]["children"].as_array().unwrap().is_empty());
        assert!(objects[1]["transform"]["children"].as_array().unwrap().is_empty());
    }

    #[test]
    fn exports_scene_roots_and_game_object_hierarchy() {
        let reference = reconstruction_analysis::UnityAssetObjectReference {
            file_path: "level0".into(),
            path_id: 12,
        };
        let graph = reconstruction_analysis::UnityAssetGraph {
            files: Vec::new(),
            objects: Vec::new(),
            dependencies: Vec::new(),
            object_dependencies: Vec::new(),
            game_objects: vec![reconstruction_analysis::UnityGameObjectHierarchyNode {
                file_path: "level0".into(),
                path_id: 34,
                transform: Some(reference.clone()),
                components: Vec::new(),
                parent: None,
                children: Vec::new(),
                name: Some("Root".into()),
                layer: Some(0),
                tag: Some("Untagged".into()),
                active: Some(true),
                scene_file: Some("level0".into()),
                local_position: Some([1.0, 2.0, 3.0]),
                local_rotation: Some([0.0, 0.0, 0.0, 1.0]),
                local_scale: Some([1.0, 1.0, 1.0]),
            }],
            components: Vec::new(),
            scene_roots: vec![reconstruction_analysis::UnitySceneRootNode {
                scene_file: "level0".into(),
                scene_roots_path_id: 77,
                root_transforms: vec![reference],
                root_game_objects: vec![reconstruction_analysis::UnityAssetObjectReference {
                    file_path: "level0".into(),
                    path_id: 34,
                }],
                unresolved_roots: Vec::new(),
            }],
            prefab_instances: Vec::new(),
            prefab_object_mappings: Vec::new(),
            resources: Vec::new(),
            hierarchy_warnings: Vec::new(),
            warnings: Vec::new(),
        };
        let exported = build_unity_scene_export(&graph);
        assert_eq!(exported["scenes"].as_array().unwrap().len(), 1);
        assert_eq!(exported["scenes"][0]["roots"].as_array().unwrap().len(), 1);
        assert_eq!(exported["scenes"][0]["game_objects"][0]["name"], "Root");
        assert_eq!(exported["game_object_count"], 1);
    }

    #[test]
    fn attributes_shared_asset_prefab_to_scene_by_transform_parent() {
        let transform = reconstruction_analysis::UnityAssetObjectReference {
            file_path: "sharedassets0.assets".into(),
            path_id: 501,
        };
        let graph = reconstruction_analysis::UnityAssetGraph {
            files: Vec::new(), objects: Vec::new(), dependencies: Vec::new(),
            object_dependencies: Vec::new(),
            game_objects: vec![reconstruction_analysis::UnityGameObjectHierarchyNode {
                file_path: "sharedassets0.assets".into(), path_id: 500,
                transform: Some(transform.clone()), components: Vec::new(),
                parent: None, children: Vec::new(), name: Some("PrefabOwner".into()),
                layer: None, tag: None, active: Some(true), scene_file: Some("level2".into()),
                local_position: None, local_rotation: None, local_scale: None,
            }],
            components: Vec::new(), scene_roots: Vec::new(),
            prefab_instances: vec![reconstruction_analysis::UnityPrefabInstanceNode {
                file_path: "sharedassets0.assets".into(), path_id: 900,
                source_prefab: None, transform_parent: Some(reconstruction_analysis::UnityAssetObjectReference {
                    file_path: "./SHAREDASSETS0.assets".into(), path_id: 501,
                }),
                modifications: Vec::new(), added_components: Vec::new(),
                added_game_objects: Vec::new(), removed_components: Vec::new(),
                removed_game_objects: Vec::new(), unresolved_references: Vec::new(),
            }],
            prefab_object_mappings: Vec::new(),
            resources: Vec::new(), hierarchy_warnings: Vec::new(), warnings: Vec::new(),
        };
        let exported = build_unity_scene_export(&graph);
        assert_eq!(exported["scenes"].as_array().unwrap().len(), 1);
        assert_eq!(exported["scenes"][0]["file_path"], "level2");
        assert_eq!(exported["scenes"][0]["prefab_instances"].as_array().unwrap().len(), 1);
        assert_eq!(exported["scenes"][0]["prefab_instances"][0]["path_id"], 900);
        assert_eq!(exported["game_object_count"], 1);
    }

    #[test]
    fn does_not_guess_scene_for_shared_prefab_with_ambiguous_parent() {
        let transform = reconstruction_analysis::UnityAssetObjectReference {
            file_path: "sharedassets0.assets".into(), path_id: 501,
        };
        let make_object = |path_id, scene: &str| reconstruction_analysis::UnityGameObjectHierarchyNode {
            file_path: "sharedassets0.assets".into(), path_id,
            transform: Some(transform.clone()), components: Vec::new(),
            parent: None, children: Vec::new(), name: None, layer: None,
            tag: None, active: None, scene_file: Some(scene.into()),
            local_position: None, local_rotation: None, local_scale: None,
        };
        let graph = reconstruction_analysis::UnityAssetGraph {
            files: Vec::new(), objects: Vec::new(), dependencies: Vec::new(),
            object_dependencies: Vec::new(),
            game_objects: vec![make_object(500, "level1"), make_object(502, "level2")],
            components: Vec::new(), scene_roots: Vec::new(),
            prefab_instances: vec![reconstruction_analysis::UnityPrefabInstanceNode {
                file_path: "sharedassets0.assets".into(), path_id: 900,
                source_prefab: None, transform_parent: Some(transform),
                modifications: Vec::new(), added_components: Vec::new(),
                added_game_objects: Vec::new(), removed_components: Vec::new(),
                removed_game_objects: Vec::new(), unresolved_references: Vec::new(),
            }],
            prefab_object_mappings: Vec::new(),
            resources: Vec::new(), hierarchy_warnings: Vec::new(), warnings: Vec::new(),
        };
        let exported = build_unity_scene_export(&graph);
        assert_eq!(exported["scenes"].as_array().unwrap().len(), 2);
        assert!(exported["scenes"].as_array().unwrap().iter()
            .all(|scene| scene["prefab_instances"].as_array().unwrap().is_empty()));
    }

    #[test]
    fn applies_prefab_scalar_overrides_to_instance_local_component_copy() {
        let owner = reconstruction_analysis::UnityAssetObjectReference {
            file_path: "level0".into(), path_id: 10,
        };
        let target = reconstruction_analysis::UnityAssetObjectReference {
            file_path: "sharedassets0.assets".into(), path_id: 501,
        };
        let component = reconstruction_analysis::UnityComponentNode {
            file_path: target.file_path.clone(), path_id: target.path_id,
            owner: owner.clone(), class_id: Some(23), type_name: Some("MeshRenderer".into()),
            kind: "MeshRenderer".into(), enabled: Some(true),
            properties: vec![reconstruction_formats::UnityObjectProperty {
                property_path: "m_Enabled".into(),
                value: reconstruction_formats::UnityScalarValue::Bool(true),
            }],
            references: vec![reconstruction_analysis::UnityAssetObjectDependency {
                source_file: target.file_path.clone(), source_path_id: target.path_id,
                property_path: "m_Materials.Array.data[0]".into(), target_file_id: 1,
                target_file_path: Some("sharedassets0.assets".into()), target_path_id: 600,
                target_resolved: true,
            }],
        };
        let mut instance_component = component.clone();
        instance_component.file_path = "level0".into();
        instance_component.path_id = 502;
        instance_component.owner.file_path = "level0".into();
        instance_component.owner.path_id = 10;
        instance_component.references[0].source_file = "level0".into();
        instance_component.references[0].source_path_id = 502;
        let prefab = reconstruction_analysis::UnityPrefabInstanceNode {
            file_path: "level0".into(), path_id: 900,
            source_prefab: None, transform_parent: None,
            modifications: vec![
                reconstruction_analysis::UnityPrefabModification {
                    target: Some(target.clone()),
                    property_path: Some("m_Enabled".into()),
                    value: Some(reconstruction_formats::UnityScalarValue::Bool(false)),
                    object_reference: None,
                },
                reconstruction_analysis::UnityPrefabModification {
                    target: Some(target.clone()),
                    property_path: Some("m_Materials.Array.data[0]".into()),
                    value: None,
                    object_reference: Some(reconstruction_analysis::UnityAssetObjectReference {
                        file_path: "sharedassets0.assets".into(), path_id: 700,
                    }),
                },
            ],
            added_components: Vec::new(), added_game_objects: Vec::new(),
            removed_components: Vec::new(), removed_game_objects: Vec::new(),
            unresolved_references: Vec::new(),
        };
        let indexed_objects = vec![
            reconstruction_analysis::UnityAssetObjectNode {
                file_path: "sharedassets0.assets".into(), path_id: 700,
                class_id: Some(21), type_index: 0, type_name: Some("Material".into()),
                script_type_index: None, script_id: None, type_tree_format_version: None,
                payload_offset: 0, payload_size: 0, properties: Vec::new(),
            },
        ];
        let mappings = vec![reconstruction_analysis::UnityPrefabObjectMapping {
            instance_object: reconstruction_analysis::UnityAssetObjectReference {
                file_path: "level0".into(), path_id: 502,
            },
            source_object: target.clone(),
            prefab_instance: reconstruction_analysis::UnityAssetObjectReference {
                file_path: "level0".into(), path_id: 900,
            },
            class_id: Some(23),
        }];
        let exported = build_unity_prefab_instance_export(
            &prefab, &[component.clone(), instance_component.clone()], &[], &indexed_objects, &mappings
        );
        assert_eq!(exported["component_overlays"].as_array().unwrap().len(), 1);
        assert_eq!(exported["component_overlays"][0]["target"]["path_id"], 502);
        assert_eq!(exported["component_overlays"][0]["source_target"]["path_id"], 501);
        assert_eq!(exported["component_overlays"][0]["source_to_instance_mapping"]["instance_object"]["path_id"], 502);
        assert_eq!(exported["component_overlays"][0]["component"]["properties"][0]["value"], serde_json::json!({"Bool":false}));
        assert_eq!(exported["component_overlays"][0]["component"]["enabled"], false);
        assert_eq!(exported["component_overlays"][0]["applied_properties"].as_array().unwrap().len(), 2);
        assert_eq!(exported["component_overlays"][0]["reference_overrides"][0]["resolved"], true);
        assert_eq!(exported["component_overlays"][0]["reference_overrides"][0]["applied"], true);
        assert_eq!(exported["component_overlays"][0]["reference_overrides"][0]["target_object"]["class_id"], 21);
        assert_eq!(exported["component_overlays"][0]["component"]["references"][0]["target_path_id"], 700);
        assert_eq!(exported["component_overlays"][0]["component"]["references"][0]["target_resolved"], true);
        assert!(exported["unapplied_overrides"].as_array().unwrap().is_empty());
        // Both shared source data and the indexed instance input remain unchanged.
        assert_eq!(component.properties[0].value, reconstruction_formats::UnityScalarValue::Bool(true));
        assert_eq!(component.references[0].target_path_id, 600);
        assert_eq!(instance_component.references[0].target_path_id, 600);
    }

    #[test]
    fn applies_prefab_game_object_and_transform_overrides_to_instance_copy() {
        use reconstruction_analysis::{UnityAssetObjectReference as Ref, UnityGameObjectHierarchyNode as GameObject, UnityPrefabInstanceNode as Prefab, UnityPrefabModification as Modification};
        use reconstruction_formats::UnityScalarValue as Scalar;
        let file = "sharedassets0.assets".to_string();
        let transform_ref = Ref { file_path: file.clone(), path_id: 21 };
        let game_object = GameObject {
            file_path: file.clone(), path_id: 20,
            transform: Some(transform_ref.clone()),
            components: vec![Ref { file_path: file.clone(), path_id: 22 }],
            parent: None, children: Vec::new(), name: Some("Original".into()),
            layer: Some(0), tag: Some("Untagged".into()), active: Some(true),
            scene_file: None, local_position: Some([0.0, 1.0, 2.0]),
            local_rotation: Some([0.0, 0.0, 0.0, 1.0]), local_scale: Some([1.0, 1.0, 1.0]),
        };
        let mut instance_game_object = game_object.clone();
        instance_game_object.file_path = "level0".into();
        instance_game_object.path_id = 30;
        instance_game_object.transform = Some(Ref { file_path: "level0".into(), path_id: 31 });
        instance_game_object.components = vec![Ref { file_path: "level0".into(), path_id: 32 }];
        instance_game_object.children = vec![Ref { file_path: "level0".into(), path_id: 40 }];
        let prefab = Prefab {
            file_path: "level0".into(), path_id: 900,
            source_prefab: None, transform_parent: None,
            modifications: vec![
                Modification {
                    target: Some(Ref { file_path: file.clone(), path_id: 20 }),
                    property_path: Some("m_Name".into()),
                    value: Some(Scalar::String("Instance name".into())), object_reference: None,
                },
                Modification {
                    target: Some(transform_ref.clone()),
                    property_path: Some("m_LocalPosition.x".into()),
                    value: Some(Scalar::Float(12.5)), object_reference: None,
                },
                Modification {
                    target: Some(transform_ref.clone()),
                    property_path: Some("m_Father".into()),
                    value: None,
                    object_reference: Some(Ref { file_path: "level0".into(), path_id: 41 }),
                },
                Modification {
                    target: Some(transform_ref),
                    property_path: Some("m_Children.Array.data[0]".into()),
                    value: None,
                    object_reference: Some(Ref { file_path: "level0".into(), path_id: 41 }),
                },
                Modification {
                    target: Some(Ref { file_path: file.clone(), path_id: 20 }),
                    property_path: Some("m_Component.Array.data[0].component".into()),
                    value: None,
                    object_reference: Some(Ref { file_path: "level0".into(), path_id: 55 }),
                },
            ],
            added_components: Vec::new(), added_game_objects: Vec::new(),
            removed_components: Vec::new(), removed_game_objects: Vec::new(),
            unresolved_references: Vec::new(),
        };
        let mappings = vec![
            reconstruction_analysis::UnityPrefabObjectMapping {
                instance_object: Ref { file_path: "level0".into(), path_id: 30 },
                source_object: Ref { file_path: file.clone(), path_id: 20 },
                prefab_instance: Ref { file_path: "level0".into(), path_id: 900 },
                class_id: Some(1),
            },
            reconstruction_analysis::UnityPrefabObjectMapping {
                instance_object: Ref { file_path: "level0".into(), path_id: 31 },
                source_object: Ref { file_path: file.clone(), path_id: 21 },
                prefab_instance: Ref { file_path: "level0".into(), path_id: 900 },
                class_id: Some(4),
            },
        ];
        let indexed_objects = vec![
            reconstruction_analysis::UnityAssetObjectNode {
                file_path: "level0".into(), path_id: 41, class_id: Some(4),
                type_index: 0, type_name: Some("Transform".into()),
                script_type_index: None, script_id: None, type_tree_format_version: None,
                payload_offset: 0, payload_size: 0, properties: Vec::new(),
            },
            reconstruction_analysis::UnityAssetObjectNode {
                file_path: "level0".into(), path_id: 55, class_id: Some(23),
                type_index: 0, type_name: Some("MeshRenderer".into()),
                script_type_index: None, script_id: None, type_tree_format_version: None,
                payload_offset: 0, payload_size: 0, properties: Vec::new(),
            },
        ];
        let exported = build_unity_prefab_instance_export(
            &prefab, &[], &[instance_game_object.clone()], &indexed_objects, &mappings
        );
        let overlays = exported["object_overlays"].as_array().unwrap();
        assert_eq!(overlays.len(), 2);
        assert!(overlays.iter().all(|entry| entry["target"]["file_path"] == "level0"));
        let go = overlays.iter().find(|entry| entry["object_kind"] == "game_object").unwrap();
        assert_eq!(go["instance_state"]["name"], "Instance name");
        assert_eq!(go["instance_state"]["components"][0]["path_id"], 55);
        assert_eq!(go["reference_overrides"][0]["applied"], true);
        let transform = overlays.iter().find(|entry| entry["object_kind"] == "transform").unwrap();
        assert_eq!(transform["instance_state"]["local_position"][0], 12.5);
        assert_eq!(transform["instance_state"]["parent"]["path_id"], 41);
        assert_eq!(transform["instance_state"]["children"][0]["path_id"], 41);
        assert!(transform["reference_overrides"].as_array().unwrap().iter().all(|value| value["applied"] == true));
        assert!(exported["unapplied_overrides"].as_array().unwrap().is_empty());
        // Instance overlays are copies: the shared hierarchy remains unchanged.
        assert_eq!(game_object.name.as_deref(), Some("Original"));
        assert_eq!(game_object.local_position, Some([0.0, 1.0, 2.0]));
    }

    #[test]
    fn exports_resolved_prefab_add_remove_operations_without_mutating_sources() {
        use reconstruction_analysis::{UnityAssetObjectReference as Ref, UnityComponentNode as Component, UnityGameObjectHierarchyNode as GameObject, UnityPrefabInstanceNode as Prefab};
        let added_go_ref = Ref { file_path: "level0".into(), path_id: 44 };
        let removed_component_ref = Ref { file_path: "sharedassets0.assets".into(), path_id: 88 };
        let game_object = GameObject {
            file_path: added_go_ref.file_path.clone(), path_id: added_go_ref.path_id,
            transform: None, components: Vec::new(), parent: None, children: Vec::new(),
            name: Some("Added".into()), layer: Some(0), tag: Some("Untagged".into()),
            active: Some(true), scene_file: Some("level0".into()), local_position: None,
            local_rotation: None, local_scale: None,
        };
        let component = Component {
            file_path: removed_component_ref.file_path.clone(), path_id: removed_component_ref.path_id,
            owner: Ref { file_path: "level0".into(), path_id: 44 },
            class_id: Some(23), type_name: Some("MeshRenderer".into()), kind: "MeshRenderer".into(),
            enabled: Some(true), properties: Vec::new(), references: Vec::new(),
        };
        let prefab = Prefab {
            file_path: "level0".into(), path_id: 999, source_prefab: None, transform_parent: None,
            modifications: Vec::new(), added_components: Vec::new(),
            added_game_objects: vec![added_go_ref], removed_components: vec![removed_component_ref.clone()],
            removed_game_objects: Vec::new(), unresolved_references: Vec::new(),
        };
        let mut instance_component = component.clone();
        instance_component.file_path = "level0".into();
        instance_component.path_id = 89;
        let instance_object = reconstruction_analysis::UnityAssetObjectNode {
            file_path: "level0".into(), path_id: 89, class_id: Some(23),
            type_index: 0, type_name: Some("MeshRenderer".into()),
            script_type_index: None, script_id: None, type_tree_format_version: None,
            payload_offset: 0, payload_size: 0, properties: Vec::new(),
        };
        let mappings = vec![reconstruction_analysis::UnityPrefabObjectMapping {
            instance_object: Ref { file_path: "level0".into(), path_id: 89 },
            source_object: removed_component_ref,
            prefab_instance: Ref { file_path: "level0".into(), path_id: 999 },
            class_id: Some(23),
        }];
        let exported = build_unity_prefab_instance_export(
            &prefab, &[component, instance_component], &[game_object.clone()],
            &[instance_object], &mappings
        );
        assert_eq!(exported["instance_operations"]["added_game_objects"].as_array().unwrap().len(), 1);
        assert_eq!(exported["instance_operations"]["added_game_objects"][0]["resolved"], true);
        assert_eq!(exported["instance_operations"]["added_game_objects"][0]["game_object"]["name"], "Added");
        assert_eq!(exported["instance_operations"]["removed_components"][0]["resolved"], true);
        assert_eq!(exported["instance_snapshot"]["added_game_objects"][0]["game_object"]["name"], "Added");
        assert_eq!(exported["instance_snapshot"]["objects"].as_array().unwrap().len(), 0);
        assert_eq!(exported["instance_snapshot"]["operations_resolved"], true);
        assert_eq!(exported["instance_snapshot"]["fully_materialized"], false);
        assert_eq!(exported["instance_operations"]["fully_materialized"], false);
        assert_eq!(game_object.name.as_deref(), Some("Added"));
    }

    #[test]
    fn removes_prefab_game_object_transform_and_owned_components_from_snapshot() {
        use reconstruction_analysis::{
            UnityAssetObjectNode as ObjectNode, UnityAssetObjectReference as Ref,
            UnityComponentNode as Component, UnityGameObjectHierarchyNode as GameObject,
            UnityPrefabInstanceNode as Prefab, UnityPrefabObjectMapping as Mapping,
        };
        let source_file = "sharedassets0.assets";
        let instance_file = "level0";
        let prefab_ref = Ref { file_path: instance_file.into(), path_id: 99 };
        let source_go_ref = Ref { file_path: source_file.into(), path_id: 1 };
        let source_transform_ref = Ref { file_path: source_file.into(), path_id: 2 };
        let source_component_ref = Ref { file_path: source_file.into(), path_id: 3 };
        let instance_go_ref = Ref { file_path: instance_file.into(), path_id: 11 };
        let instance_transform_ref = Ref { file_path: instance_file.into(), path_id: 12 };
        let instance_component_ref = Ref { file_path: instance_file.into(), path_id: 13 };
        let source_game_object = GameObject {
            file_path: source_file.into(), path_id: 1,
            transform: Some(source_transform_ref.clone()),
            components: vec![source_component_ref.clone()],
            parent: None, children: Vec::new(), name: Some("Source".into()),
            layer: None, tag: None, active: Some(true), scene_file: None,
            local_position: None, local_rotation: None, local_scale: None,
        };
        let instance_game_object = GameObject {
            file_path: instance_file.into(), path_id: 11,
            transform: Some(instance_transform_ref.clone()),
            components: vec![instance_component_ref.clone()],
            parent: None, children: Vec::new(), name: Some("Instance".into()),
            layer: None, tag: None, active: Some(true), scene_file: Some("level0".into()),
            local_position: None, local_rotation: None, local_scale: None,
        };
        let instance_component = Component {
            file_path: instance_file.into(), path_id: 13,
            owner: instance_go_ref.clone(), class_id: Some(23),
            type_name: Some("MeshRenderer".into()), kind: "MeshRenderer".into(),
            enabled: Some(true), properties: Vec::new(), references: Vec::new(),
        };
        let object_nodes = vec![
            (11, 1, "GameObject"), (12, 4, "Transform"), (13, 23, "MeshRenderer"),
        ].into_iter().map(|(path_id, class_id, type_name)| ObjectNode {
            file_path: instance_file.into(), path_id, class_id: Some(class_id),
            type_index: 0, type_name: Some(type_name.into()),
            script_type_index: None, script_id: None, type_tree_format_version: None,
            payload_offset: 0, payload_size: 0, properties: Vec::new(),
        }).collect::<Vec<_>>();
        let mappings = vec![
            Mapping {
                instance_object: instance_go_ref, source_object: source_go_ref.clone(),
                prefab_instance: prefab_ref.clone(), class_id: Some(1),
            },
            Mapping {
                instance_object: instance_transform_ref, source_object: source_transform_ref,
                prefab_instance: prefab_ref.clone(), class_id: Some(4),
            },
            Mapping {
                instance_object: instance_component_ref, source_object: source_component_ref,
                prefab_instance: prefab_ref, class_id: Some(23),
            },
        ];
        let prefab = Prefab {
            file_path: instance_file.into(), path_id: 99,
            source_prefab: None, transform_parent: None, modifications: Vec::new(),
            added_components: Vec::new(), added_game_objects: Vec::new(),
            removed_components: Vec::new(), removed_game_objects: vec![source_go_ref],
            unresolved_references: Vec::new(),
        };
        let exported = build_unity_prefab_instance_export(
            &prefab, &[instance_component], &[source_game_object, instance_game_object],
            &object_nodes, &mappings,
        );
        assert_eq!(exported["instance_snapshot"]["objects"].as_array().unwrap().len(), 0);
        assert_eq!(exported["instance_snapshot"]["removed_game_objects"][0]["resolved"], true);
        assert_eq!(exported["instance_snapshot"]["operations_resolved"], true);
        assert_eq!(exported["instance_snapshot"]["fully_materialized"], false);
    }

    #[test]
    fn keeps_unmaterialized_prefab_override_explicitly_unapplied() {
        let prefab = reconstruction_analysis::UnityPrefabInstanceNode {
            file_path: "level0".into(), path_id: 901,
            source_prefab: None, transform_parent: None,
            modifications: vec![reconstruction_analysis::UnityPrefabModification {
                target: Some(reconstruction_analysis::UnityAssetObjectReference {
                    file_path: "external.prefab".into(), path_id: 42,
                }),
                property_path: Some("m_LocalPosition.x".into()),
                value: Some(reconstruction_formats::UnityScalarValue::Float(3.0)),
                object_reference: None,
            }],
            added_components: Vec::new(), added_game_objects: Vec::new(),
            removed_components: Vec::new(), removed_game_objects: Vec::new(),
            unresolved_references: Vec::new(),
        };
        let exported = build_unity_prefab_instance_export(&prefab, &[], &[], &[], &[]);
        assert!(exported["component_overlays"].as_array().unwrap().is_empty());
        assert_eq!(exported["unapplied_overrides"].as_array().unwrap().len(), 1);
        assert!(exported["unapplied_overrides"][0]["reason"].as_str().unwrap().contains("no resolved source-to-instance mapping"));
    }

    #[test]
    fn remaps_unity_metallic_gloss_channels_for_gltf() {
        let mut pixel = [64, 32, 16, 200];
        remap_unity_texture_channels(&mut pixel, "metallic_roughness", 12);
        assert_eq!(pixel, [255, 55, 64, 255]);
    }

    #[test]
    fn reconstructs_z_for_unity_bc5_normal_maps() {
        let mut pixel = [128, 128, 0, 255];
        remap_unity_texture_channels(&mut pixel, "normal", 27);
        assert_eq!(pixel[0], 128);
        assert_eq!(pixel[1], 128);
        assert_eq!(pixel[2], 255);
        assert_eq!(pixel[3], 255);
    }

    #[test]
    fn png_writer_does_not_overwrite_existing_files() {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("reconstruction-texture-existing-{nonce}.png"));
        fs::write(&path, b"preserve").unwrap();
        assert!(write_png(&path, 1, 1, &[1, 2, 3, 4]).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"preserve");
        fs::remove_file(path).unwrap();
    }
    fn package_link(
        package_id: u64,
        exports: &[(u32, &'static str, u64, Option<&str>)],
    ) -> ParsedZenPackageLink {
        ParsedZenPackageLink {
            package_id,
            imported_package_ids: Vec::new(),
            imports: Vec::new(),
            cell_imports: Vec::new(),
            imported_hashes: Vec::new(),
            exports: exports.iter().map(|(index, kind, hash, name)| ParsedZenExportIdentity {
                index: *index, kind, public_export_hash: *hash,
                name: name.map(str::to_owned), segment_index: None,
            }).collect(),
        }
    }

    fn package_import(package_index: u32, hash_index: u32) -> u64 {
        (2_u64 << 62) | (u64::from(package_index) << 32) | u64::from(hash_index)
    }
    fn script_import(index: u64) -> u64 { (1_u64 << 62) | index }

    #[test]
    fn indexed_zen_import_resolver_distinguishes_unextracted_optional_segments() {
        let resolver = ZenImportResolver::new_with_optional_segments(
            &[],
            &[],
            &[0xCAFE],
        );
        let result = resolver.resolve(
            &[package_import(0, 0)],
            "import",
            &[0xCAFE],
            &[0xBEEF],
        );
        assert_eq!(result[0]["resolved"], false);
        assert_eq!(
            result[0]["reason"],
            "target package is listed in the ContainerHeader optional-segment table, but no unique parsed optional-segment export matches the public hash"
        );
    }

    #[test]
    fn indexed_zen_import_resolver_resolves_target_from_optional_segment() {
        let optional_segment_packages = vec![ParsedZenPackageLink {
            package_id: 0xCAFE,
            imported_package_ids: Vec::new(),
            imports: Vec::new(),
            cell_imports: Vec::new(),
            imported_hashes: Vec::new(),
            exports: vec![ParsedZenExportIdentity {
                index: 9,
                kind: "export",
                public_export_hash: 0xBEEF,
                name: Some("OptionalActor".to_owned()),
                segment_index: Some(3),
            }],
        }];
        let resolver = ZenImportResolver::new_with_optional_segments(
            &optional_segment_packages,
            &[],
            &[0xCAFE],
        );
        let resolved = resolver.resolve(
            &[package_import(0, 0)],
            "import",
            &[0xCAFE],
            &[0xBEEF],
        );
        assert_eq!(resolved[0]["resolved"], true);
        assert_eq!(resolved[0]["target_export_name"], "OptionalActor");
        assert_eq!(resolved[0]["target_export_index"], 9);
        assert_eq!(resolved[0]["target_segment_index"], 3);
    }

    #[test]
    fn indexed_zen_import_resolver_resolves_imports_from_optional_segment_sources() {
        let packages = vec![
            package_link(0xCAFE, &[(2, "export", 0xBEEF, Some("BaseObject"))]),
            ParsedZenPackageLink {
                package_id: 0xCAFE,
                imported_package_ids: vec![0xCAFE],
                imports: vec![package_import(0, 0)],
                cell_imports: Vec::new(),
                imported_hashes: vec![0xBEEF],
                exports: vec![ParsedZenExportIdentity {
                    index: 4,
                    kind: "export",
                    public_export_hash: 0xF00D,
                    name: Some("SegmentObject".to_owned()),
                    segment_index: Some(3),
                }],
            },
        ];
        let resolver = ZenImportResolver::new_with_optional_segments(
            &packages, &[], &[0xCAFE],
        );
        let resolved = resolver.resolve(
            &packages[1].imports,
            "import",
            &packages[1].imported_package_ids,
            &packages[1].imported_hashes,
        );
        assert_eq!(resolved[0]["resolved"], true);
        assert_eq!(resolved[0]["target_export_name"], "BaseObject");
        assert_eq!(resolved[0]["target_segment_index"], serde_json::Value::Null);
    }

    #[test]
    fn indexed_zen_import_resolver_resolves_target_from_related_container_index() {
        // The resolver receives the target package independently from the
        // source package, exactly as the explicit related-container path does.
        let related_container_packages = vec![
            package_link(0xBEEF, &[(4, "export", 0xCAFE_BABE, Some("ExternalActor"))]),
        ];
        let resolver = ZenImportResolver::new(&related_container_packages, &[]);
        let resolved = resolver.resolve(
            &[package_import(0, 0)],
            "import",
            &[0xBEEF],
            &[0xCAFE_BABE],
        );
        assert_eq!(resolved[0]["resolved"], true);
        assert_eq!(resolved[0]["target_package_id"], "000000000000beef");
        assert_eq!(resolved[0]["target_export_name"], "ExternalActor");
        assert_eq!(resolved[0]["target_segment_index"], serde_json::Value::Null);
    }

    #[test]
    fn indexed_zen_import_resolver_preserves_exact_and_ambiguous_matches() {
        let raw_script = script_import(17);
        let packages = vec![
            package_link(0x1234, &[
                (0, "export", 0xAABB_CCDD, Some("Unique")),
                (1, "export", 0xDEAD_BEEF, Some("DuplicateA")),
                (2, "cell_export", 0xDEAD_BEEF, None),
            ]),
        ];
        let script_objects = vec![(raw_script, "UObject".to_owned())];
        let resolver = ZenImportResolver::new(&packages, &script_objects);

        let resolved = resolver.resolve(
            &[raw_script, package_import(0, 0)],
            "import",
            &[0x1234],
            &[0xAABB_CCDD],
        );
        assert_eq!(resolved[0]["resolved"], true);
        assert_eq!(resolved[0]["object_name"], "UObject");
        assert_eq!(resolved[1]["resolved"], true);
        assert_eq!(resolved[1]["target_export_name"], "Unique");

        let ambiguous = resolver.resolve(
            &[package_import(0, 0)],
            "import",
            &[0x1234],
            &[0xDEAD_BEEF],
        );
        assert_eq!(ambiguous[0]["resolved"], false);
        assert_eq!(ambiguous[0]["reason"],
            "public hash resolves to multiple package exports or cell exports");
    }

    #[test]
    fn resolves_known_native_verse_script_cells_by_cityhash_identity() {
        for (verse_path, expected_name) in [
            ("(/Verse.org/Verse/(/Verse.org/Verse:)Abs:)Native", "Abs"),
            ("(/Verse.org/Verse/(/Verse.org/Verse:)Ceil:)Native", "Ceil"),
            ("(/Verse.org/Verse/(/Verse.org/Verse:)Floor:)Native", "Floor"),
            ("(/Verse.org/Verse/(/Verse.org/Verse:)ConcatenateMaps:)Native", "ConcatenateMaps"),
        ] {
            let hash: u64 = cityhasher::hash(verse_path.as_bytes());
            let raw = (1_u64 << 62) | (hash & ((1_u64 << 62) - 1));
            let result = resolve_zen_imports(&[raw], "cell_import", &[], &[], &[], &[]);
            assert_eq!(result[0]["resolved"], true);
            assert_eq!(result[0]["object_name"], expected_name);
            assert_eq!(result[0]["associated_package_name"], "/Script/CoreUObject");
            assert_eq!(result[0]["resolution_source"], "known_native_verse_intrinsic");
        }

        let unknown = resolve_zen_imports(&[(1_u64 << 62) | 0x12345], "cell_import", &[], &[], &[], &[]);
        assert_eq!(unknown[0]["resolved"], false);
        assert!(unknown[0]["reason"].as_str().unwrap().contains("not in the known native intrinsic catalog"));
    }

    #[test]
    fn resolves_script_import_only_by_exact_global_identity() {
        let raw = script_import(17);
        let result = resolve_zen_imports(&[raw], "import", &[], &[], &[],
            &[(raw, "UObject".into())]);
        assert_eq!(result[0]["resolved"], true);
        assert_eq!(result[0]["object_name"], "UObject");
        let missing = resolve_zen_imports(&[raw], "import", &[], &[], &[], &[]);
        assert_eq!(missing[0]["reason"], "global ScriptObjects entry not found");
        let ambiguous = resolve_zen_imports(&[raw], "import", &[], &[], &[],
            &[(raw, "UObject".into()), (raw, "Duplicate".into())]);
        assert_eq!(ambiguous[0]["reason"], "duplicate global ScriptObjects identity");
        let cell = resolve_zen_imports(&[raw], "cell_import", &[], &[], &[],
            &[(raw, "ShouldNotBeUsed".into())]);
        assert_eq!(cell[0]["resolved"], false);
        assert_eq!(cell[0]["kind"], "script_cell_import");
    }

    #[test]
    fn resolves_regular_package_import_to_exact_export_identity() {
        let raw = package_import(1, 2);
        let result = resolve_zen_imports(&[raw], "import",
            &[0xAAAA, 0x1234], &[0x1111, 0x2222, 0xAABB_CCDD],
            &[package_link(0x1234, &[(7, "export", 0xAABB_CCDD, Some("UActorBase"))])], &[]);
        assert_eq!(result[0]["resolved"], true);
        assert_eq!(result[0]["imported_package_index"], 1);
        assert_eq!(result[0]["imported_public_export_hash_index"], 2);
        assert_eq!(result[0]["target_package_id"], "0000000000001234");
        assert_eq!(result[0]["target_export_kind"], "export");
        assert_eq!(result[0]["target_export_index"], 7);
        assert_eq!(result[0]["target_export_name"], "UActorBase");
    }

    #[test]
    fn resolves_verse_cell_package_import_to_cell_export_identity() {
        let raw = package_import(0, 0);
        let result = resolve_zen_imports(&[raw], "cell_import",
            &[0x1234], &[0xCAFE_BABE],
            &[package_link(0x1234, &[(3, "cell_export", 0xCAFE_BABE, None)])], &[]);
        assert_eq!(result[0]["resolved"], true);
        assert_eq!(result[0]["map_kind"], "cell_import");
        assert_eq!(result[0]["target_export_kind"], "cell_export");
        assert_eq!(result[0]["target_export_index"], 3);
    }

    #[test]
    fn keeps_out_of_range_package_and_hash_indices_explicit() {
        let bad_package = resolve_zen_imports(&[package_import(3, 0)], "import",
            &[0x1234], &[0xAABB_CCDD], &[], &[]);
        assert_eq!(bad_package[0]["reason"],
            "package-import package index is outside the ContainerHeader imported-package list");
        let bad_hash = resolve_zen_imports(&[package_import(0, 3)], "import",
            &[0x1234], &[0xAABB_CCDD],
            &[package_link(0x1234, &[(0, "export", 0xAABB_CCDD, Some("Export"))])], &[]);
        assert_eq!(bad_hash[0]["reason"],
            "public-export-hash index is outside the package hash table");
    }

    #[test]
    fn distinguishes_missing_package_from_missing_export_hash() {
        let missing_package = resolve_zen_imports(&[package_import(0, 0)], "import",
            &[0x9999], &[0xAABB_CCDD],
            &[package_link(0x1234, &[(0, "export", 0xAABB_CCDD, Some("Export"))])], &[]);
        assert_eq!(missing_package[0]["reason"],
            "target package is not present or could not be parsed in the analyzed container");
        let missing_export = resolve_zen_imports(&[package_import(0, 0)], "import",
            &[0x1234], &[0xDEAD_BEEF],
            &[package_link(0x1234, &[(0, "export", 0xAABB_CCDD, Some("Export"))])], &[]);
        assert_eq!(missing_export[0]["reason"],
            "no target export or cell export matches the public hash");
    }

    #[test]
    fn refuses_ambiguous_package_export_hash_matches() {
        let result = resolve_zen_imports(&[package_import(0, 0)], "import",
            &[0x1234], &[0xAABB_CCDD],
            &[package_link(0x1234, &[
                (0, "export", 0xAABB_CCDD, Some("First")),
                (1, "export", 0xAABB_CCDD, Some("Second"))
            ])], &[]);
        assert_eq!(result[0]["resolved"], false);
        assert_eq!(result[0]["reason"],
            "public hash resolves to multiple package exports or cell exports");
    }

    #[test]
    fn rejects_hash_collision_between_regular_and_cell_exports() {
        let raw = package_import(0, 0);
        let target = package_link(0x1234, &[
            (2, "export", 0xAABB_CCDD, Some("Regular")),
            (4, "cell_export", 0xAABB_CCDD, None),
        ]);
        let result = resolve_zen_imports(&[raw], "import",
            &[0x1234], &[0xAABB_CCDD], &[target], &[]);
        assert_eq!(result[0]["resolved"], false);
        assert_eq!(result[0]["reason"],
            "public hash resolves to multiple package exports or cell exports");
    }

    #[test]
    fn resolves_dependency_edge_import_slot_to_typed_identity() {
        let edges = vec![serde_json::json!({
            "target_kind": "cell_import", "target_index": 0,
            "source_export_index": 2, "dependency_command_type": "serialize"
        })];
        let cells = vec![serde_json::json!({
            "resolved": true, "kind": "package_import",
            "target_package_id": "0000000000001234",
            "target_export_kind": "cell_export", "target_export_index": 3
        })];
        let result = resolve_zen_dependency_edges(&edges, &[], &cells);
        assert_eq!(result[0]["target_resolution"]["resolved"], true);
        assert_eq!(result[0]["target_resolution"]["target_export_index"], 3);
    }

    #[test]
    fn classifies_local_exports_and_null_references_without_false_resolution() {
        let result = resolve_zen_imports(&[7, 3_u64 << 62], "import", &[], &[], &[], &[]);
        assert_eq!(result[0]["kind"], "export");
        assert_eq!(result[0]["resolved"], false);
        assert_eq!(result[1]["kind"], "null");
        assert_eq!(result[1]["resolved"], false);
    }
    fn graph_package(
        package_id: &str,
        exports: u64,
        cell_exports: u64,
        edges: Vec<serde_json::Value>,
    ) -> serde_json::Value {
        serde_json::json!({
            "package_id": package_id,
            "zen": {
                "parsed": true,
                "export_count": exports,
                "cell_export_count": cell_exports,
                "resolved_dependency_edges": edges
            }
        })
    }

    fn graph_edge(
        source_index: u64,
        source_kind: &str,
        source_command: &str,
        dependency_command: &str,
        target_kind: &str,
        target_index: Option<u64>,
        resolution: serde_json::Value,
    ) -> serde_json::Value {
        serde_json::json!({
            "source_export_index": source_index,
            "source_export_kind": source_kind,
            "source_command_type": source_command,
            "dependency_command_type": dependency_command,
            "target_kind": target_kind,
            "target_index": target_index,
            "target_resolution": resolution
        })
    }

    #[test]
    fn builds_container_wide_order_with_cross_package_prerequisites() {
        let edge = graph_edge(0, "export", "serialize", "create", "import", Some(0),
            serde_json::json!({
                "resolved": true, "kind": "package_import",
                "target_package_id": "0000000000000002",
                "target_export_kind": "export", "target_export_index": 0
            }));
        let packages = vec![
            graph_package("0000000000000001", 1, 0, vec![edge]),
            graph_package("0000000000000002", 1, 0, vec![])
        ];
        let result = build_container_dependency_load_order(&packages, 0, 100);
        assert_eq!(result["status"], "complete");
        assert_eq!(result["total_node_count"], 4);
        let order = result["ordered_node_ids"].as_array().unwrap()
            .iter().map(|value| value.as_str().unwrap()).collect::<Vec<_>>();
        let target = order.iter().position(|id| *id == "0000000000000002:export:0:create").unwrap();
        let source = order.iter().position(|id| *id == "0000000000000001:export:0:serialize").unwrap();
        assert!(target < source);
        assert_eq!(result["resolved_external_dependency_count"], 1);
    }

    #[test]
    fn global_order_keeps_base_and_optional_segment_exports_distinct() {
        let optional_to_base = graph_edge(
            0, "export", "serialize", "create", "import", Some(0),
            serde_json::json!({
                "resolved": true,
                "kind": "package_import",
                "target_package_id": "0000000000000001",
                "target_export_kind": "export",
                "target_export_index": 0,
                "target_segment_index": null
            }),
        );
        let packages = vec![
            graph_package("0000000000000001", 1, 0, vec![]),
            {
                let mut package = graph_package("0000000000000001", 1, 0, vec![optional_to_base]);
                package["segment_index"] = serde_json::json!(3);
                package
            },
        ];
        let result = build_container_dependency_load_order(&packages, 0, 100);
        assert_eq!(result["status"], "complete");
        assert_eq!(result["total_node_count"], 4);
        let order = result["ordered_node_ids"].as_array().unwrap()
            .iter().map(|value| value.as_str().unwrap()).collect::<Vec<_>>();
        let base_create = order.iter()
            .position(|id| *id == "0000000000000001:export:0:create").unwrap();
        let segment_serialize = order.iter()
            .position(|id| *id == "0000000000000001:segment-3:export:0:serialize").unwrap();
        assert!(base_create < segment_serialize);
        assert_ne!(
            zen_load_node_id("0000000000000001", None, "export", 0, "create"),
            zen_load_node_id("0000000000000001", Some(3), "export", 0, "create"),
        );
    }

    #[test]
    fn global_order_includes_cell_exports_and_local_dependencies() {
        let edge = graph_edge(1, "cell_export", "serialize", "create", "cell_export", Some(0),
            serde_json::json!({"resolved": false}));
        let packages = vec![graph_package("0000000000000001", 1, 1, vec![edge])];
        let result = build_container_dependency_load_order(&packages, 0, 100);
        assert_eq!(result["status"], "complete");
        let order = result["ordered_node_ids"].as_array().unwrap()
            .iter().map(|value| value.as_str().unwrap()).collect::<Vec<_>>();
        let cell_create = order.iter().position(|id| *id == "0000000000000001:cell_export:0:create").unwrap();
        let cell_serialize = order.iter().position(|id| *id == "0000000000000001:cell_export:0:serialize").unwrap();
        assert!(cell_create < cell_serialize);
        assert_eq!(result["total_node_count"], 4);
    }

    #[test]
    fn reports_global_cycles_and_unresolved_external_targets() {
        let a_to_b = graph_edge(0, "export", "create", "create", "import", Some(0),
            serde_json::json!({
                "resolved": true, "kind": "package_import",
                "target_package_id": "0000000000000002",
                "target_export_kind": "export", "target_export_index": 0
            }));
        let b_to_a = graph_edge(0, "export", "create", "create", "import", Some(0),
            serde_json::json!({
                "resolved": true, "kind": "package_import",
                "target_package_id": "0000000000000001",
                "target_export_kind": "export", "target_export_index": 0
            }));
        let packages = vec![
            graph_package("0000000000000001", 1, 0, vec![a_to_b]),
            graph_package("0000000000000002", 1, 0, vec![b_to_a])
        ];
        let cycle = build_container_dependency_load_order(&packages, 0, 100);
        assert_eq!(cycle["status"], "cycle_detected");
        assert!(!cycle["blocked_node_ids"].as_array().unwrap().is_empty());

        let missing = graph_edge(0, "export", "serialize", "create", "import", Some(0),
            serde_json::json!({"resolved": false, "kind": "package_import", "reason": "target package absent"}));
        let incomplete = build_container_dependency_load_order(
            &[graph_package("0000000000000003", 1, 0, vec![missing])], 0, 100);
        assert_eq!(incomplete["status"], "incomplete_external_dependencies");
        assert_eq!(incomplete["unresolved_dependency_count"], 1);
    }

    #[test]
    fn accepts_resolved_native_script_cells_as_known_external_nodes() {
        let cell_import = graph_edge(0, "export", "serialize", "create", "cell_import", Some(0),
            serde_json::json!({
                "resolved": true, "kind": "script_cell_import",
                "object_name": "Abs", "resolution_source": "known_native_verse_intrinsic"
            }));
        let result = build_container_dependency_load_order(
            &[graph_package("0000000000000001", 1, 0, vec![cell_import])], 0, 100);
        assert_eq!(result["status"], "complete");
        assert_eq!(result["script_import_dependency_count"], 1);
        assert_eq!(result["unresolved_dependency_count"], 0);
    }

    #[test]
    fn treats_unresolved_script_cell_imports_as_incomplete_graph_data() {
        let cell_import = graph_edge(0, "export", "serialize", "create", "cell_import", Some(0),
            serde_json::json!({
                "resolved": false, "kind": "script_cell_import",
                "reason": "global ScriptCells metadata unavailable"
            }));
        let result = build_container_dependency_load_order(
            &[graph_package("0000000000000001", 1, 0, vec![cell_import])], 0, 100);
        assert_eq!(result["status"], "incomplete_external_dependencies");
        assert_eq!(result["unresolved_dependency_count"], 1);
    }

    #[test]
    fn reports_incomplete_package_coverage_in_global_order() {
        let packages = vec![
            graph_package("0000000000000001", 1, 0, vec![]),
            serde_json::json!({"package_id":"0000000000000002","zen":{"parsed":false,"error":"malformed"}})
        ];
        let unparsed = build_container_dependency_load_order(&packages, 0, 100);
        assert_eq!(unparsed["status"], "incomplete_package_coverage");
        assert_eq!(unparsed["unparsed_package_count"], 1);
        assert_eq!(unparsed["parsed_package_count"], 1);

        let missing_chunk = build_container_dependency_load_order(
            &[graph_package("0000000000000001", 1, 0, vec![])], 2, 100);
        assert_eq!(missing_chunk["status"], "incomplete_package_coverage");
        assert_eq!(missing_chunk["missing_package_chunk_count"], 2);
    }

    #[test]
    fn skips_global_order_when_node_budget_is_exceeded() {
        let result = build_container_dependency_load_order(
            &[graph_package("0000000000000001", 1, 1, vec![])], 0, 3);
        assert_eq!(result["status"], "skipped_node_limit");
        assert_eq!(result["total_node_count"], 4);
        assert!(result["ordered_node_ids"].as_array().unwrap().is_empty());
    }

}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("operation failed: {error}");
            ExitCode::FAILURE
        }
    }
}