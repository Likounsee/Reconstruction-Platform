use clap::{Parser, Subcommand};
use reconstruction_analysis::{analyze_installation, build_unity_asset_graph, AnalysisReport, UnityResourceNode};
use reconstruction_footprints::{decode_playbook, SourceFootprint, TargetFootprint};
use reconstruction_formats::{extract_godot_pck, extract_unityfs, inspect_container, inspect_unity_serialized_file, read_unity_serialized_objects, read_unity_serialized_object_payload, scan_unity_object_references, ExtractionOptions, FormatInspection};
use reconstruction_scanner::{discover_installations, scan_installation, InventoryReport, ScanOptions};
use std::{fs, path::PathBuf, process::ExitCode};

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
    /// Inspect a supported game container header without extracting or decrypting it.
    InspectFormat {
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
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), Box<dyn std::error::Error>> {
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    serde_json::to_writer_pretty(&mut output, value)?;
    use std::io::Write;
    writeln!(output)?;
    Ok(())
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
        Command::InspectFormat { path } => {
            let inspection = inspect_container(path)?;
            print_json(&inspection)?;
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
                let basename = PathBuf::from(&resource.file_path)
                    .file_name().and_then(|name| name.to_str()).unwrap_or("unity-assets");
                let filename = format!("{}-{}-{:?}.unityobj", basename, resource.path_id, resource.kind)
                    .replace('/', "_").replace('\\\\', "_").replace(':', "_");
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
        Command::Discover => {
            let candidates = discover_installations();
            print_json(&candidates)?;
        }
        Command::Analyze { path, max_files, max_depth } => {
            let inventory = scan_installation(path, &ScanOptions { max_files, max_depth })?;
            let analysis = analyze_installation(&inventory);
            print_json(&InstallationAnalysis { inventory, analysis })?;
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

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("operation failed: {error}");
            ExitCode::FAILURE
        }
    }
}
