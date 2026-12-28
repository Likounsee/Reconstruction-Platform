use clap::Parser;
use reconstruction_formats::{extract_unreal_iostore_file, ExtractionOptions};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "extract-unreal-iostore-file",
    about = "Extract one named, indexed file from an unencrypted Unreal IoStore container"
)]
struct Args {
    /// Path to the .utoc file (the matching .ucas partitions must be beside it).
    #[arg(long)]
    toc: PathBuf,
    /// File path from the IoStore directory index; may be relative to its mount point.
    #[arg(long)]
    file: String,
    /// New output file. Existing files are never overwritten.
    #[arg(long)]
    output: PathBuf,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let report = extract_unreal_iostore_file(
        &args.toc,
        &args.file,
        &args.output,
        &ExtractionOptions::default(),
    )?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
