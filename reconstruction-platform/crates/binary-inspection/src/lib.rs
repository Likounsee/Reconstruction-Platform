//! Read-only executable inspection for PE, ELF and Mach-O binaries.
//!
//! The parser never loads or executes the inspected program. Input size, output
//! collection sizes and string evidence are bounded because game installations
//! and their binaries are untrusted input.

use object::{Object, ObjectSection, ObjectSymbol};
use serde::Serialize;
use std::{fs, path::Path};
use thiserror::Error;

pub const MAX_BINARY_SIZE: u64 = 512 * 1024 * 1024;
const MAX_SECTIONS: usize = 4096;
const MAX_SYMBOLS: usize = 8192;
const MAX_EVIDENCE: usize = 256;

#[derive(Debug, Error)]
pub enum BinaryInspectionError {
    #[error("cannot read binary: {0}")]
    Io(#[from] std::io::Error),
    #[error("binary exceeds the inspection limit ({limit} bytes; got {actual})")]
    TooLarge { limit: u64, actual: u64 },
    #[error("unsupported or malformed executable: {0}")]
    Parse(String),
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BinarySection {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BinarySymbol {
    pub name: String,
    pub undefined: bool,
    pub global: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TechnologyEvidence {
    pub category: String,
    pub technology: String,
    pub marker: String,
    pub offset: u64,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BinaryInspection {
    pub path: String,
    pub size_bytes: u64,
    pub format: String,
    pub architecture: String,
    pub is_64_bit: bool,
    pub endianness: String,
    pub sections: Vec<BinarySection>,
    pub symbols: Vec<BinarySymbol>,
    pub technology_evidence: Vec<TechnologyEvidence>,
    pub limitations: Vec<String>,
}

const MARKERS: &[(&str, &str, &str, &str)] = &[
    ("engine", "Unity", "UnityPlayer.dll", "high"),
    ("engine", "Unity", "GameAssembly.dll", "high"),
    ("engine", "Unity", "libunity.so", "high"),
    ("engine", "Unity", "UnityFramework", "high"),
    ("engine", "Unreal Engine", "UnrealEngine", "high"),
    ("engine", "Unreal Engine", "UE4Game", "high"),
    ("engine", "Unreal Engine", "UnrealEditor", "high"),
    ("engine", "Godot", "godot", "medium"),
    ("engine", "CryEngine", "CrySystem.dll", "high"),
    ("engine", "Source", "vstdlib", "medium"),
    ("graphics_api", "Direct3D 12", "d3d12.dll", "high"),
    ("graphics_api", "Direct3D 11", "d3d11.dll", "high"),
    ("graphics_api", "Direct3D 9", "d3d9.dll", "high"),
    ("graphics_api", "DXGI", "dxgi.dll", "high"),
    ("graphics_api", "Vulkan", "vulkan-1.dll", "high"),
    ("graphics_api", "Vulkan", "libvulkan.so", "high"),
    ("graphics_api", "OpenGL", "opengl32.dll", "high"),
    ("graphics_api", "OpenGL", "libGL.so", "high"),
    ("graphics_api", "Metal", "Metal.framework", "medium"),
    ("audio", "FMOD", "fmod", "medium"),
    ("audio", "Wwise", "wwise", "medium"),
    ("audio", "Bink", "bink", "medium"),
    ("physics", "PhysX", "physx", "medium"),
    ("physics", "Havok", "havok", "medium"),
    ("runtime", ".NET / Mono", "mono", "low"),
    ("runtime", "IL2CPP", "il2cpp", "medium"),
    ("runtime", "Java", "jvm.dll", "high"),
];

fn find_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))
}

fn collect_symbols<'data, S, I>(symbols: I, output: &mut Vec<BinarySymbol>)
where
    S: ObjectSymbol<'data>,
    I: Iterator<Item = S>,
{
    for symbol in symbols {
        if output.len() >= MAX_SYMBOLS {
            break;
        }
        let name = match symbol.name() {
            Ok(name) if !name.is_empty() => name.to_owned(),
            _ => continue,
        };
        output.push(BinarySymbol {
            name,
            undefined: symbol.is_undefined(),
            global: symbol.is_global(),
        });
    }
}

/// Parse an executable file from disk without loading it as a program.
pub fn inspect_binary(path: impl AsRef<Path>) -> Result<BinaryInspection, BinaryInspectionError> {
    let path = path.as_ref();
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_BINARY_SIZE {
        return Err(BinaryInspectionError::TooLarge {
            limit: MAX_BINARY_SIZE,
            actual: metadata.len(),
        });
    }
    let bytes = fs::read(path)?;
    inspect_binary_bytes(path.display().to_string(), &bytes)
}

/// Parse an in-memory PE, ELF or Mach-O executable.
pub fn inspect_binary_bytes(
    display_path: impl Into<String>,
    bytes: &[u8],
) -> Result<BinaryInspection, BinaryInspectionError> {
    if bytes.len() as u64 > MAX_BINARY_SIZE {
        return Err(BinaryInspectionError::TooLarge {
            limit: MAX_BINARY_SIZE,
            actual: bytes.len() as u64,
        });
    }
    let file = object::File::parse(bytes)
        .map_err(|error| BinaryInspectionError::Parse(error.to_string()))?;

    let mut sections = Vec::new();
    for section in file.sections().take(MAX_SECTIONS) {
        sections.push(BinarySection {
            name: section.name().unwrap_or("<unnamed>").to_owned(),
            address: section.address(),
            size: section.size(),
            kind: format!("{:?}", section.kind()),
        });
    }

    let mut symbols = Vec::new();
    collect_symbols(file.symbols(), &mut symbols);
    if symbols.len() < MAX_SYMBOLS {
        collect_symbols(file.dynamic_symbols(), &mut symbols);
    }
    symbols.sort_by(|left, right| {
        left.name.cmp(&right.name)
            .then(left.undefined.cmp(&right.undefined))
            .then(left.global.cmp(&right.global))
    });
    symbols.dedup();

    let mut technology_evidence = Vec::new();
    for (category, technology, marker, confidence) in MARKERS {
        if technology_evidence.len() >= MAX_EVIDENCE {
            break;
        }
        if let Some(offset) = find_ascii_case_insensitive(bytes, marker.as_bytes()) {
            technology_evidence.push(TechnologyEvidence {
                category: (*category).to_owned(),
                technology: (*technology).to_owned(),
                marker: (*marker).to_owned(),
                offset: offset as u64,
                confidence: (*confidence).to_owned(),
            });
        }
    }

    let mut limitations = Vec::new();
    if sections.len() == MAX_SECTIONS {
        limitations.push(format!("section output capped at {MAX_SECTIONS} entries"));
    }
    if symbols.len() >= MAX_SYMBOLS {
        limitations.push(format!("symbol output capped at {MAX_SYMBOLS} entries"));
    }
    if technology_evidence.is_empty() {
        limitations.push("no known engine/runtime/API marker found in the executable bytes; absence is not proof of incompatibility".into());
    }
    limitations.push("technology markers are evidence, not proof that a feature is active; dynamically loaded or stripped dependencies may be invisible".into());
    limitations.push("disassembly, control-flow recovery and exact engine-version identification are not part of this inspection stage".into());

    Ok(BinaryInspection {
        path: display_path.into(),
        size_bytes: bytes.len() as u64,
        format: format!("{:?}", file.format()),
        architecture: format!("{:?}", file.architecture()),
        is_64_bit: file.is_64(),
        endianness: if file.is_little_endian() { "little" } else { "big" }.to_owned(),
        sections,
        symbols,
        technology_evidence,
        limitations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_elf64() -> Vec<u8> {
        let mut bytes = vec![0_u8; 64];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[6] = 1;
        bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
        bytes
    }

    #[test]
    fn parses_minimal_elf_header_without_executing_it() {
        let report = inspect_binary_bytes("fixture.elf", &minimal_elf64()).unwrap();
        assert_eq!(report.format, "Elf");
        assert_eq!(report.architecture, "X86_64");
        assert!(report.is_64_bit);
        assert_eq!(report.endianness, "little");
    }

    #[test]
    fn reports_engine_and_graphics_markers_with_offsets() {
        let mut bytes = minimal_elf64();
        bytes.extend_from_slice(b"UnityPlayer.dll\0d3d12.dll\0");
        let report = inspect_binary_bytes("game", &bytes).unwrap();
        assert!(report.technology_evidence.iter().any(|e| e.technology == "Unity"));
        assert!(report.technology_evidence.iter().any(|e| e.technology == "Direct3D 12"));
    }

    #[test]
    fn rejects_dos_stub_without_a_valid_executable_header() {
        let error = inspect_binary_bytes("not-pe.exe", b"MZ this is not a PE").unwrap_err();
        assert!(matches!(error, BinaryInspectionError::Parse(_)));
    }

    #[test]
    fn records_unknown_technologies_as_an_explicit_limitation() {
        let report = inspect_binary_bytes("plain.elf", &minimal_elf64()).unwrap();
        assert!(report.technology_evidence.is_empty());
        assert!(report.limitations.iter().any(|item| item.contains("no known")));
    }
}
