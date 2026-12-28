//! Local analysis of Ghidra exports for evidence-based reconstruction planning.
//! This crate never executes the analyzed binary and never uploads source material.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use thiserror::Error;

const MAX_INPUT_BYTES: u64 = 1_500_000_000;
const MAX_FUNCTIONS: usize = 2_000_000;
const MAX_REPORTED_FUNCTIONS: usize = 250;

#[derive(Debug, Error)]
pub enum GhidraAnalysisError {
    #[error("cannot read Ghidra export: {0}")]
    Io(#[from] std::io::Error),
    #[error("Ghidra export exceeds the {MAX_INPUT_BYTES}-byte safety limit")]
    InputTooLarge,
    #[error("invalid Ghidra JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported Ghidra export: expected a functions array")]
    MissingFunctions,
    #[error("Ghidra export contains too many functions (limit {MAX_FUNCTIONS})")]
    TooManyFunctions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionSummary {
    pub name: String,
    pub entry_point: String,
    pub status: String,
    pub pseudocode_bytes: usize,
    pub incoming_calls: usize,
    pub outgoing_calls: usize,
    pub subsystem: String,
    pub quality_flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallEdge {
    pub caller: String,
    pub caller_entry_point: String,
    pub callee: String,
    pub callee_entry_point: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubsystemSummary {
    pub subsystem: String,
    pub functions: usize,
    pub completed: usize,
    pub failed: usize,
    pub warning_functions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhidraReconstructionReport {
    pub schema_version: u32,
    pub source_program: Option<String>,
    pub source_language: Option<String>,
    pub total_functions: usize,
    pub completed_functions: usize,
    pub failed_functions: usize,
    pub thunk_functions: usize,
    pub functions_with_warnings: usize,
    pub functions_with_bad_data: usize,
    pub very_short_pseudocode: usize,
    pub call_graph_edges: usize,
    pub call_edges: Vec<CallEdge>,
    pub functions_without_known_call_edges: usize,
    pub subsystem_summaries: Vec<SubsystemSummary>,
    pub most_called_functions: Vec<FunctionSummary>,
    pub lowest_confidence_functions: Vec<FunctionSummary>,
    pub failed_function_samples: Vec<FunctionSummary>,
    pub limitations: Vec<String>,
}

#[derive(Default)]
struct Record {
    name: String,
    entry: String,
    status: String,
    pseudocode: String,
    thunk: bool,
    flags: Vec<String>,
    subsystem: String,
    incoming: usize,
    outgoing: usize,
}

fn string_field<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter().find_map(|k| v.get(*k).and_then(Value::as_str)).unwrap_or("")
}

fn classify(text: &str) -> &'static str {
    let s = text.to_ascii_lowercase();
    let groups: &[(&str, &[&str])] = &[
        ("rendering", &["render", "shader", "texture", "vertex", "pixel", "draw", "camera", "viewport", "raster"]),
        ("physics", &["physics", "collision", "rigidbody", "velocity", "gravity", "raycast", "vehicle"]),
        ("audio", &["audio", "sound", "voice", "music", "mixer", "wave"]),
        ("ai_navigation", &["ai_", "behavior", "pathfind", "navigation", "ped", "decision", "threat"]),
        ("animation", &["anim", "skeleton", "bone", "blend", "pose", "ragdoll"]),
        ("streaming_resources", &["stream", "resource", "asset", "archive", "file", "load", "unload", "memory"]),
        ("networking", &["network", "socket", "packet", "replication", "online", "http"]),
        ("scripting_gameplay", &["script", "opcode", "mission", "task", "gameplay", "event"]),
    ];
    for (name, terms) in groups {
        if terms.iter().any(|term| s.contains(term)) { return name; }
    }
    "unclassified"
}

fn call_identifiers(source: &str) -> Vec<&str> {
    let bytes = source.as_bytes();
    let mut found = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') { i += 1; }
            let end = i;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() { i += 1; }
            if i < bytes.len() && bytes[i] == b'(' { found.push(&source[start..end]); }
        } else {
            i += 1;
        }
    }
    found
}

fn summarize(r: &Record) -> FunctionSummary {
    FunctionSummary {
        name: r.name.clone(), entry_point: r.entry.clone(), status: r.status.clone(),
        pseudocode_bytes: r.pseudocode.len(), incoming_calls: r.incoming,
        outgoing_calls: r.outgoing, subsystem: r.subsystem.clone(), quality_flags: r.flags.clone(),
    }
}

pub fn analyze_ghidra_export(path: impl AsRef<Path>) -> Result<GhidraReconstructionReport, GhidraAnalysisError> {
    let metadata = fs::metadata(path.as_ref())?;
    if metadata.len() > MAX_INPUT_BYTES { return Err(GhidraAnalysisError::InputTooLarge); }
    let bytes = fs::read(path)?;
    let root: Value = serde_json::from_slice(&bytes)?;
    let functions = root.get("functions").and_then(Value::as_array).ok_or(GhidraAnalysisError::MissingFunctions)?;
    if functions.len() > MAX_FUNCTIONS { return Err(GhidraAnalysisError::TooManyFunctions); }

    let mut records = Vec::with_capacity(functions.len());
    let mut by_name = HashMap::<String, usize>::new();
    for f in functions {
        let name = string_field(f, &["name"]).to_string();
        let entry = string_field(f, &["entry_point", "entryPoint", "address"]).to_string();
        let status = string_field(f, &["status"]).to_ascii_lowercase();
        let pseudocode = string_field(f, &["pseudocode", "decompiled_code"]).to_string();
        let thunk = f.get("is_thunk").and_then(Value::as_bool).unwrap_or(false);
        let mut flags = Vec::new();
        if pseudocode.trim().len() < 100 && !pseudocode.is_empty() { flags.push("very_short_pseudocode".into()); }
        if pseudocode.contains("halt_baddata") || pseudocode.contains("halt_bad_data") { flags.push("bad_data_marker".into()); }
        if pseudocode.contains("WARNING:") || pseudocode.contains("warning:") { flags.push("decompiler_warning".into()); }
        if pseudocode.trim().is_empty() && status == "completed" { flags.push("empty_completed_pseudocode".into()); }
        if status != "completed" { flags.push("decompilation_failed".into()); }
        let subsystem = classify(&format!("{name} {pseudocode}"));
        let idx = records.len();
        if !name.is_empty() { by_name.insert(name.clone(), idx); }
        records.push(Record { name, entry, status, pseudocode, thunk, flags, subsystem: subsystem.into(), incoming: 0, outgoing: 0 });
    }

    let mut edges = BTreeSet::<(usize, usize)>::new();
    for (caller, record) in records.iter().enumerate() {
        if record.status != "completed" { continue; }
        for token in call_identifiers(&record.pseudocode) {
            if let Some(&callee) = by_name.get(token) {
                if caller != callee { edges.insert((caller, callee)); }
            }
        }
    }
    for (caller, callee) in &edges {
        records[*caller].outgoing += 1;
        records[*callee].incoming += 1;
    }

    let completed = records.iter().filter(|r| r.status == "completed").count();
    let failed = records.len().saturating_sub(completed);
    let thunks = records.iter().filter(|r| r.thunk).count();
    let warning_count = records.iter().filter(|r| r.flags.iter().any(|f| f == "decompiler_warning")).count();
    let bad_data = records.iter().filter(|r| r.flags.iter().any(|f| f == "bad_data_marker")).count();
    let short = records.iter().filter(|r| r.flags.iter().any(|f| f == "very_short_pseudocode")).count();
    let no_edges = records.iter().filter(|r| r.status == "completed" && r.incoming == 0 && r.outgoing == 0).count();

    let mut groups = BTreeMap::<String, (usize, usize, usize, usize)>::new();
    for r in &records {
        let g = groups.entry(r.subsystem.clone()).or_default();
        g.0 += 1;
        if r.status == "completed" { g.1 += 1; } else { g.2 += 1; }
        if r.flags.iter().any(|f| f == "decompiler_warning" || f == "bad_data_marker") { g.3 += 1; }
    }
    let subsystem_summaries = groups.into_iter().map(|(subsystem, (functions, completed, failed, warning_functions))|
        SubsystemSummary { subsystem, functions, completed, failed, warning_functions }).collect();

    let call_edges = edges.iter().map(|(caller, callee)| CallEdge {
        caller: records[*caller].name.clone(),
        caller_entry_point: records[*caller].entry.clone(),
        callee: records[*callee].name.clone(),
        callee_entry_point: records[*callee].entry.clone(),
    }).collect::<Vec<_>>();

    let mut ranked = records.iter().collect::<Vec<_>>();
    ranked.sort_by(|a,b| b.incoming.cmp(&a.incoming).then_with(|| a.entry.cmp(&b.entry)));
    let most_called_functions = ranked.iter().take(MAX_REPORTED_FUNCTIONS).map(|r| summarize(r)).collect();
    ranked.sort_by(|a,b| {
        let a_failed = a.status != "completed";
        let b_failed = b.status != "completed";
        b_failed.cmp(&a_failed)
            .then_with(|| b.flags.len().cmp(&a.flags.len()))
            .then_with(|| a.entry.cmp(&b.entry))
    });
    let lowest_confidence_functions = ranked.iter().filter(|r| !r.flags.is_empty()).take(MAX_REPORTED_FUNCTIONS).map(|r| summarize(r)).collect();
    let failed_function_samples = records.iter().filter(|r| r.status != "completed").take(MAX_REPORTED_FUNCTIONS).map(|r| summarize(r)).collect();

    Ok(GhidraReconstructionReport {
        schema_version: 1,
        source_program: root.get("program_name").and_then(Value::as_str).map(str::to_string),
        source_language: root.get("language_id").and_then(Value::as_str).map(str::to_string),
        total_functions: records.len(), completed_functions: completed, failed_functions: failed,
        thunk_functions: thunks, functions_with_warnings: warning_count, functions_with_bad_data: bad_data,
        very_short_pseudocode: short, call_graph_edges: edges.len(), call_edges, functions_without_known_call_edges: no_edges,
        subsystem_summaries, most_called_functions, lowest_confidence_functions, failed_function_samples,
        limitations: vec![
            "Call edges are inferred from function identifiers present in pseudocode; indirect calls and unresolved pointers are not represented.".into(),
            "Subsystem labels are lexical hints, not semantic proof.".into(),
            "A completed Ghidra status does not establish pseudocode correctness or equivalence to original source.".into(),
            "This stage builds an analysis index and prioritization report; it does not automatically translate pseudocode into compilable Rust.".into(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_matching_builds_deterministic_call_graph_and_quality_counts() {
        let dir = std::env::temp_dir().join(format!("ghidra-analysis-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sample.json");
        fs::write(&path, br#"{
          "program_name":"sample.exe","language_id":"x86:LE:32:default",
          "functions":[
            {"name":"FUN_00401000","entry_point":"00401000","status":"completed","is_thunk":false,"pseudocode":"void render(){ FUN_00402000(); }"},
            {"name":"FUN_00402000","entry_point":"00402000","status":"completed","is_thunk":false,"pseudocode":"void physics(){ WARNING: uncertain; }"},
            {"name":"FUN_00403000","entry_point":"00403000","status":"failed","is_thunk":false,"error":"timeout"}
          ]}"#).unwrap();
        let report = analyze_ghidra_export(&path).unwrap();
        assert_eq!(report.total_functions, 3);
        assert_eq!(report.completed_functions, 2);
        assert_eq!(report.failed_functions, 1);
        assert_eq!(report.call_graph_edges, 1);
        assert_eq!(report.functions_with_warnings, 1);
        assert_eq!(report.call_edges[0].caller, "FUN_00401000");
        assert_eq!(report.call_edges[0].callee, "FUN_00402000");
        assert_eq!(report.most_called_functions[0].name, "FUN_00402000");
        assert_eq!(report.lowest_confidence_functions[0].name, "FUN_00403000");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn rejects_missing_function_array() {
        let dir = std::env::temp_dir().join(format!("ghidra-analysis-invalid-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.json");
        fs::write(&path, br#"{"program_name":"bad"}"#).unwrap();
        assert!(matches!(analyze_ghidra_export(&path), Err(GhidraAnalysisError::MissingFunctions)));
        fs::remove_dir_all(dir).unwrap();
    }
}
