use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
use thiserror::Error;

const GHIDRA_SCRIPT: &str = include_str!("../scripts/ExportDecompiled.java");
const GHIDRA_PRESCRIPT: &str = include_str!("../scripts/DisableAddressTableAnalyzer.java");

#[derive(Debug, Clone)]
pub struct GhidraConfig {
    pub binary: PathBuf,
    pub analyze_headless: PathBuf,
    pub project_dir: PathBuf,
    pub project_name: String,
    pub output: PathBuf,
    pub timeout_seconds: u64,
    pub function_timeout_seconds: u32,
}

/// Imports several executables in one headless process and exports one JSON per program.
#[derive(Debug, Clone)]
pub struct GhidraBatchConfig {
    pub binaries: Vec<PathBuf>,
    pub analyze_headless: PathBuf,
    pub project_dir: PathBuf,
    pub project_name: String,
    pub output_dir: PathBuf,
    pub log_file: PathBuf,
    pub timeout_seconds: u64,
    pub function_timeout_seconds: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecompilationRunReport {
    pub binary: String,
    pub output: String,
    pub project_name: String,
    pub functions_decompiled: usize,
    pub functions_failed: usize,
    pub output_bytes: u64,
    pub process_exit_code: i32,
    pub elapsed_ms: u128,
    pub engine: &'static str,
    pub note: &'static str,
}

#[derive(Debug, Error)]
pub enum GhidraBridgeError {
    #[error("input binary does not exist: {0}")]
    MissingBinary(PathBuf),
    #[error("Ghidra headless executable does not exist: {0}")]
    MissingGhidra(PathBuf),
    #[error("output already exists; choose a new output path: {0}")]
    OutputExists(PathBuf),
    #[error("invalid Ghidra project name; use ASCII letters, digits, '-' or '_'")]
    InvalidProjectName,
    #[error("timeout values must be between 1 and 86400 seconds")]
    InvalidTimeout,
    #[error("failed to prepare Ghidra script: {0}")]
    Io(#[from] std::io::Error),
    #[error("Ghidra process timed out after {0} seconds")]
    TimedOut(u64),
    #[error("Ghidra exited with status {0}; inspect its console output")]
    ProcessFailed(i32),
    #[error("Ghidra did not create the requested JSON report: {0}")]
    MissingReport(PathBuf),
    #[error("Ghidra report is not valid JSON: {0}")]
    InvalidReport(#[from] serde_json::Error),
}

pub fn decompile_with_ghidra(mut config: GhidraConfig) -> Result<DecompilationRunReport, GhidraBridgeError> {
    validate_config(&config)?;

    // Ghidra's ProjectLocator rejects relative project paths (and path elements
    // beginning with '.'). Resolve every path before invoking analyzeHeadless,
    // whose working directory may differ from the caller's directory.
    if !config.binary.is_file() {
        return Err(GhidraBridgeError::MissingBinary(config.binary));
    }
    config.binary = fs::canonicalize(&config.binary)?;
    if !config.analyze_headless.is_file() {
        return Err(GhidraBridgeError::MissingGhidra(config.analyze_headless));
    }
    config.analyze_headless = fs::canonicalize(&config.analyze_headless)?;

    fs::create_dir_all(&config.project_dir)?;
    config.project_dir = fs::canonicalize(&config.project_dir)?;

    let output_parent = config.output.parent().filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(output_parent)?;
    let output_name = config.output.file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "output path must include a file name"))?
        .to_os_string();
    config.output = fs::canonicalize(output_parent)?.join(output_name);

    if config.output.exists() {
        return Err(GhidraBridgeError::OutputExists(config.output));
    }

    let script_dir = config.project_dir.join(format!(".reconstruction-ghidra-{}", std::process::id()));
    fs::create_dir_all(&script_dir)?;
    let script_path = script_dir.join("ExportDecompiled.java");
    fs::write(&script_path, GHIDRA_SCRIPT)?;
    let prescript_path = script_dir.join("DisableAddressTableAnalyzer.java");
    fs::write(&prescript_path, GHIDRA_PRESCRIPT)?;

    let args = vec![
        config.project_dir.to_string_lossy().into_owned(),
        config.project_name.clone(),
        "-import".to_owned(),
        config.binary.to_string_lossy().into_owned(),
        "-scriptPath".to_owned(),
        script_dir.to_string_lossy().into_owned(),
        "-preScript".to_owned(),
        "DisableAddressTableAnalyzer.java".to_owned(),
        "-postScript".to_owned(),
        "ExportDecompiled.java".to_owned(),
        config.output.to_string_lossy().into_owned(),
        config.function_timeout_seconds.to_string(),
    ];

    let started = Instant::now();
    let mut child = spawn_ghidra(&config.analyze_headless, &args, &script_dir, None)?;
    let wait_result = wait_with_timeout(&mut child, config.timeout_seconds);
    let _ = fs::remove_dir_all(&script_dir);
    let status = wait_result?;

    if !status.success() {
        return Err(GhidraBridgeError::ProcessFailed(status.code().unwrap_or(-1)));
    }
    if !config.output.is_file() {
        return Err(GhidraBridgeError::MissingReport(config.output));
    }

    let bytes = fs::read(&config.output)?;
    let report: serde_json::Value = serde_json::from_slice(&bytes)?;
    let functions = report.get("functions").and_then(|v| v.as_array()).map_or(0, Vec::len);
    let failed = report.get("failed_functions").and_then(|v| v.as_u64()).unwrap_or(0) as usize;

    Ok(DecompilationRunReport {
        binary: config.binary.to_string_lossy().into_owned(),
        output: config.output.to_string_lossy().into_owned(),
        project_name: config.project_name,
        functions_decompiled: functions.saturating_sub(failed),
        functions_failed: failed,
        output_bytes: bytes.len() as u64,
        process_exit_code: status.code().unwrap_or(0),
        elapsed_ms: started.elapsed().as_millis(),
        engine: "Ghidra Decompiler",
        note: "Pseudocode is an approximation, not the original source code. The input binary is imported for analysis and is not patched.",
    })
}

pub fn decompile_with_ghidra_batch(mut config: GhidraBatchConfig) -> Result<(), GhidraBridgeError> {
    if config.binaries.is_empty() { return Ok(()); }
    let validation = GhidraConfig {
        binary: config.binaries[0].clone(),
        analyze_headless: config.analyze_headless.clone(),
        project_dir: config.project_dir.clone(),
        project_name: config.project_name.clone(),
        output: config.output_dir.join("batch-validation.json"),
        timeout_seconds: config.timeout_seconds,
        function_timeout_seconds: config.function_timeout_seconds,
    };
    validate_config(&validation)?;

    if !config.analyze_headless.is_file() {
        return Err(GhidraBridgeError::MissingGhidra(config.analyze_headless));
    }
    config.analyze_headless = fs::canonicalize(&config.analyze_headless)?;
    for binary in &mut config.binaries {
        if !binary.is_file() { return Err(GhidraBridgeError::MissingBinary(binary.clone())); }
        *binary = fs::canonicalize(binary)?;
    }

    fs::create_dir_all(&config.project_dir)?;
    config.project_dir = fs::canonicalize(&config.project_dir)?;
    fs::create_dir_all(&config.output_dir)?;
    config.output_dir = fs::canonicalize(&config.output_dir)?;

    let script_dir = config.project_dir.join(format!(".reconstruction-ghidra-batch-{}", std::process::id()));
    fs::create_dir_all(&script_dir)?;
    let script_path = script_dir.join("ExportDecompiled.java");
    fs::write(&script_path, GHIDRA_SCRIPT)?;
    let prescript_path = script_dir.join("DisableAddressTableAnalyzer.java");
    fs::write(&prescript_path, GHIDRA_PRESCRIPT)?;

    let mut args = vec![
        config.project_dir.to_string_lossy().into_owned(),
        config.project_name,
        "-import".to_owned(),
    ];
    args.extend(config.binaries.iter().map(|path| path.to_string_lossy().into_owned()));
    args.extend([
        "-scriptPath".to_owned(),
        script_dir.to_string_lossy().into_owned(),
        "-preScript".to_owned(),
        "DisableAddressTableAnalyzer.java".to_owned(),
        "-postScript".to_owned(),
        "ExportDecompiled.java".to_owned(),
        config.output_dir.to_string_lossy().into_owned(),
        config.function_timeout_seconds.to_string(),
    ]);

    let mut child = spawn_ghidra(&config.analyze_headless, &args, &script_dir, Some(&config.log_file))?;
    let wait_result = wait_with_timeout(&mut child, config.timeout_seconds);
    let _ = fs::remove_dir_all(&script_dir);
    let status = wait_result?;
    if !status.success() {
        return Err(GhidraBridgeError::ProcessFailed(status.code().unwrap_or(-1)));
    }
    Ok(())
}

fn validate_config(config: &GhidraConfig) -> Result<(), GhidraBridgeError> {
    if config.project_name.is_empty()
        || !config.project_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(GhidraBridgeError::InvalidProjectName);
    }
    if !(1..=86_400).contains(&config.timeout_seconds)
        || !(1..=86_400).contains(&config.function_timeout_seconds)
    {
        return Err(GhidraBridgeError::InvalidTimeout);
    }
    Ok(())
}

fn spawn_ghidra(executable: &Path, args: &[String], script_dir: &Path, log_file: Option<&Path>) -> Result<Child, std::io::Error> {
    let (stdout, stderr) = if let Some(path) = log_file {
        let output = fs::File::create(path)?;
        (Stdio::from(output.try_clone()?), Stdio::from(output))
    } else {
        (Stdio::inherit(), Stdio::inherit())
    };
    let is_batch = executable.extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd")
    });

    #[cfg(windows)]
    if is_batch {
        // Rust canonicalize() returns Win32 extended-length paths (\\?\...).
        // cmd.exe cannot execute a batch file through that namespace, so strip
        // the prefix only for the command-shell boundary.
        let wrapper = script_dir.join("run-ghidra.cmd");
        let mut source = String::from("@echo off\r\nsetlocal DisableDelayedExpansion\r\ncall ");
        source.push_str(&cmd_batch_quote(&cmd_compatible_path(&executable.to_string_lossy())));
        for arg in args {
            source.push(' ');
            source.push_str(&cmd_batch_quote(&cmd_compatible_path(arg)));
        }
        source.push_str("\r\nexit /b %ERRORLEVEL%\r\n");
        fs::write(&wrapper, source)?;

        let wrapper_path = cmd_compatible_path(&wrapper.to_string_lossy());

        // cmd.exe parses its /c tail using cmd syntax, not the Windows CRT
        // argv rules. Command::arg() applies CRT quoting and turns the quotes
        // into literal backslash-quote sequences, which cmd then tries to run
        // as part of the filename. raw_arg() is required for this one boundary.
        use std::os::windows::process::CommandExt;
        let command_line = format!(r#"/d /s /c ""{}"" "#, wrapper_path);
        return Command::new("cmd.exe")
            .raw_arg(command_line)
            .stdout(stdout)
            .stderr(stderr)
            .stdin(Stdio::null())
            .spawn();
    }

    #[cfg(not(windows))]
    let _ = (is_batch, script_dir);

    Command::new(executable)
        .args(args)
        .stdout(stdout)
        .stderr(stderr)
        .stdin(Stdio::null())
        .spawn()
}

#[cfg(windows)]
fn cmd_compatible_path(value: &str) -> String {
    if let Some(path) = value.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", path)
    } else {
        value.strip_prefix(r"\\?\").unwrap_or(value).to_owned()
    }
}

#[cfg(windows)]
fn cmd_batch_quote(value: &str) -> String {
    // Percent signs are doubled because this text is written into a batch file.
    // The surrounding quotes protect spaces and cmd metacharacters.
    format!("\"{}\"", value.replace('%', "%%"))
}

fn wait_with_timeout(child: &mut Child, timeout_seconds: u64) -> Result<ExitStatus, GhidraBridgeError> {
    let deadline = Instant::now() + Duration::from_secs(timeout_seconds);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(GhidraBridgeError::TimedOut(timeout_seconds));
        }
        thread::sleep(Duration::from_millis(200));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> GhidraConfig {
        GhidraConfig {
            binary: "game.exe".into(),
            analyze_headless: "analyzeHeadless".into(),
            project_dir: "ghidra-project".into(),
            project_name: "test_project-01".into(),
            output: "decompilation.json".into(),
            timeout_seconds: 3600,
            function_timeout_seconds: 60,
        }
    }

    #[test]
    fn accepts_safe_project_names_and_bounded_timeouts() {
        assert!(validate_config(&config()).is_ok());
    }

    #[test]
    fn rejects_project_names_that_could_be_interpreted_as_paths() {
        let mut cfg = config();
        cfg.project_name = "../outside".into();
        assert!(matches!(validate_config(&cfg), Err(GhidraBridgeError::InvalidProjectName)));
    }

    #[test]
    fn rejects_zero_or_excessive_timeouts() {
        let mut cfg = config();
        cfg.timeout_seconds = 0;
        assert!(matches!(validate_config(&cfg), Err(GhidraBridgeError::InvalidTimeout)));
        cfg.timeout_seconds = 86_401;
        assert!(matches!(validate_config(&cfg), Err(GhidraBridgeError::InvalidTimeout)));
    }

    #[test]
    fn ghidra_script_emits_structured_function_metadata() {
        assert!(GHIDRA_SCRIPT.contains("decompileFunction"));
        assert!(GHIDRA_SCRIPT.contains("entry_point"));
        assert!(GHIDRA_SCRIPT.contains("pseudocode"));
        assert!(GHIDRA_SCRIPT.contains("source_path"));
        assert!(GHIDRA_SCRIPT.contains("getExecutablePath"));
        assert!(GHIDRA_PRESCRIPT.contains("Create Address Tables"));
        assert!(GHIDRA_PRESCRIPT.contains("setAnalysisOption"));
    }
}
