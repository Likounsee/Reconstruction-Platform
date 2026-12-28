<p align="center">
  <img src="Assets/RemakeRS.logo.png" alt="RemakeRS Logo" width="1000">
</p>

**A Rust-based toolkit for understanding, analyzing, and preparing PC games for modern reconstruction.**

RemakeRS is an open-source research and engineering project. It analyzes eligible PC game installations locally, inspects executable code and asset formats, and builds the technical foundations for reconstructing game systems in a modern, testable architecture.

> **Development status:** active research and early implementation. RemakeRS does not yet automatically reconstruct a complete game or produce a fully playable equivalent.

- **Language:** Rust (Cargo workspace)
- **Execution model:** local-first; analysis runs on the user's machine
- **Initial research target:** Grand Theft Auto IV
- **Long-term scope:** multiple games, engines, formats, and CPU architectures
- **Technical documentation:** [Workspace README](reconstruction-platform/README.md)

## Project vision

The long-term goal is to build a generic reconstruction toolkit that can:

1. **Discover and inventory** game files, executables, formats, and resources.
2. **Analyze program structure**, including functions, references, dependencies, and observed runtime behavior.
3. **Understand game resources** and connect assets, scenes, scripts, and other data to the systems that use them.
4. **Reconstruct game systems** in a modern architecture, producing testable Rust implementations rather than mechanically translating pseudocode.
5. **Target multiple architectures**, starting with x86-64 and ARM64 where supported.
6. **Validate and improve behavior**, including correcting historical engine defects when expected behavior can be established through tests.
7. **Support visual profiles**, including a faithful Classic presentation and an Enhanced presentation, while keeping rendering independent from simulation and physics tick rates.
8. **Manage resource budgets**, including texture variants, mipmaps, levels of detail, memory use, and optional GPU acceleration.

The core must remain engine-agnostic. GTA IV is the first research target, not the limit of the project.

## Current implementation

### Available in the repository

- Rust workspace and command-line interface.
- Bounded local file scanning, SHA-256 inventories, and engine/format detection.
- Initial readers and partial extractors for selected Godot, Unity, and Unreal formats.
- Unity serialized-file inspection, object references, scene relationships, and partial resource export.
- A Ghidra bridge for headless decompilation and JSON export.
- Ghidra export analysis: function indexing, approximate direct-call graph inference, lexical subsystem hints, and pseudocode quality indicators.
- Automated tests and GitHub Actions workflows.
- Deterministic inventory snapshot comparison with added/removed/modified file reporting and incomplete-scan warnings.

### Work in progress

- More complete call graphs, including indirect calls and function-pointer resolution.
- Global data, structures, classes, and event-system analysis.
- Controlled runtime instrumentation and execution traces.
- Correlation between code, assets, and observed behavior.
- A decompiler-independent intermediate representation.
- Semantic reconstruction and verifiable Rust code generation.
- Differential tests between reference behavior and reconstructed systems.
- Target runtime systems for rendering, physics, audio, scripting, and in-game integration.
- Classic/Enhanced presentation profiles and memory/GPU budget management.

**Important limitations:** a function marked as completed by Ghidra is not necessarily correct. A call graph inferred from pseudocode can miss indirect calls and may contain false positives. Subsystem labels are heuristic hints, not semantic proof. The current analysis pipeline helps organize and prioritize research; it does not yet turn decompiled functions into working Rust code.

## Analyze a Ghidra export

After exporting an executable with Ghidra on your own machine, run the analysis from the `reconstruction-platform` directory:

```powershell
cargo run -p reconstruction-cli -- analyze-ghidra-export --path "./analysis/gtaiv-decompilation-fixed.json"
```

The command creates a JSON report covering functions, inferred direct calls, candidate subsystems, and items that need further review. The source export is not modified or uploaded.

To run Ghidra headlessly (Ghidra must be installed locally):

```powershell
cargo run -p reconstruction-cli -- decompile-ghidra --path "./GTAIV.exe" --ghidra "C:/ghidra/support/analyzeHeadless.bat" --project-dir "./ghidra-project" --output "./analysis/gtaiv-decompiled.json"
```

See the [technical workspace documentation](reconstruction-platform/README.md) for the other available commands and their limitations.

## Lightweight and local by design

RemakeRS is intended to remain usable without dedicated GPU hardware.

- Core scanning and static analysis are CPU-based.
- Ghidra is an optional external dependency, required only for workflows that use its decompiler.
- Parsers apply explicit limits to file sizes, traversal depth, offsets, and supported structures.
- Streaming, batching, caching, and resumable processing are design priorities for larger workloads.
- Expensive tasks such as dynamic instrumentation, large-scale asset generation, and enhanced rendering are intended to remain optional.
- GPU acceleration should improve suitable workloads, never be a prerequisite for basic analysis.

Exact minimum hardware requirements have not yet been benchmarked and are not advertised. Analyzing a large executable with Ghidra can require significantly more time and memory than ordinary scanning commands.

## Privacy, ownership, and game data

- Game executables, Ghidra exports, extracted assets, memory dumps, and proprietary pseudocode should remain in local user-controlled directories.
- Do not commit commercial game files, extracted assets, memory dumps, or proprietary analysis exports.
- Public test reports must be reviewed and sanitized before publication.
- The repository should contain source code, tests, report schemas, and documentation—not commercial game data.
- All analysis and modification workflows must respect applicable law, software licenses, and access restrictions. Private use does not automatically grant permission to redistribute a game or derivative work.

The initial goal is private development and testing. Any transfer of proprietary materials or public/commercial use must be handled with the appropriate rights-holder permissions and agreements.

## Build and test

Requirements: Rust and Cargo. The workspace currently declares Rust 1.85 as its minimum version.

From `reconstruction-platform/`:

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo build -p reconstruction-cli
```

The same commands can be run in Windows PowerShell when the Rust toolchain is installed.

## Engineering principles

- Safe Rust by default; unsafe code is forbidden at workspace level.
- Deterministic results wherever practical.
- No silent assumptions: unsupported or ambiguous formats must be reported.
- Every parser and transformer should test valid, truncated, malformed, and oversized inputs.
- Preserve source data and write outputs to dedicated locations.
- Never confuse decompiler pseudocode, reconstruction hypotheses, and verified behavior.

## Roadmap

1. **Harden static analysis:** improve tests, pseudocode quality scoring, symbols, and direct/indirect call resolution.
2. **Build a unified program model:** functions, types, global data, dependencies, and cross-references.
3. **Add controlled runtime observation:** execution traces, real call paths, and resource access.
4. **Connect code and resources:** scenes, textures, meshes, audio, scripts, and files.
5. **Define an intermediate representation** and reconstruct small isolated systems in Rust.
6. **Validate with differential tests** before expanding to larger subsystems.
7. **Build the target runtime:** simulation, decoupled rendering, audio, resources, and visual profiles.
8. **Expand carefully** to additional games, engines, and architectures.

Reliability and controlled resource use come before the amount of generated code. A small, verified reconstruction is more valuable than an entire game translated automatically but incorrectly.
