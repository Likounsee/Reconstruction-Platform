# RemakeRS — Technical Workspace Guide

RemakeRS is a native Rust toolkit for locally analyzing eligible PC game installations, describing source formats through versioned **Footprints**, recording deterministic transformation recipes in **Playbooks**, and preparing data for reconstruction into a target runtime.

This workspace is currently an analysis and format-tooling foundation. It does **not** yet reconstruct a complete game or produce a fully playable replacement.

## Core principles

- Commercial game resources stay on the user's machine; extracted assets are not published.
- No DRM, anti-cheat, or access-control bypassing.
- Third-party tools must come from official sources and be verified before execution.
- Published Playbooks contain metadata and transformation descriptions, not extracted proprietary resources.
- The target desktop client aims to stay below 50 MB and use a native GhostEngine 2D interface. Electron, Chromium, WebView2, and Tauri are not part of the target design.
- GhostEngine 3D is a later target, not a V1 dependency.

## Implemented foundations

- Versioned Source and Target Footprint models.
- Playbook serialization using Bincode 2, Zstandard, and BLAKE3.
- GhostSave v1 and an in-memory, single-use migration token.
- Validation CLI and GitHub Actions workflows.
- Bounded initial extractors for Godot PCK and UnityFS.
- Extensive partial Unity SerializedFile inspection and export tooling.
- Unreal PAK and IoStore inspection/extraction for explicitly supported, unencrypted layouts.
- Ghidra integration and post-export function analysis.

The general asset pipeline, behavioral inference, local AI assistance, target runtimes, and engine integrations remain under development. See [docs/ROADMAP.md](docs/ROADMAP.md).

## CLI reference

Run commands from this directory.

### Rockstar RAGE / GTA IV detection

The scanner recognizes Rockstar RPF2/RPF3 (GTA IV family) and RPF7 signatures, plus the GTA IV IMG V3 magic, independently of file extensions. It classifies `.rpf` and `.img` files as archives. Installation analysis maps these signatures and known GTA/RAGE executable names into the shared `Rage` engine family, with separate RPF and IMG component evidence. An archive extension by itself is deliberately insufficient. The `inspect-rockstar-archive` command now validates the supported GTA IV IMG V3 and RPF2/RPF3 headers and TOC bounds, and reports RPF encryption markers without attempting decryption. RPF7 is recognized by the scanner but is deliberately not parsed by this GTA IV-focused inspector. Entry decoding, filename recovery, and payload extraction remain future work.

### Rockstar archive inspection

Inspect a local GTA IV-era archive without modifying it or extracting game data:

```bash
cargo run -p reconstruction-cli -- inspect-rockstar-archive --path "/path/to/game/pc/models/cdimages/vehicles.img"
cargo run -p reconstruction-cli -- inspect-rockstar-archive --path "/path/to/game/pc/data/maps/props.rpf"
```

The report validates the IMG V3 or RPF2/RPF3 header, entry-array size, TOC offset, and file bounds. For unencrypted IMG V3 files it also decodes the descriptor table and filename list. You can extract ordinary (non-RSC) files into a new directory:

```bash
cargo run -p reconstruction-cli -- extract-gta4-img --path "/path/to/vehicles.img" --output "./vehicles-extracted"
```

The output directory must not already exist. Existing files are never overwritten. The extractor validates every block range, limits individual files and total output size, and rejects unsafe archive paths. RSC resources are listed but skipped because their resource headers are not decoded yet. Encrypted IMG headers and encrypted RPF TOCs are left untouched; RPF2/RPF3 entry decoding is still pending.

### Inventory snapshots

Capture two inventories at different points in time, then compare them without
re-reading or modifying the original game files:

```bash
cargo run -p reconstruction-cli -- scan --path "/path/to/game" > before.json
# Run this again after the game has been updated or changed.
cargo run -p reconstruction-cli -- scan --path "/path/to/game" > after.json
cargo run -p reconstruction-cli --bin remakers-snapshot -- --before before.json --after after.json --output changes.json
```

The comparison report lists added, removed, modified, and unchanged files using
their relative paths, SHA-256 digests, sizes, detected signatures, and file kinds.
It preserves scan warnings and sets `complete` to false if either inventory
contains warnings. Reports are deterministic and the output path must not already
exist. A moved file is represented as one removal and one addition; no rename is
guessed.

### Discovery and general analysis

- `cargo run -p reconstruction-cli -- discover` — best-effort discovery of local Steam, Epic, and selected GOG installations.
- `cargo run -p reconstruction-cli -- scan --path "/path/to/game"` — create a JSON file inventory with SHA-256 hashes.
- `cargo run -p reconstruction-cli -- scan --path "/path/to/game" --max-files 500000 --max-depth 48` — customize traversal limits.
- `cargo run -p reconstruction-cli -- analyze --path "/path/to/game"` — inventory files, detect engine families, and extract validated version evidence from Unreal Build.version and UnityFS/Godot PCK headers. The report distinguishes engine families from detected components such as Unity Mono/IL2CPP, Unreal IoStore/PAK, Godot GDScript/GDExtension, and Source VPK. File presence does not prove that a component is loaded at runtime. Unreal project/plugin descriptors are also inspected for declared modules, loading phases, enabled/disabled plugins, and target platforms; declarations do not prove that a module is compiled or loaded.

### Container and archive formats

- `cargo run -p reconstruction-cli -- inspect-format --path "/path/to/archive"` — bounded inspection of UnityFS headers (versions 6–8) and Godot PCK headers (versions 0–4), without extraction or decryption.
- `cargo run -p reconstruction-cli -- extract-format --path "/path/to/archive" --output "/path/to/staging"` — extract supported unencrypted Godot PCK (v2–v4) and UnityFS archives. UnityFS supports raw, LZMA, LZ4, and LZ4HC blocks. The destination directory must not already exist.
- `cargo run -p reconstruction-cli -- inspect-unreal-pak --path "/path/to/pakchunk0-Windows.pak"` — inspect Unreal PAK footer versions 1–11, validate the index range, and read encryption flags (v4+) and key GUIDs (v7+).
- `cargo run -p reconstruction-cli -- inspect-unreal-pak-index --path "/path/to/pakchunk0-Windows.pak"` — decode supported unencrypted PAK indexes: flat indexes v1–v9 and encoded v10/v11 indexes with full directory index, bit-packed data, and SHA-1 validation for secondary regions. Unsupported unencoded entries and deleted locations are rejected explicitly.
- `cargo run -p reconstruction-cli -- extract-unreal-pak --path "/path/to/pakchunk0-Windows.pak" --output "./pak-extracted"` — stage stored, uncompressed, unencrypted entries from PAK v1–v9. Local headers, data ranges, and SHA-1 hashes are validated. Compressed, encrypted, deleted, or unsafe-path entries fail the extraction.
- `cargo run -p reconstruction-cli -- extract-unreal-zen-cell-export --path "./package.zen" --container-header-version 5 --export-index 0 --output "./cell-export.bin"` — extract the raw serialized payload of an already-extracted UE 5.6 Verse Cell export, after range and size validation.
- `cargo run -p reconstruction-cli --bin extract-unreal-iostore-file -- --toc "/path/to/global.utoc" --file "Game/Content/Maps/Map.umap" --output "./Map.umap"` — extract a named file from the IoStore directory index. Supports mount-relative or full paths, rejects ambiguous/dangerous paths, encrypted containers, and unknown codecs, and does not derive output paths from untrusted input.

### Unity SerializedFile and resources

- `cargo run -p reconstruction-cli -- inspect-unity-serialized --path "/path/to/globalgamemanagers.assets"` — inspect the header and metadata prefix.
- `cargo run -p reconstruction-cli -- inspect-unity-objects --path "/path/to/sharedassets0.assets"` — index types, TypeTrees, objects, MonoScript/external references, and SerializeReference metadata (formats 19–26).
- `cargo run -p reconstruction-cli -- extract-unity-object --path "/path/to/sharedassets0.assets" --path-id 123 --output "/path/to/object-123.bin"` — extract one object's raw bytes (256 MiB maximum); the output must not already exist.
- `cargo run -p reconstruction-cli -- inspect-unity-references --path "/path/to/sharedassets0.assets"` — extract object-to-object PPtr references from inline TypeTrees.
- `cargo run -p reconstruction-cli -- index-unity --path "/path/to/game"` — create a JSON graph of files, objects, external dependencies, PPtr references, decoded scalar properties, and GameObject/Transform hierarchy.
- `cargo run -p reconstruction-cli -- export-unity-resources --path "/path/to/game" --output "/path/to/resources"` — export raw serialized Unity object payloads and a dependency manifest; this does not convert them into portable resources.
- `cargo run -p reconstruction-cli -- export-unity-streams --path "/path/to/game" --output "/path/to/streams"` — extract bounded external Texture2D and AudioClip stream ranges. The bytes remain raw and are not decoded as images or audio.
- `cargo run -p reconstruction-cli -- convert-unity-textures --path "/path/to/game" --output "/path/to/textures"` — convert supported external Texture2D RGB24, RGBA32, BGRA32, DXT1, DXT3, DXT5, BC4, and BC5 streams into 32-bit TGA images. Inline textures and unsupported formats are reported.
- `cargo run -p reconstruction-cli -- convert-unity-audio --path "/path/to/game" --output "/path/to/audio"` — convert supported external uncompressed PCM AudioClips (8/16/24/32-bit) to WAV. Compressed codecs, inline data, and unsupported streams are reported.
- `cargo run -p reconstruction-cli -- export-unity-meshes --path "/path/to/game" --output "/path/to/meshes"` — decode supported uncompressed Unity Mesh layouts and export glTF 2.0 plus binary buffers. Supports multiple and external vertex streams, UV0–UV7, four-influence skinning channels, renderer-specific skins, and preserved bind-pose matrices. Additional influences, blend shapes, and compressed Mesh layouts remain unsupported.
- `cargo run -p reconstruction-cli -- export-unity-materials --path "/path/to/game" --output "/path/to/materials"` — export saved Material properties, derive approximate PBR values, resolve texture references, and write a glTF 2.0 material library. Supported external textures are converted to PNG. Inline textures, unsupported formats, and ShaderLab/HLSL translation are not implemented.
- `cargo run -p reconstruction-cli -- export-unity-scenes --path "/path/to/game" --output "/path/to/scenes"` — export a scene-reconstruction manifest for detected `levelN` files, including SceneRoots, GameObjects, transforms, components, renderer/material references, PrefabInstances, and SkinnedMeshRenderer bone relationships. This is a manifest, not a playable scene serializer.

### Whole-installation executable decompilation

For a complete local pass over a game installation, use one command instead of manually selecting only the main EXE. This inventories the installation, identifies the engine family, inspects recognized PE/ELF/Mach-O executables and their imports/exports (including graphics API evidence), then submits each discovered executable or DLL/shared library to Ghidra headless:

```bash
cargo run --release -p reconstruction-cli -- decompile-installation \
  --path "/path/to/Grand Theft Auto IV" \
  --ghidra "/path/to/ghidra/support/analyzeHeadless" \
  --output "./remakers-output/gta4"
```

On Windows, pass `analyzeHeadless.bat` for `--ghidra`. Ghidra and a supported Java runtime must already be installed locally. The output directory must be new. The command creates:

- `report.json`: full file inventory, detected engine analysis, executable metadata, imported libraries/symbols and graphics/runtime technology evidence, plus per-binary decompilation status.
- `decompiled/*.json`: Ghidra C-like pseudocode for every function it can decompile in each submitted executable/library.
- `ghidra-projects/`: local Ghidra project databases for the imported binaries.

The pass processes PE, ELF and Mach-O files found under the game directory, including DLLs and shared libraries, not just the main game executable. Individual binary failures are recorded in the report and do not stop the remaining binaries. Safety limits currently cap the pass at 64 binaries and 1 GiB of aggregate executable data; files beyond those limits are reported as skipped. Ghidra's output is reconstructed pseudocode, not the original source code. Game data archives and asset payloads are not machine code and are handled by the separate format extractors.

### Ghidra analysis

After exporting a Ghidra JSON file locally:

```bash
cargo run -p reconstruction-cli -- analyze-ghidra-export --path "./analysis/gtaiv-decompilation-fixed.json"
```

This indexes functions, infers approximate direct-call relationships from visible pseudocode calls, groups functions into candidate subsystems (rendering, physics, audio, AI/navigation, animation, streaming/resources, networking, and gameplay), and flags empty/short pseudocode, `halt_baddata` markers, and Ghidra warnings. It also ranks highly referenced functions and functions that deserve manual review.

Indirect calls, function pointers, and calls omitted by Ghidra remain unresolved. Subsystem groups are lexical hints, not semantic conclusions. This analysis organizes reconstruction work; it does not translate pseudocode into Rust.

To run headless Ghidra locally:

```bash
cargo run -p reconstruction-cli -- decompile-ghidra --path "./Game.exe" --ghidra "C:/ghidra/support/analyzeHeadless.bat" --project-dir "./ghidra-project" --output "./analysis/game-decompiled.json"
```

Ghidra must be installed locally. Its pseudocode is an approximation, not the original source code.

## Current format and parser limitations

### General scanning

The scanner is best-effort; standalone installations and custom library locations can be added manually. It does not follow symbolic links, reads files in chunks, and reports unreadable entries. It detects signatures from file contents rather than trusting extensions, including UnityFS, Godot PCK, VPK, BSA/BA2, ZIP, 7z, WAD, DDS, and PNG.

### Godot and UnityFS

The formats crate reads UnityFS (formats 6–8) and Godot PCK (formats 0–4). It parses supported unencrypted PCK v2–v4 indexes with size, entry-count, and path-length limits, validates data ranges, rejects unsafe paths, and verifies extracted file MD5 hashes. UnityFS supports raw, LZMA, LZ4, and LZ4HC blocks, including nodes spanning multiple blocks. LZHAM, encrypted/protected archives, and ambiguous layouts remain unsupported. Encrypted data is never decrypted.

### Unreal

The repository includes an Unreal PAK footer inspector for v1–v11, a classic index decoder for supported unencrypted v1–v9 layouts (including v8A/v8B variants), and limited extraction of stored, unencrypted entries. Compressed extraction and unsupported encoded v10/v11 entries remain future work.

### Unity SerializedFile

The CLI inspects headers v9–v50 and parses metadata for v19–v26. It decodes regular type entries, inline TypeTree nodes, the 114-entry Unity common string table, type dependencies, object indexes, MonoScript references, external file references, SerializeReference type entries, and Unity 6.7 shared-subtree records. External TypeTree archive resolution and interpretation of external shared-subtree blobs are not implemented.

Individual object payloads can be extracted by PathID as raw bytes, with a 256 MiB limit and no execution. The reference inspector walks supported inline TypeTrees to extract PPtr references and scalar properties. The Unity indexer builds deterministic object-to-object edges and resolves targets only when both the external file and target PathID are present in the scanned installation. Unsupported payload shapes are reported rather than silently treated as decoded.

GameObject names, layers, tags, and active states are decoded when TypeTrees are present. Transform and RectTransform local position, rotation, and scale are reconstructed. Objects in `levelN` files are associated with their scene file. The graph indexes typed component attachments, Unity SceneRoots, PrefabInstances, prefab sources, transform parents, property overrides, and added/removed GameObject/component references. Prefab records are not yet applied to instantiate a final hierarchy.

A typed resource catalog covers common Mesh, Texture2D, Material, Shader, AudioClip, Sprite, AnimationClip, Avatar, Font, TextAsset, VideoClip, and ComputeShader objects. Mesh export supports selected uncompressed multi-stream layouts, external vertex streams, UV0–UV7, and four-influence skinning. Material export provides best-effort PBR approximations and texture-slot bindings. This is still a partial parser, not full Unity asset compatibility: external shared TypeTrees, complete SerializeReference registry decoding, all component schemas, unsupported resource formats, shader translation, full prefab instantiation, and playable game output remain future work.

## Build and test

From this directory:

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo build -p reconstruction-cli
```

## Resource and safety model

- Scanning and static parsing are CPU-first; a dedicated GPU is not required for these commands.
- Parsers use explicit bounds for file sizes, traversal, offsets, and supported structures.
- Large workloads should be processed incrementally; avoid loading or extracting more data than a task needs.
- Original installations are not modified by inspection commands.
- Unsupported, encrypted, ambiguous, or unsafe inputs must fail explicitly rather than being guessed or silently altered.
- No DRM, anti-cheat, or access-control bypassing is implemented.
- Keep executables, extracted assets, memory dumps, and proprietary analysis exports out of Git.
- Private analysis does not automatically grant permission to redistribute proprietary files or derivative works.

## Workspace packages

The current Cargo package and crate identifiers retain the `reconstruction-*` prefix for compatibility with existing commands and internal dependencies. The public project name is **RemakeRS**. These internal identifiers can be renamed in a dedicated migration later, with all manifests, imports, CI workflows, and user-facing commands updated together.

## Run the test suite

```bash
cargo test --workspace
```

Capture two inventories at different points in time, then compare them without
re-reading or modifying the original game files:

```bash
cargo run -p reconstruction-cli -- scan --path "/path/to/game" > before.json
# Run this again after the game has been updated or changed.
cargo run -p reconstruction-cli -- scan --path "/path/to/game" > after.json
cargo run -p reconstruction-cli --bin remakers-snapshot -- --before before.json --after after.json --output changes.json
```

The comparison report lists added, removed, modified, and unchanged files using
their relative paths, SHA-256 digests, sizes, detected signatures, and file kinds.
It preserves scan warnings and sets `complete` to false if either inventory
contains warnings. Reports are deterministic and the output path must not already
exist. A moved file is represented as one removal and one addition; no rename is
guessed.

### Discovery and general analysis

- `cargo run -p reconstruction-cli -- discover` — best-effort discovery of local Steam, Epic, and selected GOG installations.
- `cargo run -p reconstruction-cli -- scan --path "/path/to/game"` — create a JSON file inventory with SHA-256 hashes.
- `cargo run -p reconstruction-cli -- scan --path "/path/to/game" --max-files 500000 --max-depth 48` — customize traversal limits.
- `cargo run -p reconstruction-cli -- analyze --path "/path/to/game"` — inventory files, detect engine families, and extract validated version evidence from Unreal Build.version and UnityFS/Godot PCK headers. The report distinguishes engine families from detected components such as Unity Mono/IL2CPP, Unreal IoStore/PAK, Godot GDScript/GDExtension, and Source VPK. File presence does not prove that a component is loaded at runtime. Unreal project/plugin descriptors are also inspected for declared modules, loading phases, enabled/disabled plugins, and target platforms; declarations do not prove that a module is compiled or loaded.

### Container and archive formats

- `cargo run -p reconstruction-cli -- inspect-format --path "/path/to/archive"` — bounded inspection of UnityFS headers (versions 6–8) and Godot PCK headers (versions 0–4), without extraction or decryption.
- `cargo run -p reconstruction-cli -- extract-format --path "/path/to/archive" --output "/path/to/staging"` — extract supported unencrypted Godot PCK (v2–v4) and UnityFS archives. UnityFS supports raw, LZMA, LZ4, and LZ4HC blocks. The destination directory must not already exist.
- `cargo run -p reconstruction-cli -- inspect-unreal-pak --path "/path/to/pakchunk0-Windows.pak"` — inspect Unreal PAK footer versions 1–11, validate the index range, and read encryption flags (v4+) and key GUIDs (v7+).
- `cargo run -p reconstruction-cli -- inspect-unreal-pak-index --path "/path/to/pakchunk0-Windows.pak"` — decode supported unencrypted PAK indexes: flat indexes v1–v9 and encoded v10/v11 indexes with full directory index, bit-packed data, and SHA-1 validation for secondary regions. Unsupported unencoded entries and deleted locations are rejected explicitly.
- `cargo run -p reconstruction-cli -- extract-unreal-pak --path "/path/to/pakchunk0-Windows.pak" --output "./pak-extracted"` — stage stored, uncompressed, unencrypted entries from PAK v1–v9. Local headers, data ranges, and SHA-1 hashes are validated. Compressed, encrypted, deleted, or unsafe-path entries fail the extraction.
- `cargo run -p reconstruction-cli -- extract-unreal-zen-cell-export --path "./package.zen" --container-header-version 5 --export-index 0 --output "./cell-export.bin"` — extract the raw serialized payload of an already-extracted UE 5.6 Verse Cell export, after range and size validation.
- `cargo run -p reconstruction-cli --bin extract-unreal-iostore-file -- --toc "/path/to/global.utoc" --file "Game/Content/Maps/Map.umap" --output "./Map.umap"` — extract a named file from the IoStore directory index. Supports mount-relative or full paths, rejects ambiguous/dangerous paths, encrypted containers, and unknown codecs, and does not derive output paths from untrusted input.

### Unity SerializedFile and resources

- `cargo run -p reconstruction-cli -- inspect-unity-serialized --path "/path/to/globalgamemanagers.assets"` — inspect the header and metadata prefix.
- `cargo run -p reconstruction-cli -- inspect-unity-objects --path "/path/to/sharedassets0.assets"` — index types, TypeTrees, objects, MonoScript/external references, and SerializeReference metadata (formats 19–26).
- `cargo run -p reconstruction-cli -- extract-unity-object --path "/path/to/sharedassets0.assets" --path-id 123 --output "/path/to/object-123.bin"` — extract one object's raw bytes (256 MiB maximum); the output must not already exist.
- `cargo run -p reconstruction-cli -- inspect-unity-references --path "/path/to/sharedassets0.assets"` — extract object-to-object PPtr references from inline TypeTrees.
- `cargo run -p reconstruction-cli -- index-unity --path "/path/to/game"` — create a JSON graph of files, objects, external dependencies, PPtr references, decoded scalar properties, and GameObject/Transform hierarchy.
- `cargo run -p reconstruction-cli -- export-unity-resources --path "/path/to/game" --output "/path/to/resources"` — export raw serialized Unity object payloads and a dependency manifest; this does not convert them into portable resources.
- `cargo run -p reconstruction-cli -- export-unity-streams --path "/path/to/game" --output "/path/to/streams"` — extract bounded external Texture2D and AudioClip stream ranges. The bytes remain raw and are not decoded as images or audio.
- `cargo run -p reconstruction-cli -- convert-unity-textures --path "/path/to/game" --output "/path/to/textures"` — convert supported external Texture2D RGB24, RGBA32, BGRA32, DXT1, DXT3, DXT5, BC4, and BC5 streams into 32-bit TGA images. Inline textures and unsupported formats are reported.
- `cargo run -p reconstruction-cli -- convert-unity-audio --path "/path/to/game" --output "/path/to/audio"` — convert supported external uncompressed PCM AudioClips (8/16/24/32-bit) to WAV. Compressed codecs, inline data, and unsupported streams are reported.
- `cargo run -p reconstruction-cli -- export-unity-meshes --path "/path/to/game" --output "/path/to/meshes"` — decode supported uncompressed Unity Mesh layouts and export glTF 2.0 plus binary buffers. Supports multiple and external vertex streams, UV0–UV7, four-influence skinning channels, renderer-specific skins, and preserved bind-pose matrices. Additional influences, blend shapes, and compressed Mesh layouts remain unsupported.
- `cargo run -p reconstruction-cli -- export-unity-materials --path "/path/to/game" --output "/path/to/materials"` — export saved Material properties, derive approximate PBR values, resolve texture references, and write a glTF 2.0 material library. Supported external textures are converted to PNG. Inline textures, unsupported formats, and ShaderLab/HLSL translation are not implemented.
- `cargo run -p reconstruction-cli -- export-unity-scenes --path "/path/to/game" --output "/path/to/scenes"` — export a scene-reconstruction manifest for detected `levelN` files, including SceneRoots, GameObjects, transforms, components, renderer/material references, PrefabInstances, and SkinnedMeshRenderer bone relationships. This is a manifest, not a playable scene serializer.

### Ghidra analysis

After exporting a Ghidra JSON file locally:

```bash
cargo run -p reconstruction-cli -- analyze-ghidra-export --path "./analysis/gtaiv-decompilation-fixed.json"
```

This indexes functions, infers approximate direct-call relationships from visible pseudocode calls, groups functions into candidate subsystems (rendering, physics, audio, AI/navigation, animation, streaming/resources, networking, and gameplay), and flags empty/short pseudocode, `halt_baddata` markers, and Ghidra warnings. It also ranks highly referenced functions and functions that deserve manual review.

Indirect calls, function pointers, and calls omitted by Ghidra remain unresolved. Subsystem groups are lexical hints, not semantic conclusions. This analysis organizes reconstruction work; it does not translate pseudocode into Rust.

To run headless Ghidra locally:

```bash
cargo run -p reconstruction-cli -- decompile-ghidra --path "./Game.exe" --ghidra "C:/ghidra/support/analyzeHeadless.bat" --project-dir "./ghidra-project" --output "./analysis/game-decompiled.json"
```

Ghidra must be installed locally. Its pseudocode is an approximation, not the original source code.

## Current format and parser limitations

### General scanning

The scanner is best-effort; standalone installations and custom library locations can be added manually. It does not follow symbolic links, reads files in chunks, and reports unreadable entries. It detects signatures from file contents rather than trusting extensions, including UnityFS, Godot PCK, VPK, BSA/BA2, ZIP, 7z, WAD, DDS, and PNG.

### Godot and UnityFS

The formats crate reads UnityFS (formats 6–8) and Godot PCK (formats 0–4). It parses supported unencrypted PCK v2–v4 indexes with size, entry-count, and path-length limits, validates data ranges, rejects unsafe paths, and verifies extracted file MD5 hashes. UnityFS supports raw, LZMA, LZ4, and LZ4HC blocks, including nodes spanning multiple blocks. LZHAM, encrypted/protected archives, and ambiguous layouts remain unsupported. Encrypted data is never decrypted.

### Unreal

The repository includes an Unreal PAK footer inspector for v1–v11, a classic index decoder for supported unencrypted v1–v9 layouts (including v8A/v8B variants), and limited extraction of stored, unencrypted entries. Compressed extraction and unsupported encoded v10/v11 entries remain future work.

### Unity SerializedFile

The CLI inspects headers v9–v50 and parses metadata for v19–v26. It decodes regular type entries, inline TypeTree nodes, the 114-entry Unity common string table, type dependencies, object indexes, MonoScript references, external file references, SerializeReference type entries, and Unity 6.7 shared-subtree records. External TypeTree archive resolution and interpretation of external shared-subtree blobs are not implemented.

Individual object payloads can be extracted by PathID as raw bytes, with a 256 MiB limit and no execution. The reference inspector walks supported inline TypeTrees to extract PPtr references and scalar properties. The Unity indexer builds deterministic object-to-object edges and resolves targets only when both the external file and target PathID are present in the scanned installation. Unsupported payload shapes are reported rather than silently treated as decoded.

GameObject names, layers, tags, and active states are decoded when TypeTrees are present. Transform and RectTransform local position, rotation, and scale are reconstructed. Objects in `levelN` files are associated with their scene file. The graph indexes typed component attachments, Unity SceneRoots, PrefabInstances, prefab sources, transform parents, property overrides, and added/removed GameObject/component references. Prefab records are not yet applied to instantiate a final hierarchy.

A typed resource catalog covers common Mesh, Texture2D, Material, Shader, AudioClip, Sprite, AnimationClip, Avatar, Font, TextAsset, VideoClip, and ComputeShader objects. Mesh export supports selected uncompressed multi-stream layouts, external vertex streams, UV0–UV7, and four-influence skinning. Material export provides best-effort PBR approximations and texture-slot bindings. This is still a partial parser, not full Unity asset compatibility: external shared TypeTrees, complete SerializeReference registry decoding, all component schemas, unsupported resource formats, shader translation, full prefab instantiation, and playable game output remain future work.

## Build and test

From this directory:

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo build -p reconstruction-cli
```

## Resource and safety model

- Scanning and static parsing are CPU-first; a dedicated GPU is not required for these commands.
- Parsers use explicit bounds for file sizes, traversal, offsets, and supported structures.
- Large workloads should be processed incrementally; avoid loading or extracting more data than a task needs.
- Original installations are not modified by inspection commands.
- Unsupported, encrypted, ambiguous, or unsafe inputs must fail explicitly rather than being guessed or silently altered.
- No DRM, anti-cheat, or access-control bypassing is implemented.
- Keep executables, extracted assets, memory dumps, and proprietary analysis exports out of Git.
- Private analysis does not automatically grant permission to redistribute proprietary files or derivative works.

## Workspace packages

The current Cargo package and crate identifiers retain the `reconstruction-*` prefix for compatibility with existing commands and internal dependencies. The public project name is **RemakeRS**. These internal identifiers can be renamed in a dedicated migration later, with all manifests, imports, CI workflows, and user-facing commands updated together.

## Run the test suite

```bash
cargo test --workspace
```
