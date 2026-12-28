# GTA IV reverse-engineering target

## Initial executable target

The first target is the user's locally owned Steam installation of **Grand Theft Auto IV: Complete Edition**.

| Field | Reported value |
|---|---|
| File | `GTAIV.exe` |
| File version | `1.2.0.59` |
| Product version | `1.2.0.59` |
| File size | `17,425,752` bytes |
| SHA-256 | `08759a5516f9837920ea504436236bbab89d0826a8e4d04ff106345177b5345d` |

These values were supplied from the user's local PowerShell output. The fingerprint profile matches only when both the full digest and size agree. Architecture and PE metadata are read from the local executable at analysis time; they are not guessed from the version string.

## First command

From the repository root:

```powershell
cargo run --manifest-path .\reconstruction-platform\Cargo.toml -p reconstruction-cli -- identify-gta4 --path "A:\SteamLibrary\steamapps\common\Grand Theft Auto IV\GTAIV\GTAIV.exe"
```

The command emits JSON containing the SHA-256, exact-build match (if any), executable format, architecture, sections, imports/exports and parser limitations.

## Analysis principles

- Work on user-owned local files and keep original binaries out of Git.
- Inspection is read-only: never execute or patch the target as part of static analysis.
- Do not claim to recover original Rockstar C/C++ source. A disassembler produces machine instructions; a decompiler can produce approximate pseudocode.
- Keep build-specific addresses and signatures scoped to an exact executable fingerprint.
- Do not assume compatibility with GTA4-Reversed's 1.0.7.0 target. Revalidate every signature and structure for 1.2.0.59.
- Preserve unknowns and confidence levels in reports rather than inventing function names or class layouts.

## Next engineering steps

1. Add PE version-resource extraction and richer import/section summaries.
2. Add a Ghidra headless bridge with explicit tool-path configuration and version checks.
3. Export decompiler output and function metadata into a stable, versioned JSON schema.
4. Add GTA IV-specific signature packs only when independently validated against this build.
5. Build fixture-based tests that do not redistribute the game executable.
