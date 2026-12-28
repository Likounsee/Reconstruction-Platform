# GTA IV asset handoff

RemakeRS and the visual AI worker are deliberately separate programs.

## Responsibility boundary

RemakeRS is responsible for local format inspection, supported archive extraction, decompression, and decoding where the format and required access material are legitimately available. It writes extracted resources into a user-selected staging directory.

The independent AI worker consumes only that staging directory and its manifest. It must not need to understand RPF/IMG internals, and it must never modify the source installation or extracted originals in place.

This handoff does not bypass DRM, anti-cheat, licensing checks, or access controls. Encrypted/unsupported entries remain reported as unsupported until a documented, authorized decoder is implemented. No key guessing or executable patching is part of this pipeline.

Audio is intentionally excluded from the first asset-agent workflow.

## Generate a manifest

Run from `reconstruction-platform/`:

```powershell
cargo run -p reconstruction-cli --bin gta4-asset-handoff -- --input "D:/GTA4-extracted" --output "D:/GTA4-work/asset-manifest.json"
```

The output path must be outside the input directory and must not already exist. The tool:
- walks regular files deterministically and does not follow symlinks;
- hashes each indexed file with SHA-256;
- classifies textures, models, collisions, structured data, archives, and unknown binaries;
- skips audio, oversized files, and records the relevant totals;
- never writes into or modifies the input tree.

The JSON schema identifier is `remakers.asset-handoff.v1`. Each asset record includes a relative path, byte size, SHA-256 digest, detected-by-extension kind, and suggested working format. The extension classification is a hint, not proof of the underlying encoding.

## Next integration boundary

The independent agent should watch the extracted staging directory, read this manifest, and write all generated/converted results to a separate output tree. It should keep per-asset provenance (input digest, tool/model versions, workflow, output digest), retry state, and human approval status. A later RemakeRS importer can validate approved outputs and package them for a target runtime.

## Current limitations

This command creates an inventory/handoff manifest only. It does not decrypt RPF/IMG archives, decode Rockstar WTD/WDR/WDD/WFT payloads, generate textures, or create 3D models. Those are separate format-decoder and agent-worker tasks and must be implemented and tested against locally supplied fixtures.
