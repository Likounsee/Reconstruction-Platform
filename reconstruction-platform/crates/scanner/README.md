# reconstruction-scanner

Local discovery and inventory library for Reconstruction Platform.

- Best-effort discovery of Steam, Epic Games Launcher and common GOG install roots.
- Manual folder selection through the scan API.
- Does not follow symbolic links.
- Incremental SHA-256 file hashing.
- Deterministic output and warnings for unreadable entries.
- Bounded traversal depth and file count.

Discovery cannot identify every standalone/custom installation. Users can always select a game folder manually.
