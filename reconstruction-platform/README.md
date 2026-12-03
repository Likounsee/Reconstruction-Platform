# Reconstruction Platform

Plateforme native Rust pour analyser localement des jeux PC éligibles, décrire leurs formats dans des Footprints, mémoriser des recettes déterministes dans des Playbooks et préparer leur reconstruction vers un moteur cible.

## Principes

- Les ressources commerciales restent sur le PC du joueur : aucun asset extrait n'est publié.
- Aucun contournement de DRM, d'anti-cheat ou de protection d'accès.
- Les outils tiers proviennent de leurs sources officielles et sont vérifiés avant exécution.
- Les Playbooks publiés contiennent des métadonnées et transformations, pas des ressources extraites.
- Client cible inférieur à 50 Mo, interface native GhostEngine 2D ; aucun Electron, Chromium, WebView2 ou Tauri.
- GhostEngine 3D est une cible ultérieure, pas une dépendance V1.

## Fondations livrées

Modèles Source/Target Footprint versionnés ; Playbooks Bincode 2 + Zstandard et BLAKE3 ; GhostSave v1 ; jeton de migration à usage unique en mémoire ; CLI de validation ; workflows Actions.

Les premiers extracteurs bornés Godot PCK et UnityFS sont disponibles ; le pipeline général d'assets, la déduction comportementale, l'IA locale, les runtimes et les intégrations moteur restent à développer. Voir docs/ROADMAP.md.

## CLI

Depuis ce dossier :

- `cargo run -p reconstruction-cli -- discover` : découverte locale best-effort des installations Steam, Epic et de certains emplacements GOG.
- `cargo run -p reconstruction-cli -- inspect-format --path "/chemin/vers/archive"` : inspection bornée des en-têtes UnityFS (versions 6 à 8) et Godot PCK (versions 0 à 4), sans extraction ni déchiffrement.
- `cargo run -p reconstruction-cli -- extract-format --path "/chemin/vers/archive" --output "/chemin/vers/staging"` : extraction des Godot PCK non chiffrés (v2-v4) et des UnityFS non chiffrés utilisant des blocs bruts, LZMA, LZ4 ou LZ4HC ; la destination doit ne pas exister.
- `cargo run -p reconstruction-cli -- scan --path "/chemin/vers/le/jeu"` : inventaire JSON avec empreinte SHA-256 de chaque fichier.
- `cargo run -p reconstruction-cli -- analyze --path "/chemin/vers/le/jeu"` : inventaire, détection des moteurs et extraction des versions depuis les métadonnées Unreal Build.version et les en-têtes UnityFS/Godot PCK validés, avec preuves classées.
- `cargo run -p reconstruction-cli -- scan --path "/chemin/vers/le/jeu" --max-files 500000 --max-depth 48` : limites de parcours personnalisées.
- `cargo test --workspace` : tests du workspace.

La découverte automatique n'est pas exhaustive. Les installations autonomes et les emplacements personnalisés peuvent être ajoutés en sélectionnant leur dossier. Le scanner ne suit pas les liens symboliques, lit les fichiers par blocs et signale les entrées illisibles. Il identifie aussi des signatures de conteneurs et de ressources depuis les premiers octets (UnityFS, Godot PCK, VPK, BSA/BA2, ZIP, 7z, WAD, DDS, PNG, etc.) sans se fier à l'extension. Le crate `reconstruction-formats` inspecte les en-têtes UnityFS et Godot PCK, et `reconstruction-analysis` réutilise ces métadonnées pour renseigner les versions exactes Unreal/Unity/Godot quand elles concordent. Il décompresse les tables UnityFS non chiffrées en LZ4/LZ4HC et lit leurs blocs et nœuds ; LZMA et LZHAM sont identifiés mais pas encore décodés. Pour les PCK v2 à v4 non chiffrés, il lit l’index puis peut extraire les fichiers en staging avec vérification MD5 et validation stricte des chemins. UnityFS peut aussi extraire les nœuds depuis des blocs bruts, LZMA, LZ4/LZ4HC, avec contrôle des tailles, des plages et des chemins ; LZHAM reste à prendre en charge. Les données chiffrées ne sont jamais déchiffrées. Les archives Unreal PAK nécessitent une analyse de leur footer et ne sont pas reconnues par cette seule détection d'en-tête.


### Unity SerializedFile (initial inspection)

The CLI provides `inspect-unity-serialized --path <file>` for Unity SerializedFile
header versions 9–50. It validates the classic 20-byte header (versions 9–21)
and the modern 48-byte large-file header (versions 22+), including 64-bit sizes
and offsets, metadata byte order, target platform, and serialized type count under
bounded metadata limits. Version-dependent TypeTree, object-table, and external
reference decoding are not supported yet. This is a first parsing stage, not a
claim of full Unity asset compatibility.
