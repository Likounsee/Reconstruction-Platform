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
- `cargo run -p reconstruction-cli -- inspect-unreal-pak --path "/chemin/vers/pakchunk0-Windows.pak"` : lecture du footer PAK Unreal (versions 1 à 11), validation de la plage de l’index, lecture du drapeau de chiffrement (v4+) et du GUID de clé (v7+).
- `cargo run -p reconstruction-cli -- extract-unreal-zen-cell-export --path "./package.zen" --container-header-version 5 --export-index 0 --output "./cell-export.bin"` : extrait le payload sérialisé brut d’un export Verse Cell UE 5.6 déjà extrait, après validation des plages et de la taille maximale.
- `cargo run -p reconstruction-cli --bin extract-unreal-iostore-file -- --toc "/chemin/vers/global.utoc" --file "Game/Content/Maps/Map.umap" --output "./Map.umap"` : extrait un fichier nommé depuis l’index de répertoire IoStore, sans reconstruire le chemin de sortie depuis une donnée non fiable ; accepte un chemin relatif au mount point ou complet, refuse les chemins ambigus/dangereux, les conteneurs chiffrés et les codecs inconnus.
- `cargo run -p reconstruction-cli -- inspect-unreal-pak-index --path "/chemin/vers/pakchunk0-Windows.pak"` : décodage des index PAK non chiffrés v1–v11 : index plat v1–v9, puis index encodé v10/v11 avec full directory index, blob bit-packed, validation SHA-1 des régions secondaires, et refus explicite des entrées non encodées ou locations supprimées non prises en charge.
- `cargo run -p reconstruction-cli -- extract-unreal-pak --path "/chemin/vers/pakchunk0-Windows.pak" --output "./pak-extracted"` : extraction en staging des seules entrées stockées (sans compression), non chiffrées, PAK v1–v9 ; vérification du header local, des plages et du SHA-1 des données. Toute entrée compressée, chiffrée, supprimée ou tout chemin dangereux fait échouer l’extraction complète.
- `cargo run -p reconstruction-cli -- extract-format --path "/chemin/vers/archive" --output "/chemin/vers/staging"` : extraction des Godot PCK non chiffrés (v2-v4) et des UnityFS non chiffrés utilisant des blocs bruts, LZMA, LZ4 ou LZ4HC ; la destination doit ne pas exister.
- `cargo run -p reconstruction-cli -- scan --path "/chemin/vers/le/jeu"` : inventaire JSON avec empreinte SHA-256 de chaque fichier.
- `cargo run -p reconstruction-cli -- analyze --path "/chemin/vers/le/jeu"` : inventaire, détection des moteurs et extraction des versions depuis les métadonnées Unreal Build.version et les en-têtes UnityFS/Godot PCK validés, avec preuves classées.
  Le JSON distingue les familles de moteurs des composants détectés (Unity Mono/IL2CPP, Unreal IoStore/PAK, Godot GDScript/GDExtension, Source VPK, etc.). Ces composants décrivent des fichiers présents, pas une preuve de chargement à l'exécution. Pour Unreal, le rapport inclut aussi les descripteurs `.uproject`/`.uplugin` analysés (modules déclarés, phases de chargement, plugins activés/désactivés et plateformes cibles) ; ces déclarations ne prouvent pas qu'un module est compilé ou chargé.
- `cargo run -p reconstruction-cli -- scan --path "/chemin/vers/le/jeu" --max-files 500000 --max-depth 48` : limites de parcours personnalisées.
- `cargo run -p reconstruction-cli -- inspect-unity-serialized --path "/chemin/vers/globalgamemanagers.assets"` : inspection bornée de l'en-tête et du préfixe metadata.
- `cargo run -p reconstruction-cli -- inspect-unity-objects --path "/chemin/vers/sharedassets0.assets"` : index JSON des types, TypeTrees, objets, références MonoScript/externes et métadonnées SerializeReference (formats 19–26).
- `cargo run -p reconstruction-cli -- extract-unity-object --path "/chemin/vers/sharedassets0.assets" --path-id 123 --output "/chemin/vers/object-123.bin"` : extraction des octets bruts d'un objet (256 Mio maximum ; la sortie ne doit pas déjà exister).
- `cargo run -p reconstruction-cli -- inspect-unity-references --path "/chemin/vers/sharedassets0.assets"` : extraction des références PPtr objet-à-objet à partir des TypeTrees inline.
- `cargo run -p reconstruction-cli -- index-unity --path "/chemin/vers/le/jeu"` : graphe JSON des fichiers, objets, dépendances externes, références PPtr, propriétés scalaires décodées et hiérarchie GameObject/Transform.
- `cargo run -p reconstruction-cli -- export-unity-resources --path "/chemin/vers/le/jeu" --output "/chemin/vers/resources"` : exporte les payloads Unity sérialisés bruts et un manifeste de dépendances ; aucune conversion portable n\u0027est effectuée.
- `cargo run -p reconstruction-cli -- export-unity-streams --path "/chemin/vers/le/jeu" --output "/chemin/vers/streams"` : extrait les plages externes Texture2D (`m_StreamData`) et AudioClip (`m_Resource.m_Source/m_Offset/m_Size`, avec repli sur `m_StreamData`), avec validation des chemins, offsets, tailles et limites ; les octets restent bruts et ne sont pas décodés en image/audio.
- `cargo run -p reconstruction-cli -- convert-unity-textures --path "/chemin/vers/le/jeu" --output "/chemin/vers/textures"` : convertit les flux externes Texture2D RGB24, RGBA32, BGRA32, DXT1, DXT3, DXT5, BC4 et BC5 en images TGA 32 bits (origine haut-gauche), avec manifeste et limites ; les textures stockées inline et les formats non pris en charge sont signalés.
- `cargo run -p reconstruction-cli -- convert-unity-audio --path "/chemin/vers/le/jeu" --output "/chemin/vers/audio"` : convertit les AudioClip PCM externes non compressés (8/16/24/32 bits) en WAV ; les formats compressés (Vorbis, ADPCM, MP3, etc.), les données inline et les flux non pris en charge sont signalés sans altérer les originaux.
- `cargo run -p reconstruction-cli -- export-unity-meshes --path "/chemin/vers/le/jeu" --output "/chemin/vers/meshes"` : décode les objets Mesh Unity depuis leurs TypeTrees inline et exporte les maillages non compressés pris en charge en glTF 2.0 avec un `mesh.bin` par objet ; gère les vertex streams multiples et externalisés, les canaux BlendWeight/BlendIndices à quatre influences (`JOINTS_0`/`WEIGHTS_0`), construit les nœuds de squelette et les skins glTF par renderer, et conserve les matrices `m_BindPose` dans les extras glTF et le manifeste. Les Transform intermédiaires omis de `m_Bones` sont préservés comme nœuds glTF ordinaires. Les influences supplémentaires, les blend shapes et les formats Mesh compressés restent à faire.
- `cargo run -p reconstruction-cli -- export-unity-materials --path "/chemin/vers/le/jeu" --output "/chemin/vers/materials"` : extrait les propriétés sauvegardées des Materials, approxime les paramètres PBR (couleur, metallic, roughness, émission, alpha cutoff), conserve les propriétés Unity originales et relie les slots de textures aux PPtr ; associe aussi les slots de Materials des MeshRenderer/SkinnedMeshRenderer aux objets correspondants. La commande produit une bibliothèque glTF 2.0 de matériaux PBR approximatifs, convertit les Texture2D externes prises en charge en PNG et relie les slots base color, metallic/roughness, normal, emissive et occlusion aux images glTF. Les textures inline, formats non pris en charge et shaders Unity restent explicitement signalés ou conservés en métadonnées.
- `cargo run -p reconstruction-cli -- export-unity-scenes --path "/chemin/vers/le/jeu" --output "/chemin/vers/scenes"` : exporte un manifeste de reconstruction des scènes Unity identifiées dans les fichiers `levelN`, avec SceneRoots, GameObjects, états, transformations, composants, références MeshFilter/MeshRenderer, slots de matériaux, PrefabInstances et liens SkinnedMeshRenderer vers les Transform/GameObjects des bones (avec statut de résolution). Les objets non associés à une scène sont listés séparément ; le manifeste ne prétend pas encore produire une scène jouable.
- `cargo test --workspace` : tests du workspace.

La découverte automatique n'est pas exhaustive. Les installations autonomes et les emplacements personnalisés peuvent être ajoutés en sélectionnant leur dossier. Le scanner ne suit pas les liens symboliques, lit les fichiers par blocs et signale les entrées illisibles. Il identifie aussi des signatures de conteneurs et de ressources depuis les premiers octets (UnityFS, Godot PCK, VPK, BSA/BA2, ZIP, 7z, WAD, DDS, PNG, etc.) sans se fier à l'extension. Le crate `reconstruction-formats` inspecte les en-têtes UnityFS et Godot PCK, et `reconstruction-analysis` réutilise ces métadonnées pour renseigner les versions exactes Unreal/Unity/Godot quand elles concordent. Il décompresse les tables UnityFS non chiffrées en LZ4/LZ4HC et lit leurs blocs et nœuds ; LZMA et LZHAM sont identifiés mais pas encore décodés. Pour les PCK v2 à v4 non chiffrés, il lit l’index puis peut extraire les fichiers en staging avec vérification MD5 et validation stricte des chemins. UnityFS peut aussi extraire les nœuds depuis des blocs bruts, LZMA, LZ4/LZ4HC, avec contrôle des tailles, des plages et des chemins ; LZHAM reste à prendre en charge. Les données chiffrées ne sont jamais déchiffrées. Les archives Unreal PAK disposent d’un inspecteur de footer v1–v11, d’un décodeur d’index classique v1–v9 (dont les variantes v8A/v8B) et d’une extraction limitée aux entrées stockées non chiffrées v1–v9 ; l’extraction compressée et les entrées non encodées v10/v11 restent à implémenter.


### Unity SerializedFile (partial metadata and object extraction)

The CLI inspects headers v9–v50 and parses metadata for v19–v26. It decodes
regular type entries, inline TypeTree node records, the 114-entry Unity common
string table, type dependencies, object indexes, MonoScript references,
external file references, SerializeReference type entries, and Unity 6.7
shared-subtree records. External TypeTree archive resolution and interpretation
of external shared-subtree blobs are not implemented yet.

Individual object payloads can be extracted by PathID as raw bytes, with a
256 MiB limit and no execution. `inspect-unity-references` walks inline
TypeTrees to extract PPtr references and scalar properties (booleans, integers,
floats, strings) from supported primitive, structure, array, string, and
typeless-data layouts. `index-unity` adds deterministic
object-to-object edges and resolves targets only when both the external file
and target PathID are present in the scanned installation. Unsupported payload
shapes are reported per object rather than silently treated as decoded. Unity 6.7+
MonoBehaviour payloads are conservatively skipped because their SerializeReference
registry can precede script fields without a corresponding TypeTree node.
Serialized objects now expose their TypeTree root type, script type index, script ID,
and TypeTree format version. GameObject names, layer, tag and active state are
decoded when TypeTrees are present. Transform/RectTransform local position, rotation and scale are
reconstructed, and objects stored in `levelN` files are associated with that
scene file. The graph also indexes typed component attachments, retaining their
scalar properties and resolved/unresolved asset references. Unity `SceneRoots`
objects (ClassID 1660057539) provide explicit root Transform and GameObject
references when their targets are present. The graph also records `PrefabInstance` objects (ClassID 1001), their source prefab, transform parent, decoded property override targets/paths/values/object references, and added/removed GameObject/component references. These records are not yet applied to instantiate a final prefab hierarchy. A typed resource catalog covers common Mesh, Texture2D, Material, Shader, AudioClip, Sprite, AnimationClip, Avatar, Font, TextAsset, VideoClip and ComputeShader objects. `export-unity-resources --path <game-directory> --output <directory>` writes their raw serialized object payloads and a JSON dependency manifest. `export-unity-streams` extracts bounded external Texture2D/AudioClip stream ranges. `convert-unity-textures` decodes external Texture2D streams using RGB24, RGBA32, BGRA32, DXT1, DXT3, DXT5, BC4 and BC5 into RGBA8 and writes TGA images; inline image payloads and other Unity texture formats remain unsupported. `convert-unity-audio` converts external uncompressed PCM AudioClips (8/16/24/32-bit) to WAV; compressed codecs and inline audio remain unsupported. `export-unity-meshes` reads Mesh scalar fields and TypelessData vertex/index buffers from inline TypeTrees, decodes uncompressed multi-stream layouts (including UV0–UV7) and externalized vertex streams, and writes glTF 2.0 plus a companion binary buffer. Four-influence skinning channels are exported as `JOINTS_0`/`WEIGHTS_0`; Unity `m_BindPose` matrices are preserved in glTF extras and the export manifest. The formats library exposes a validated skin-aware glTF encoder accepting a scene-resolved joint hierarchy and matching inverse-bind matrices. `export-unity-meshes` resolves each matching SkinnedMeshRenderer from the final scene export, maps its ordered m_Bones Transform references to GameObjects, and binds the matching m_BindPose matrices to a renderer-specific glTF skin. Transform ancestors omitted from `m_Bones` are retained as ordinary glTF nodes between the corresponding joints (including multi-level chains and independent branches), without changing the skin joint indices. Unresolved, ambiguous or cyclic ancestry is reported instead of guessed. When several SkinnedMeshRenderer instances share one Mesh, the CLI writes a separate glTF and skin for each renderer, with collision-safe output directories. Additional influences, blend shapes and compressed Mesh layouts remain unsupported. `export-unity-materials` decodes Unity Material saved colors/floats, derives a best-effort glTF-style PBR parameter set (base color, metallic, roughness, emission and alpha cutoff), preserves original scalar properties, resolves texture PPtrs and maps MeshRenderer/SkinnedMeshRenderer material slots to Material objects. The command also writes a standalone glTF 2.0 material library, converts referenced supported external Texture2D streams to PNG, and binds base-color, metallic-roughness, normal, emissive and occlusion slots to glTF images/textures. Inline textures and unsupported formats are reported; Unity Shader assets remain references only and ShaderLab/HLSL translation is not implemented. Additional skin influences beyond the first four, blend shapes and compressed Mesh layouts remain unsupported. This is not a full scene serializer:
external shared TypeTrees, complete SerializeReference registry decoding,
all component schemas, resource conversion, gameplay reconstruction, and
playable game output remain future work. This is still a partial parser, not full Unity asset compatibility.

## Analyse locale d'un export Ghidra

Après avoir exporté le JSON de Ghidra sur ton PC, construis un rapport de reconstruction sans copier le fichier dans le dépôt :

```bash
cargo run -p reconstruction-cli -- analyze-ghidra-export --path "./analysis/gtaiv-decompilation-fixed.json"
```

Cette étape indexe les fonctions, infère un graphe d'appels à partir des appels directs visibles dans les pseudocodes, regroupe les fonctions par sous-systèmes candidats (rendu, physique, audio, IA/navigation, animation, streaming/ressources, réseau et gameplay), et signale les pseudocodes vides/courts, les marqueurs `halt_baddata` et les avertissements Ghidra. Le rapport classe les fonctions les plus appelées et les fonctions à réexaminer en priorité. Il ne modifie pas l'export source et ne téléverse aucun fichier.

Les relations indirectes, les pointeurs de fonction et les appels que Ghidra n'a pas représentés restent inconnus. Les catégories sont des indices lexicaux, pas des conclusions sémantiques. Cette analyse prépare le travail de reconstruction ; elle ne convertit pas automatiquement le pseudocode en Rust.

## Décompilation avec Ghidra

- `cargo run -p reconstruction-cli -- decompile-ghidra --path "./GTAIV.exe" --ghidra "C:/ghidra/support/analyzeHeadless.bat" --project-dir "./ghidra-project" --output "./analysis/gtaiv-decompiled.json"` : lance Ghidra en mode headless, décompile les fonctions et exporte les pseudocodes C et leurs métadonnées en JSON. Ghidra doit être installé localement. Le pseudocode n'est pas le code source original.
