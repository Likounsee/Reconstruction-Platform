# Inspection binaire universelle

La crate `reconstruction-binary-inspection` inspecte statiquement les exécutables PE, ELF et Mach-O. Elle ne charge jamais le programme dans le système d'exploitation et ne l'exécute pas.

## Commandes

Inspection d'un exécutable isolé :

```sh
cargo run -p reconstruction-cli -- inspect-binary --path path/to/game.exe
```

Analyse d'une installation complète (inventaire, détection des moteurs et inspection des exécutables détectés) :

```sh
cargo run -p reconstruction-cli -- analyze --path path/to/game
```

Le sous-rapport `binary_inspections` de la commande `analyze` inspecte jusqu'à 64 exécutables reconnus, dans une enveloppe cumulée de 1 Gio. Les limites dépassées et les erreurs par fichier sont consignées dans le JSON sans interrompre toute l'analyse.

La commande produit un rapport JSON contenant :
- le format reconnu, l'architecture CPU, la largeur et l'endianness ;
- les sections et symboles disponibles dans les tables analysables ;
- les signatures de familles de moteurs et les composants probables, séparés des preuves de compatibilité ;
- les offsets des marqueurs trouvés et les limites de l'analyse.

Le rapport `analyze` distingue désormais `engines` (familles détectées) de `components` (sous-systèmes présents dans les fichiers : Unity Mono/IL2CPP, Unreal IoStore/PAK, Godot GDScript/GDExtension, VPK, etc.). Chaque résultat conserve ses preuves et un niveau de confiance. La présence d'un composant ne prouve pas son chargement effectif.

## Unreal PAK

La commande `inspect-unreal-pak` recherche le footer dans les derniers 1 Mio et valide les champs communs (magic, version 1–11, offset/taille de l’index et SHA-1), ainsi que le drapeau d’index chiffré (v4+) et le GUID de clé (v7+). Les footers ambigus sont refusés. `inspect-unreal-pak-index` décode le format d’index plat non chiffré v1–v9 : FString ANSI/UTF-16, entrées, offsets, tailles, timestamps v1, SHA-1 par entrée, blocs de compression, flags chiffré/supprimé et offsets de blocs absolus (v3–v4) ou relatifs (v5+). Les versions v8A (footer avec quatre noms, index de méthode sur un octet) et v8B (cinq noms, index sur quatre octets) sont distinguées par la taille et la validation du footer. Les méthodes sont résolues depuis les slots du footer (index stocké = slot + 1). Le footer v9 expose le drapeau `bIndexIsFrozen` ; un index marqué gelé est refusé. Le SHA-1 de l’index est recalculé et vérifié avant tout parsing. Les entrées chiffrées sont signalées mais jamais déchiffrées. Les index encodés v10/v11 sont décodés via le full directory index et le blob d’entrées compactes ; les SHA-1 primaire, full-directory et path-hash sont vérifiés. Les locations non encodées/supprimées et les index chiffrés sont refusés explicitement. Les locations du path-hash index sont validées contre celles du full-directory index (unicité et couverture), et les chemins dupliqués ou en collision de casse sont rejetés ; les valeurs FNV-1a des chemins ASCII sont recalculées et comparées pour v11 ; la variante v10 et les chemins non ASCII restent sans vérification cryptographique individuelle.

`extract-unreal-pak` extrait les entrées stockées et les entrées compressées non chiffrées des PAK v1–v11. Les codecs Zlib, Gzip, LZ4/LZ4HC et Zstandard sont décodés bloc par bloc ; la SHA-1 est vérifiée sur les octets compressés, avant validation de la taille décompressée. Avant de créer la destination, il valide tous les chemins, les collisions, les budgets de fichiers/octets et les headers FPakEntry locaux ; les offsets locaux doivent être nuls et leurs tailles, méthode, hash, flags et métadonnées doivent correspondre à l’index. Les octets stockés sont vérifiés par SHA-1 ; pour les entrées compressées, la SHA-1 porte sur les blocs compressés puis la taille de sortie décompressée est contrôlée. Le répertoire de destination doit être absent. En cas d’erreur pendant l’écriture ou de hash incorrect, le staging est supprimé. Les entrées chiffrées, supprimées ou utilisant un codec non pris en charge provoquent un refus de l’archive entière : elles ne sont ni ignorées ni partiellement exportées. Oodle, les entrées chiffrées, les entrées non encodées/supprimées v10/v11 et IoStore ne sont pas encore pris en charge ; cela ne constitue donc pas une prise en charge complète des PAK.

```sh
cargo run -p reconstruction-cli -- inspect-unreal-pak --path path/to/pakchunk0-Windows.pak
cargo run -p reconstruction-cli -- inspect-unreal-pak-index --path path/to/pakchunk0-Windows.pak
cargo run -p reconstruction-cli -- extract-unreal-pak --path path/to/pakchunk0-Windows.pak --output ./pak-extracted
```

### Unreal Zen export payloads

The `extract-unreal-zen-export` command reads one regular export's serialized byte range from an already extracted `ExportBundleData.zen` package chunk. It parses the package summary, uses the validated absolute serial offset and cooked serial size, caps output at 256 MiB, and creates the destination without overwriting existing files. This is raw export data, **not** decoded UObject properties. Tagged/unversioned property layouts, type metadata, bulk data and object-reference decoding remain separate work; unversioned data requires validated property mappings. Verse Cell payload extraction is exposed by the formats library but is not yet wired to this CLI command.

```sh
cargo run -p reconstruction-cli -- extract-unreal-zen-export --path ./ExportBundleData.zen --container-header-version 3 --export-index 0 --output ./export-000000.bin
```

## Identification multi-moteurs

La commande `analyze` ne s'appuie pas uniquement sur les extensions. Le fingerprinting agrège des indices de chemin et de signature, conserve la provenance de chaque indice et classe séparément les familles détectées. Les marqueurs forts sont prioritaires ; les indices secondaires n'ajoutent qu'un bonus de confiance plafonné pour éviter qu'une grande quantité de fichiers génériques ne fasse artificiellement monter un résultat.

Marqueurs actuellement reconnus :

- **Unreal Engine** : `Engine/Build/Build.version`, binaires sous `Engine/Binaries`, exécutables Unreal, descripteurs `.uproject`, conteneurs IoStore `.utoc/.ucas`, conteneurs globaux et chunks `Content/Paks/pakchunk*.pak`, assets/maps `.uasset/.umap` dans un arbre Content.
- **Unity** : `UnityPlayer`, `globalgamemanagers`, layout `*_Data`, `GameAssembly`, métadonnées IL2CPP `global-metadata.dat`, layout Mono `MonoBleedingEdge` et assemblage `UnityEngine.CoreModule.dll`.
- **Godot** : `project.godot`, PCK, cache `.godot/imported` et descripteurs `.gdextension`.
- **Source / Source 2** : `gameinfo.txt`, `gameinfo.gi` et VPK, avec prudence car VPK n'est pas à lui seul une preuve suffisante.
- **CryEngine, GameMaker, RPG Maker et id Tech** : premiers marqueurs de runtime, de projet ou de conteneur.

Cette étape identifie des familles et des composants probables ; elle ne prouve pas qu'un composant est chargé à l'exécution. Un fichier `.uasset`, `.pak`, `.vpk` ou `.pck` isolé peut être ambigu. Les versions exactes restent inconnues sans métadonnées validées. La détection des backends actifs, plugins chargés, systèmes de rendu, scripts et dépendances dynamiques nécessite des analyseurs dédiés.

## Désassemblage x86/x86-64

La crate `reconstruction-disassembly` et la commande CLI dédiée décodent les sections de code PE/ELF/Mach-O en instructions x86/x86-64 (formatage Intel) AArch64 et ARMv7/Thumb (formatage fourni par yaxpeax-arm). Le mode ARM ou Thumb est sélectionné à partir du bit Thumb des adresses de symboles ARM. ARMv7 A32 et Thumb suivent récursivement les branches directes atteignables, les chemins conditionnels et les appels directs ; les appels directs alimentent la découverte de fonctions et les branches BLX explicites peuvent changer d'état ISA. Un résolveur conservateur traite les cibles indirectes prouvées dans le même bloc de base : BX/BLX registre, MOV/MOVW/MOVT, ADD/SUB et LDR littéral PC-relative. Pour BX/BLX, il peut aussi remonter les prédécesseurs sur plusieurs blocs, sous budget, et n'accepte une cible que si toutes les voies analysées établissent la même valeur ; les fusions ambiguës et écritures inconnues restent non résolues. Il respecte le bit Thumb des pointeurs et expose les cibles résolues dans les instructions et les sites indirects. Les pools littéraux peuvent être lus dans des sections exécutables, de données et de données en lecture seule bornées, même hors de la section de code ; les valeurs runtime restent non résolues. Les débuts de fonctions proviennent des symboles statiques et dynamiques de code ; pour un binaire dépouillé, le point d'entrée constitue le point de départ. Le parcours récursif suit les chemins de contrôle atteignables, s'arrête aux retours et récupère les cibles des appels directs comme nouvelles fonctions candidates, même sans symboles. Les instructions incluent adresse virtuelle, octets, mnémonique, opérandes, type de flot et cible directe lorsqu'elle est encodée. Les blocs de base sont séparés aux cibles de branchement et aux discontinuités d'adresses ; les chemins de continuation ne sont ajoutés que lorsque les instructions sont contiguës. Le rapport relie ces cibles aux plages des fonctions récupérées et expose les références directes avec leur type (appel, branchement conditionnel ou inconditionnel). Chaque fonction possède également un premier graphe de flot de contrôle composé de blocs de base et d'arêtes conditionnelles, inconditionnelles, de retour ou de continuation. Les appels indirects (registre ou mémoire) et branchements indirects sont listés séparément dans `indirect_control_flow_sites`, avec la fonction, l'adresse de l'instruction, la mnémonique et les opérandes. Pour x86-64, une référence mémoire RIP-relative expose l'adresse virtuelle du slot mémoire (IAT/GOT possible) ; cette adresse n'est jamais présentée comme la destination finale, qui doit encore être lue/résolue. Lorsque le fichier contient une relocation exactement à cette adresse, le rapport associe son type, son symbole cible et son adresse si le symbole est défini. Les correspondances multiples restent ambiguës et ne sont pas choisies arbitrairement. Pour PE32/PE32+, la table d'import standard est parcourue de façon bornée (tests synthétiques séparés pour les en-têtes PE32 et PE32+) : les entrées IAT sont associées aux noms/ordinaux importés et à leur DLL, sans prétendre connaître l'adresse résolue à l'exécution. Les imports différés PE sont également parcourus de façon bornée via le Delay Import Directory, avec conversion contrôlée des champs VA/RVA et association des slots Delay-IAT aux DLL et noms/ordinaux. Les imports liés dont la table de recherche est absente ou contient déjà des adresses runtime restent non résolus ; aucune adresse runtime n'est inventée. Les tables PE x64 `.pdata` sont aussi lues pour récupérer les plages `RUNTIME_FUNCTION` (RVA début/fin) comme candidates de fonctions ; le nom de fonction reste synthétique lorsqu'aucun symbole n'existe. Les branchements indirects indexés x86/x64 sont aussi analysés dans `jump_tables` : l'index et son facteur d'échelle sont conservés, une base RIP-relative peut être récupérée depuis un `LEA` antérieur, puis les entrées 4/8 octets sont lues dans les sections de données et seules les valeurs pointant dans une section exécutable sont retenues. Les tables absolues 64 bits et les offsets relatifs signés 32 bits sont pris en charge. La lecture est bornée à 256 entrées et s'arrête à la première valeur qui ne produit pas une cible exécutable unique. Les destinations retenues sont ajoutées comme arêtes `jump_table` aux blocs concernés et servent de nouvelles entrées au parcours récursif x86/x64, sans redécoder les instructions déjà connues et en respectant le budget restant. La borne réelle de la table n'est pas encore déduite des comparaisons du code ; les résultats restent heuristiques.

Commande :

```sh
cargo run -p reconstruction-cli -- disassemble-binary --path path/to/game.exe --max-instructions 100000
```

Limites appliquées : 512 Mio par fichier, 128 Mio par section de code, 4 096 fonctions, 1 Mio par fonction et 1 million d'instructions maximum. Les plages de symboles sont bornées par le symbole suivant afin d'éviter les décodages qui se chevauchent.

## Sécurité et limites

- Taille maximale d'entrée : 512 Mio.
- Sorties bornées à 4 096 sections et 8 192 symboles.
- Aucune exécution, injection, chargement de bibliothèque ou modification du fichier source.
- Une signature textuelle ou une bibliothèque importée est une preuve heuristique, pas une preuve d'utilisation effective.
- Les imports et exports sont limités à 8 192 entrées chacun.
- Les dépendances chargées dynamiquement, binaires dépouillés de symboles et chaînes obfusquées peuvent ne pas être détectés.
- Le désassembleur prend en charge x86/x86-64, AArch64 et ARMv7/Thumb little-endian avec parcours récursif des branches directes. La résolution des branches indirectes ARM reste conservative : BX/BLX registre peut remonter des définitions à travers les blocs prédécesseurs lorsque toutes les voies concordent ; les tables de saut ARM non-PC-relatives, les pools littéraux externes, l'interworking complet, NEON, MIPS et les autres architectures restent à étendre.
- Sans symboles, l'analyse commence au point d'entrée, récupère récursivement les cibles des appels directs atteignables et, pour PE x64, exploite les plages `.pdata`. Les relocations de sections, relocations dynamiques ELF et entrées IAT PE sont corrélées aux slots RIP-relative lorsqu'une adresse correspond exactement. Les imports PE liés et différés, les valeurs runtime des slots, les bornes exactes des tables de saut et les tables imbriquées restent à traiter.
- Le backend AArch64 s'appuie sur yaxpeax-arm 0.5.0. Son décodage est permissif ; les instructions imprévisibles peuvent être représentées et les extensions SVE/SVE2 ne sont pas couvertes complètement. Les mots de 32 bits non décodés sont conservés comme `.word` avec `valid: false`, puis le parcours reprend à l'instruction suivante afin de ne pas perdre tout le reste d'une fonction. ARMv7/Thumb suit récursivement les branches directes et chemins conditionnels sous budget ; un résolveur conservateur suit les définitions de registres contiguës dans le même bloc et récupère certains pointeurs construits par MOV/MOVW/MOVT, ADD/SUB ou LDR littéral ; les autres transferts restent explicitement non résolus et le support NEON ARMv7 est absent du décodeur.
- Le parcours récursif réduit l'interprétation de données intégrées au code, mais les tables de saut, les branchements indirects et le code auto-modifiant peuvent encore limiter la couverture.

L'inspection utilise le parseur Rust `object`, qui fournit une API unifiée de lecture des formats PE/COFF, ELF et Mach-O. Le décodage x86/x86-64 utilise `iced-x86` et AArch64/ARMv7/Thumb utilisent `yaxpeax-arm`. Ces bibliothèques décodent les instructions ; le graphe de flot, la récupération des fonctions et les références sont construits par Reconstruction Platform.


## Additional stripped-function recovery

The disassembler now adds bounded function candidates from ELF/Mach-O `.eh_frame` FDE records using `gimli`. An FDE describes an address range with unwind information; it is useful evidence for a function boundary, but is not treated as proof that every range is a distinct source-level function.

Mach-O `LC_FUNCTION_STARTS` is also decoded as a bounded ULEB128 delta stream relative to the `__TEXT` segment. It provides entry addresses only, not function names or sizes. Candidate addresses are reconciled with symbols and executable sections before disassembly. Mach-O `__unwind_info` is parsed for both regular and compressed second-level pages; the common/page-local encoding indices are range-checked and the resulting function offsets become synthetic function candidates. This stage does not yet interpret register-save encodings, personality routines or LSDA data.

ARMv7 A32 and Thumb decoding now follows reachable direct branches and conditional fallthrough paths. Direct calls are returned as additional function candidates. Thumb B/BL branch offsets account for the architectural PC bias, and Thumb BLX-immediate targets use the aligned `Align(PC, 4)` base for correct Thumb-to-A32 interworking; a conservative resolver handles BX/BLX register transfers and PC writes backed by MOV/MOVW/MOVT, ADD/SUB or PC-relative literal LDR values. BX/BLX register targets may be propagated across predecessor basic blocks when every analyzed path agrees; unknown writes and ambiguous merges remain unresolved. It preserves the Thumb state bit. Literal reads may consult bounded executable, data and read-only-data sections even when the pool is outside the current function or code section. Per-section and aggregate budgets cap the extra data views; runtime-dependent targets and pools in unsupported section kinds remain unresolved.

DWARF `.debug_info` and `.debug_line` are parsed with bounded section, unit, DIE and line-row budgets. Named `DW_TAG_subprogram` and `DW_TAG_inlined_subroutine` entries contribute address ranges, including names inherited through same-unit references and `DW_FORM_ref_addr` references into other compilation units, with bounded unit lookup and offset validation. The report includes source-line mappings with address, file, line, column, discriminator and statement flag. Tests parse a synthetic ELF executable with actual DWARF v4 `.debug_info`, `.debug_abbrev`, `.debug_line` and `.debug_str` sections, asserting two emitted address-to-source-line rows. Line-table extraction continues even when the function-candidate budget is already exhausted. GNU `.zdebug_*` DWARF sections are canonicalized and decompressed with bounded Zlib/Zstandard readers; an end-to-end synthetic ELF fixture verifies source-line extraction from GNU Zlib-compressed `.zdebug_line`. Per-section (64 MiB), aggregate (192 MiB), section-count and exact decompressed-size checks constrain resource use. ELF `SHF_COMPRESSED` sections are covered end-to-end for both Zlib and Zstandard using synthetic ELF64 fixtures, in addition to the GNU `.zdebug_line` Zlib fixture. An optional split-DWARF companion can be supplied with `disassemble-binary --path binary --dwarf-companion companion.dwo` (or a `.dwp` package). The loader checks the object format and byte order, bounds the companion to 512 MiB, bounds decompressed sections to 64 MiB each/192 MiB total, and associates split units with parent skeleton units only when their DWO IDs match. Function names, address ranges and available split line-table rows can be recovered from matching split units. Synthetic `.dwo` and `.dwp` fixtures verify function-name/range recovery, package DWO-ID matching and split line-table merging; split line rows are merged under a one-million-row budget. Supplementary objects can be supplied with `--dwarf-supplementary`; the loader requires reciprocal DWARF 5 `.debug_sup` checksums or a matching `.gnu_debugaltlink` build ID, and validates object format, byte order and address size before exposing supplementary DIEs and strings. `DW_FORM_ref_sup4` / `DW_FORM_ref_sup8` references are resolved through gimli's supplementary reader. Broader real-world `.dwp` validation and additional malformed supplementary metadata cases remain incomplete. Mach-O FAT/FAT64 containers are validated (architecture count, alignment, range overflow, file bounds and overlap), then each supported slice is analyzed independently and returned under `macho_slices` with its CPU metadata and nested report. The global instruction budget is divided between slices. `LC_MAIN` file offsets are translated to virtual addresses using segment mappings. Compact-unwind regular/compressed pages recover bounded function-entry candidates; decoding the actual unwind register states, personality routines and LSDA remains future work. General ARM register dataflow beyond the bounded predecessor analysis, literal pools in unsupported section kinds, non-PC-relative ARM jump tables, complete ARM/Thumb interworking and NEON remain incomplete. Thumb TBB/TBH table recovery uses the architectural PC value (instruction address + 4, without word alignment); this differs from Thumb BLX-immediate, whose target base is Align(PC, 4). Table-bound inference is deliberately conservative: without a nearby unsigned CMP paired with a recognized BHI/BHS/BCS range guard, the table is reported as unresolved rather than scanning arbitrary adjacent bytes.

## Pools littéraux ARM/Thumb hors des limites de fonction

Le parcours de code ARM/Thumb reste strictement limité à la tranche de fonction déterminée par les symboles et les budgets existants. En parallèle, la résolution des lectures PC-relatives (LDR littéral et formes mémoire déjà reconnues) peut consulter la section exécutable complète, avec son adresse de base. Cela permet de résoudre un pool littéral placé après la fin de la fonction sans décoder ce pool comme du code. Les lectures restent bornées aux octets réellement présents dans la section et aux mots complets de 32 bits. Les données externes à la section exécutable, les valeurs runtime et les adresses qui ne peuvent pas être prouvées restent non résolues.

## Tables de saut A32 indexées par PC

Le désassembleur reconnaît le motif A32 `LDR pc, [pc, Rn, LSL #2]`. Il ne lit la table que si un `CMP` portant sur le même registre d'index est suivi à proximité d'une garde non signée (`BHI`, `BHS` ou `BCS`), ce qui fournit une borne explicite de 1 à 256 entrées. Les mots de 32 bits sont lus dans une section exécutable contenant la base `PC + 8`. Chaque cible doit appartenir à une section exécutable ; le bit bas du pointeur est conservé dans `raw_value` et retiré de `target_address` pour normaliser l'adresse tout en conservant l'information d'interworking ARM/Thumb. Les motifs sans borne, les tables hors section et les destinations invalides restent non résolus. Cette première prise en charge ne couvre pas les tables A32 relatives basées sur `ADD pc, pc, Rm, LSL #2` ni les variantes avec registres de base calculés.


## A32 PC-relative jump tables

Two bounded A32 forms are recognized: `LDR pc, [pc, Rn, LSL #2]` tables of absolute 32-bit target addresses, and `ADD pc, pc, Rm, LSL #2` tables containing A32 branch instructions. Both require a nearby `CMP` of the same index register paired with a recognized unsigned upper-bound guard (`BHI`, `BHS` or `BCS`). The `ADD` form accepts only unconditional `B` entries; `BL`, conditional branches, malformed words and destinations outside executable sections stop table recovery. The Thumb state bit is retained for absolute pointer entries. Tables without an explicit bound are not scanned.


A32 also supports indexed absolute-word tables of the form `LDR pc, [Rn, Rm, LSL #2]` when the base register can be recovered statically from bounded predecessor dataflow. The table base is read from the bounded executable/data/read-only-data views, while every loaded pointer is still validated against executable sections. Runtime-dependent base registers and missing index bounds remain unresolved.


Thumb `TBB` and `TBH` table recovery supports both `PC` and statically recovered general-purpose base registers. The table bytes may reside in executable code or bounded data/read-only-data sections; branch destinations remain relative to the instruction's architectural Thumb PC (`instruction + 4`). `TBH` accepts only its architectural `LSL #1` form, and both forms require a nearby explicit unsigned index bound.


The Linux test suite also performs a bounded static-disassembly smoke test against its own compiler-produced ELF test executable. This complements synthetic format fixtures with a real ELF produced by the active Rust toolchain; the inspected file is only read and is never executed by the analyzer.


## Unreal IoStore (.utoc / .ucas)

The read-only IoStore inspector validates the fixed 144-byte TOC header and parses TOC versions 1–9. It exposes chunk IDs, 40-bit chunk offsets and lengths, compression block descriptors, codec names, container flags, optional signatures, directory-index boundaries, per-chunk metadata presence, and matching UCAS partition paths/sizes. Chunk ranges are mapped to the compression-block table and each block is checked against its UCAS partition when that partition is present.

Commands:

```powershell
cargo run -p reconstruction-cli -- inspect-unreal-container-header --path ".\\ContainerHeader.bin"
```

The ContainerHeader command parses an already extracted UE 5.3–5.6 ContainerHeader chunk. It validates the container ID, package-store records, imported package IDs, shader-map hashes, optional-segment package entries, redirect name map, localized package records, package redirects and soft-package references. It checks all serialized counts and relative array ranges. Redirect names are decoded from their bounded UTF-8/UTF-16 name batch. Earlier ContainerHeader versions (UE4/early UE5) are explicitly unsupported by this first pass.

```powershell
cargo run -p reconstruction-cli -- inspect-unreal-io-store --path "C:\Games\Example\Content\Paks\pakchunk0-Windows.utoc"
cargo run -p reconstruction-cli -- extract-unreal-io-store-chunk --path "C:\Games\Example\Content\Paks\pakchunk0-Windows.utoc" --chunk-index 0 --output ".\chunk-000000.bin"
cargo run -p reconstruction-cli -- inspect-unreal-zen-package --path ".\ExportBundleData.zen" --container-header-version 3
```


The Zen inspector also decodes the package-local Name Map (including UTF-16 names), resolves package/export mapped names, and parses the UE 5.6 cell import/export map ranges. The cell map offsets are used as the true end of the regular export map for ContainerHeader version 5, rather than incorrectly treating the export-bundle offset as its end.

The Zen summary inspector now decodes the optional `FZenPackageVersioningInfo` block (including bounded custom-version GUID/version records) and the imported public-export hash array. Unknown future Zen version enum values are retained as raw integers and surfaced as warnings rather than causing a panic.

The command also accepts repeated `--related-container <path.utoc>` options. Each explicitly supplied related container is independently validated and its base packages are extracted/indexed as dependency targets, allowing imports from the primary container to resolve through exact package IDs and public-export hashes across container boundaries. Related container IDs and package IDs must be unique; encrypted/unsupported containers fail the operation, and related extraction shares the aggregate byte budget with the primary container. Related packages are not recursively analyzed as source packages. Without these options, resolution remains limited to the selected container and its sibling `global.utoc` ScriptObjects data.

The automatic UE5 pipeline extracts the unique ContainerHeader chunk (type 6, index 0), validates its container ID, then matches each base package ID to an ExportBundleData chunk (type 1, index 0). It extracts those chunks, attempts the existing Zen summary/import/export/dependency parser, and writes `analysis.json` with package IDs, ContainerHeader import edges, per-package parser status and explicit limitations. The output directory must not exist; it is removed if a required extraction or validation step fails. Missing package chunks and individual Zen parse failures are reported without silently inventing package data. Optional-segment ExportBundleData chunks with a unique non-zero multi-output index are extracted under `optional-segments/`; their package ID, chunk index, byte count and Zen summary status are recorded in `optional_segments`. Index-zero replacement packages and multiple matching non-zero chunks are reported but not guessed. This first automatic pass targets UE5 ContainerHeader versions 3–5; legacy UE4 chunk type 10 is detected and refused explicitly.

```powershell
cargo run -p reconstruction-cli -- analyze-unreal-io-store --path "C:\\Games\\Example\\Content\\Paks\\pakchunk0-Windows.utoc" --output ".\\iostore-analysis"
```


For games whose packages are split across multiple IoStore containers, pass the other relevant TOCs explicitly. For example:

```powershell
cargo run -p reconstruction-cli -- analyze-unreal-io-store --path "C:\\Games\\Example\\Content\\Paks\\pakchunk0-Windows.utoc" --related-container "C:\\Games\\Example\\Content\\Paks\\pakchunk1-Windows.utoc" --related-container "C:\\Games\\Example\\Content\\Paks\\pakchunk2-Windows.utoc" --output ".\\iostore-analysis"
```

The manifest lists `related_containers` and their package coverage. This is explicit indexing, not automatic discovery of every `.utoc` in a game directory.

Unencrypted chunks can now be materialized directly from the matching `.utoc` and `.ucas` files. The extractor reads every referenced compressed block from the correct partition, supports uncompressed, Zlib, Gzip, LZ4/LZ4HC and Zstandard blocks, and copies only the requested byte range from the decoded blocks. It enforces the configured per-file extraction budget, 64 MiB per-block limits, codec allow-list, UCAS range bounds and create-new output semantics. For signed TOCs it verifies each compressed block's SHA-1 against the TOC metadata; the public-key signature over the TOC is still not verified. Encrypted containers are refused rather than decrypted. Oodle and unknown codecs remain unsupported.

The chunk index is zero-based and refers to the chunk table in the TOC. Use the inspection command first to map indices to `FIoChunkId` values. The extracted chunk can then be passed to the ContainerHeader or Zen package inspectors when its chunk type is known.

For unencrypted indexed containers, the directory index is decoded: the mount point, directory/file linked tables and FString pool are validated, then file paths are resolved to their exact chunk-table slots and FIoChunkId values. FString supports UTF-8 and UTF-16LE. Counts, links, string indices, chunk references, path components, cycles and duplicate/case-colliding paths are checked under explicit limits. For encrypted containers, the directory-index bytes remain opaque and are not decrypted; no key is requested or guessed.

The Zen package command operates on an already extracted package-data chunk (typically an ExportBundleData chunk) and requires the matching EIoContainerHeaderVersion. It validates the Zen summary offsets, parses the 64-bit mapped-name references, import map (8-byte package-object indices), export map (72-byte records), export bundle entries and, for container-header versions 3–5, dependency bundle headers and dependency entries. It checks table alignment, monotonic offsets, export serial ranges, bundle command types, local export indices and dependency references. The parser also decodes optional FZenPackageVersioningInfo/custom versions, the package-local Name Map and imported public-export hashes; ContainerHeader version 5 cell import/export maps are decoded and bounded. For UE5 dependency bundles, it materializes typed Create/Serialize dependency edges, resolves FPackageIndex targets across regular and Verse Cell import/export maps, identifies PackageImport versus ScriptImport targets, and rejects non-contiguous or unreferenced dependency ranges. The automatic analysis includes separate `resolved_imports` and `resolved_cell_imports` tables in each package record. PackageImport entries in either map are resolved only when the ContainerHeader package ID and imported public-export hash identify exactly one parsed target; regular exports and Verse Cell exports are both eligible targets. Missing packages, missing hashes and duplicate matches remain explicit. Cross-container targets are resolved only when their `.utoc` files are supplied with repeated `--related-container` options; related package exports are indexed for identity resolution but are not recursively included in the container-wide load-order graph. `resolved_dependency_edges` attaches those identities to the typed Create/Serialize edges, and top-level `container_dependency_edges` lists the resulting cross-package arcs with source/target export indices and command phases. The current retoc data model treats Verse ScriptCells separately from the game-specific global ScriptObjects chunk: its ScriptCells store is a small built-in registry of native VM intrinsics, not a general serialized global ScriptCells table. Reconstruction resolves the four documented native intrinsics (Abs, Ceil, Floor and ConcatenateMaps) by their exact CityHash-derived ScriptImport identity. Other ScriptCell hashes remain unresolved until a validated game/package metadata source is available; they are not guessed from ScriptObjects. The report also includes a deterministic package-local Create/Serialize topological order and a container-wide `container_dependency_load_order` spanning all successfully parsed base packages, regular exports and Verse Cell exports. The global order includes local and resolved cross-package prerequisites, reports cycle-blocked nodes and unresolved external references, and is skipped above a one-million-node safety budget. Package and export FMappedName values are resolved when the package Name Map is available. UObject property serialization, unversioned property mappings and bulk-data payload semantics remain unsupported.

Neither command decrypts data or verifies signatures. The TOC parser rejects v10+ because its AES-CTR IV section changes the body layout. The Zen parser does not fetch/decompress UCAS chunks itself yet; missing UCAS partitions are reported by the TOC inspector.


## Unreal Zen global ScriptObjects

When a sibling `global.utoc` is present, `analyze-unreal-io-store` also looks for exactly one unencrypted ScriptObjects chunk (IoChunk type 5), extracts it under the same bounded UCAS/block pipeline, and decodes its self-contained global NameBatch and `FScriptObjectEntry` table. The report includes each mapped object name and the raw/type/index components of its global, outer and CDO-class `FPackageObjectIndex` values. It does not execute script objects or infer runtime-loaded classes. This parser currently targets the UE5 self-contained NameBatch representation; legacy separate-name/LoaderInitialLoadMeta layouts and verification of the global name-hash table remain unsupported. The automatic analysis joins regular-map ScriptImport indices to global ScriptObjects and resolves PackageImport references in both regular and Verse Cell import maps by decoding both FPackageImportReference indices, looking up the imported package ID from the source package's ContainerHeader store entry, then matching the indexed public-export hash against the target package's regular export map and cell-export map. The target export kind and index are preserved. Missing packages, out-of-range indices and ambiguous hash matches remain explicit in analysis.json. ScriptCell imports, packages outside the selected container and optional-segment exports are not yet resolved. Synthetic fixtures cover UTF-8 names, numbered names, mapped-name kinds, duplicate indices and malformed bounds; no real-game corpus has yet been validated.

