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
- les premières signatures de moteurs, runtimes, APIs graphiques, audio et physique ;
- les offsets des marqueurs trouvés et les limites de l'analyse.

## Désassemblage x86/x86-64

La crate `reconstruction-disassembly` et la commande CLI dédiée décodent les sections de code PE/ELF/Mach-O en instructions x86/x86-64 (formatage Intel) AArch64 et ARMv7/Thumb (formatage fourni par yaxpeax-arm). Le mode ARM ou Thumb est sélectionné à partir du bit Thumb des adresses de symboles ARM. ARMv7 A32 et Thumb suivent récursivement les branches directes atteignables, les chemins conditionnels et les appels directs ; les appels directs alimentent la découverte de fonctions et les branches BLX explicites peuvent changer d'état ISA. Les transferts indirects par registre restent non résolus. Les débuts de fonctions proviennent des symboles statiques et dynamiques de code ; pour un binaire dépouillé, le point d'entrée constitue le point de départ. Le parcours récursif suit les chemins de contrôle atteignables, s'arrête aux retours et récupère les cibles des appels directs comme nouvelles fonctions candidates, même sans symboles. Les instructions incluent adresse virtuelle, octets, mnémonique, opérandes, type de flot et cible directe lorsqu'elle est encodée. Les blocs de base sont séparés aux cibles de branchement et aux discontinuités d'adresses ; les chemins de continuation ne sont ajoutés que lorsque les instructions sont contiguës. Le rapport relie ces cibles aux plages des fonctions récupérées et expose les références directes avec leur type (appel, branchement conditionnel ou inconditionnel). Chaque fonction possède également un premier graphe de flot de contrôle composé de blocs de base et d'arêtes conditionnelles, inconditionnelles, de retour ou de continuation. Les appels indirects (registre ou mémoire) et branchements indirects sont listés séparément dans `indirect_control_flow_sites`, avec la fonction, l'adresse de l'instruction, la mnémonique et les opérandes. Pour x86-64, une référence mémoire RIP-relative expose l'adresse virtuelle du slot mémoire (IAT/GOT possible) ; cette adresse n'est jamais présentée comme la destination finale, qui doit encore être lue/résolue. Lorsque le fichier contient une relocation exactement à cette adresse, le rapport associe son type, son symbole cible et son adresse si le symbole est défini. Les correspondances multiples restent ambiguës et ne sont pas choisies arbitrairement. Pour PE32/PE32+, la table d'import standard est parcourue de façon bornée (tests synthétiques séparés pour les en-têtes PE32 et PE32+) : les entrées IAT sont associées aux noms/ordinaux importés et à leur DLL, sans prétendre connaître l'adresse résolue à l'exécution. Les imports différés PE sont également parcourus de façon bornée via le Delay Import Directory, avec conversion contrôlée des champs VA/RVA et association des slots Delay-IAT aux DLL et noms/ordinaux. Les imports liés dont la table de recherche est absente ou contient déjà des adresses runtime restent non résolus ; aucune adresse runtime n'est inventée. Les tables PE x64 `.pdata` sont aussi lues pour récupérer les plages `RUNTIME_FUNCTION` (RVA début/fin) comme candidates de fonctions ; le nom de fonction reste synthétique lorsqu'aucun symbole n'existe. Les branchements indirects indexés x86/x64 sont aussi analysés dans `jump_tables` : l'index et son facteur d'échelle sont conservés, une base RIP-relative peut être récupérée depuis un `LEA` antérieur, puis les entrées 4/8 octets sont lues dans les sections de données et seules les valeurs pointant dans une section exécutable sont retenues. Les tables absolues 64 bits et les offsets relatifs signés 32 bits sont pris en charge. La lecture est bornée à 256 entrées et s'arrête à la première valeur qui ne produit pas une cible exécutable unique. Les destinations retenues sont ajoutées comme arêtes `jump_table` aux blocs concernés et servent de nouvelles entrées au parcours récursif x86/x64, sans redécoder les instructions déjà connues et en respectant le budget restant. La borne réelle de la table n'est pas encore déduite des comparaisons du code ; les résultats restent heuristiques.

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
- Le désassembleur prend en charge x86/x86-64, AArch64 et ARMv7/Thumb little-endian avec parcours récursif des branches directes. Les branches indirectes et tables de saut ARM, l'interworking complet, NEON, MIPS et les autres architectures restent à implémenter.
- Sans symboles, l'analyse commence au point d'entrée, récupère récursivement les cibles des appels directs atteignables et, pour PE x64, exploite les plages `.pdata`. Les relocations de sections, relocations dynamiques ELF et entrées IAT PE sont corrélées aux slots RIP-relative lorsqu'une adresse correspond exactement. Les imports PE liés et différés, les valeurs runtime des slots, les bornes exactes des tables de saut et les tables imbriquées restent à traiter.
- Le backend AArch64 s'appuie sur yaxpeax-arm 0.5.0. Son décodage est permissif ; les instructions imprévisibles peuvent être représentées et les extensions SVE/SVE2 ne sont pas couvertes complètement. Les mots de 32 bits non décodés sont conservés comme `.word` avec `valid: false`, puis le parcours reprend à l'instruction suivante afin de ne pas perdre tout le reste d'une fonction. ARMv7/Thumb suit récursivement les branches directes et chemins conditionnels sous budget ; les transferts indirects ne sont pas résolus et le support NEON ARMv7 est absent du décodeur.
- Le parcours récursif réduit l'interprétation de données intégrées au code, mais les tables de saut, les branchements indirects et le code auto-modifiant peuvent encore limiter la couverture.

L'inspection utilise le parseur Rust `object`, qui fournit une API unifiée de lecture des formats PE/COFF, ELF et Mach-O. Le décodage x86/x86-64 utilise `iced-x86` et AArch64/ARMv7/Thumb utilisent `yaxpeax-arm`. Ces bibliothèques décodent les instructions ; le graphe de flot, la récupération des fonctions et les références sont construits par Reconstruction Platform.


## Additional stripped-function recovery

The disassembler now adds bounded function candidates from ELF/Mach-O `.eh_frame` FDE records using `gimli`. An FDE describes an address range with unwind information; it is useful evidence for a function boundary, but is not treated as proof that every range is a distinct source-level function.

Mach-O `LC_FUNCTION_STARTS` is also decoded as a bounded ULEB128 delta stream relative to the `__TEXT` segment. It provides entry addresses only, not function names or sizes. Candidate addresses are reconciled with symbols and executable sections before disassembly. Mach-O `__unwind_info` is parsed for both regular and compressed second-level pages; the common/page-local encoding indices are range-checked and the resulting function offsets become synthetic function candidates. This stage does not yet interpret register-save encodings, personality routines or LSDA data.

ARMv7 A32 and Thumb decoding now follows reachable direct branches and conditional fallthrough paths. Direct calls are returned as additional function candidates. Thumb B/BL branch offsets account for the architectural PC bias, and Thumb BLX-immediate targets use the aligned `Align(PC, 4)` base for correct Thumb-to-A32 interworking; register-indirect transfers remain unresolved unless their target is statically known.

DWARF `.debug_info` and `.debug_line` are parsed with bounded section, unit, DIE and line-row budgets. Named `DW_TAG_subprogram` and `DW_TAG_inlined_subroutine` entries contribute address ranges, including names inherited through same-unit `DW_AT_abstract_origin` and `DW_AT_specification` references. The report includes source-line mappings with address, file, line, column, discriminator and statement flag. Tests parse a synthetic ELF executable with actual DWARF v4 `.debug_info`, `.debug_abbrev`, `.debug_line` and `.debug_str` sections, asserting two emitted address-to-source-line rows. Line-table extraction continues even when the function-candidate budget is already exhausted. GNU `.zdebug_*` DWARF sections are canonicalized and decompressed with bounded Zlib/Zstandard readers; an end-to-end synthetic ELF fixture verifies source-line extraction from GNU Zlib-compressed `.zdebug_line`. Per-section (64 MiB), aggregate (192 MiB), section-count and exact decompressed-size checks constrain resource use. ELF `SHF_COMPRESSED` sections are covered end-to-end for both Zlib and Zstandard using synthetic ELF64 fixtures, in addition to the GNU `.zdebug_line` Zlib fixture. An optional split-DWARF companion can be supplied with `disassemble-binary --path binary --dwarf-companion companion.dwo` (or a `.dwp` package). The loader checks the object format and byte order, bounds the companion to 512 MiB, bounds decompressed sections to 64 MiB each/192 MiB total, and associates split units with parent skeleton units only when their DWO IDs match. Function names and address ranges can be recovered from matching split units. Valid end-to-end `.dwo`/`.dwp` fixtures, split line-table merging, supplementary objects and cross-unit references remain to be added. Mach-O FAT/FAT64 containers are validated (architecture count, alignment, range overflow, file bounds and overlap), then each supported slice is analyzed independently and returned under `macho_slices` with its CPU metadata and nested report. The global instruction budget is divided between slices. `LC_MAIN` file offsets are translated to virtual addresses using segment mappings. Compact-unwind regular/compressed pages recover bounded function-entry candidates; decoding the actual unwind register states, personality routines and LSDA remains future work. General ARM register-indirect target recovery, non-PC-relative ARM jump tables, complete ARM/Thumb interworking and NEON also remain incomplete. Thumb TBB/TBH table recovery uses the architectural PC value (instruction address + 4, without word alignment); this differs from Thumb BLX-immediate, whose target base is Align(PC, 4). Table-bound inference is deliberately conservative: without a nearby unsigned CMP paired with a recognized BHI/BHS/BCS range guard, the table is reported as unresolved rather than scanning arbitrary adjacent bytes.
