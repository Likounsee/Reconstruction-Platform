# Roadmap Technique

## V1 — Fondations et reconstruction locale

## Modèle intermédiaire indépendant des moteurs

- [x] Définir un graphe normalisé commun avec identifiants opaques, catégories génériques, propriétés extensibles et provenance source explicite.
- [x] Ajouter un validateur structurel générique : schéma, identifiants/arêtes dupliqués, extrémités manquantes, parent hiérarchique multiple et cycles de hiérarchie.
- [x] Préserver la distinction entre hiérarchie et dépendances/références : les cycles de références ne sont pas rejetés comme des cycles de parenté.
- [ ] Exécuter les tests du nouveau modèle sur CI Linux et Windows et corriger toute régression.
- [x] Alimenter le modèle normalisé depuis l'inventaire commun : fichiers, répertoires, containment, type, signature, taille, empreinte et provenance du scanner.
- [x] Relier explicitement les fichiers et dossiers de premier niveau à une racine d'installation dans le graphe, avec couverture de test dédiée.
- [ ] Connecter progressivement les adaptateurs de formats au modèle normalisé sans exposer de types propres à un moteur dans le domaine.
- [x] Ajouter un résolveur générique de dépendances fichier-à-fichier : résolution exacte et unique, relations DependsOn/References/Uses, preuves conservées, diagnostics explicites pour cibles absentes, chemins invalides et identités ambiguës.
- [x] Extraire les URI de buffers et d'images déclarées dans les documents glTF JSON, résoudre les chemins relatifs sans sortir de la racine, ignorer les URI intégrées/distantes, puis alimenter le graphe commun avec les relations DependsOn/Uses.
- [x] Extraire les déclarations `[ext_resource]` des scènes/ressources texte Godot (.tscn/.tres), résoudre les URI `res://` depuis la racine du projet, conserver type/ID/preuve et relier les dépendances au graphe commun.
- [x] Références Unity : extraction PPtr depuis les TypeTrees, index GUID des fichiers texte `.meta`, résolution prioritaire par GUID unique, fallback par chemin seulement en l'absence de GUID indexé ; GUID dupliqués/ambigus et fichiers `.meta` invalides restent diagnostiqués.
- [ ] Références de packages Unreal : extraire des dépendances explicites depuis les métadonnées de packages et les relier au même pipeline sans inférer de cibles absentes.
- [x] Normaliser les propriétés Unreal provenant des lecteurs .usmap et JMAP dans un modèle commun ; réconciliation par identité exacte, comparaison des types/indices/dimensions/héritage et diagnostics des collisions. Les noms qualifiés de module ne sont jamais rapprochés par simple suffixe.
- [x] Lire un document JMAP complet via son dictionnaire `objects`, conserver les identités de clés, les méta-classes, les types de propriétés inconnus comme données explicitement non interprétées et les objets non-schémas comme diagnostics.
- [ ] Définir les règles de fidélité, les valeurs inconnues et les extensions versionnées sans perte des données sources.


### Analyse binaire universelle
- [x] Reconnaissance initiale du moteur Rockstar RAGE : signatures binaires RPF2/RPF3 (GTA IV), RPF7 (génération RAGE ultérieure) et IMG V3 GTA IV ; classification `.rpf`/`.img`, marqueurs d'exécutables et tests anti-faux-positifs.
- [x] Inspection en lecture seule des en-têtes IMG V3 et RPF2/RPF3 : validation des tailles, offsets, nombres d'entrées et limites de fichier ; signalement des marqueurs de chiffrement RPF sans déchiffrement.
- [x] Décodage des descripteurs et noms de fichiers IMG V3 non chiffrés ; extraction CLI des fichiers ordinaires non-RSC vers un nouveau dossier, avec validation des chemins, plages et budgets de sortie.
- [ ] Décoder les ressources RSC et les tables TOC RPF2/RPF3, reconstruire leur arborescence et extraire les ressources prises en charge. RPF7 reste détecté mais hors du parseur GTA IV.
- [x] Crate dédiée d'inspection statique PE/ELF/Mach-O via un parseur Rust maintenu, sans chargement ni exécution des binaires.
- [x] Validation structurelle du format, architecture CPU, 32/64 bits, endianness et inventaire borné des sections/symboles.
- [x] Premières signatures probantes pour moteurs, runtimes, APIs graphiques, audio et physique, avec offsets et niveaux de confiance indicatifs.
- [x] Extraction structurée des bibliothèques importées, exports et métadonnées de build disponibles via les tables PE/ELF/Mach-O.
- [x] Intégration de l'inspection binaire bornée dans le rapport global d'analyse d'une installation.
- [x] Fingerprinting multi-fichiers des familles Unity, Unreal, Godot, Source, CryEngine, GameMaker, RPG Maker et id Tech à partir des exécutables, layouts de runtime, descripteurs de projet et conteneurs ; les marqueurs faibles restent explicitement heuristiques.
- [x] Renforcement des signatures de composants Unity (Mono/IL2CPP), Unreal (IoStore, chunks PAK, projets et assets), Godot (GDExtension et cache importé) et Source (gameinfo.txt/gameinfo.gi), avec preuves par chemin.
- [x] Score de confiance conservateur : un marqueur fort domine, les indices secondaires ne peuvent ajouter qu'un bonus plafonné.
- [x] Rapport d'analyse séparant les familles de moteurs des fingerprints de composants (Mono/IL2CPP, Unreal IoStore/PAK, Godot GDScript/GDExtension, Source VPK, etc.) avec preuves et limites explicites.
- [x] Lecture structurée des descripteurs Unreal `.uproject` et `.uplugin` : version de schéma, association moteur, modules, types/phases de chargement, plugins activés/désactivés et plateformes cibles, avec diagnostics et limite de taille.
- [x] Inspection bornée des footers Unreal PAK v1–v11 : recherche du magic, validation des plages, drapeau d’index chiffré (v4+) et GUID de clé (v7+) ; les layouts version-spécifiques non compris restent conservés comme inconnus.
- [x] Décodage du format d’index plat non chiffré Unreal PAK v1–v9 : FString ANSI/UTF-16, entrées, tailles/offsets, timestamp v1, hashes, blocs et flags ; variantes v8A (4 méthodes, index u8) / v8B (5 méthodes, index u32), résolution des slots de compression, lecture du flag v9 `bIndexIsFrozen` et rejet des index gelés ; SHA-1 et plages vérifiés.
- [x] Index Unreal PAK v10/v11 : entrées bit-packed, full-directory/path-hash secondary indexes, SHA-1 des régions et validation croisée des locations ; hash FNV-1a des chemins ASCII vérifié en v11 ; `NumNonEncodedFiles` non nul et locations non encodées/supprimées sont refusés explicitement.
- [x] Extraction en staging des entrées Unreal PAK stockées (CompressionMethodIndex=0), non chiffrées, v1–v11, y compris les index encodés et headers locaux v10/v11 : chemins/collisions/budgets, vérification des headers FPakEntry locaux et SHA-1 du payload ; refus intégral si l’archive contient des entrées compressées, chiffrées ou supprimées.
- [x] Décompression par blocs des entrées PAK non chiffrées avec Zlib, Gzip, LZ4/LZ4HC et Zstandard ; hash SHA-1 vérifié sur les octets compressés avant validation de la sortie décompressée. Oodle, entrées chiffrées, locations non encodées/supprimées et IoStore restent à implémenter.
- [ ] Détection multi-fichiers des versions exactes, des backends réellement chargés et des composants réellement utilisés, avec corroboration des métadonnées et inspection du contenu des fichiers.
- [x] Analyse indépendante des tranches d'architectures Mach-O FAT/FAT64, avec budgets globaux de désassemblage ; parsing des variantes FAT_CIGAM/FAT_CIGAM_64 little-endian couvert par test.
- [x] Premier désassembleur x86/x86-64 basé sur iced-x86 : décodage et formatage Intel, symboles statiques/dynamiques de fonctions, point d'entrée de secours, bornes de fonctions et références directes résolues vers les fonctions connues.
- [x] Premier décodeur AArch64 little-endian avec parcours récursif des branches directes, appels BL, retours et CFG.
- [x] Premier décodage linéaire borné ARMv7 A32 et Thumb/Thumb-2, avec sélection du mode Thumb depuis le bit bas des symboles ARM.
- [x] Parcours récursif des branches ARM/Thumb et appels directs, avec première prise en charge des bascules interworking BLX ; test A32 BLX immédiat et conservation du bit d'état Thumb dans la cible récupérée.
- [x] Calcul de la cible Thumb BLX immédiat conforme à `Align(PC, 4)`, avec test de l'interworking Thumb vers A32 à une adresse d'instruction alignée sur 2 octets.
- [x] Inventaire des transferts indirects ARMv7/Thumb : BX/BXJ, BLX registre, écritures PC via MOV/LDR/ALU, POP/LDM vers PC et TBB/TBH ; distinction des retours usuels et des cibles non résolues.
- [x] Première résolution conservative des cibles indirectes A32/Thumb : BX/BLX registre et écritures PC via MOV/MOVW/MOVT, ADD/SUB et LDR littéral PC-relative ; suivi borné dans le même bloc, validation dans la section exécutable et conservation du bit Thumb.
- [x] Résolution conservative des cibles BX/BLX registre entre blocs de base : remontée bornée des prédécesseurs, acceptation uniquement si toutes les voies établissent la même valeur et rejet des définitions inconnues ou ambiguës.

- [ ] Récupération des tables de saut ARM et support NEON ARMv7.
- [ ] SVE/SVE2 et prise en charge complète des architectures Mach-O universelles.
- [x] Inventaire des appels/branchements indirects x86/x64 et AArch64 dans le rapport, avec localisation des slots mémoire RIP-relative sans les confondre avec les destinations finales.
- [x] Corrélation des slots indirects avec les relocations de sections et relocations dynamiques, avec type et symbole cible lorsque la correspondance est unique ; aucune destination n'est inventée pour un symbole importé non défini.
- [x] Lecture bornée des tables d'import PE32/PE32+ standard et différées (Delay Import Directory), association des slots IAT/Delay-IAT aux DLL et noms/ordinaux ; conversion VA/RVA contrôlée et adresses de destination runtime laissées inconnues. Tests synthétiques dédiés PE32 et PE32+.
- [x] Récupération des plages de fonctions PE x64 depuis la table `.pdata` / `RUNTIME_FUNCTION`, en complément des symboles et appels directs.
- [x] Première récupération bornée de tables de saut x86/x64 : index et échelle mémoire, base RIP-relative via `LEA`, entrées absolues 64 bits et offsets relatifs 32 bits validés contre les sections exécutables (256 entrées maximum).
- [x] Injecter les destinations récupérées dans les successeurs CFG (`jump_table`) et relancer le parcours x86/x64 depuis les entrées de table non encore décodées, en respectant le budget global d'instructions.
- [ ] Déduire les bornes exactes des tables depuis les comparaisons/branches de garde, prendre en charge les bases chargées autrement que par `LEA` et itérer sur les tables imbriquées.
- [ ] Résoudre les cas IAT PE liés/différés et les slots dont la valeur n'est disponible qu'à l'exécution.
- [ ] Décodeurs MIPS et autres architectures ; validation différentielle sur corpus réels.
- [x] Construction des premiers blocs de base et arêtes du graphe de flot de contrôle x86/x86-64 (branchements conditionnels/inconditionnels, retours et chemins de continuation).
- [x] Parcours récursif x86/x86-64 depuis les entrées de fonctions : suivi des branches directes atteignables, arrêt aux retours et récupération de cibles d'appels directs même sans symboles.
- [x] Récupération initiale de fonctions sans symboles via `.eh_frame`, DWARF, PE x64 `.pdata`, Mach-O `LC_FUNCTION_STARTS` et Mach-O compact unwind ; les sources produisent des candidates et ne garantissent pas des fonctions source-level.
- [ ] Étendre les références indirectes, les tables de saut et les métadonnées de fonctions aux architectures restantes.

- [x] Workspace Rust Edition 2024 et toolchain verrouillée.
- [x] Modèles Source/Target Footprint versionnés.
- [x] Playbook Bincode 2 + Zstandard avec intégrité BLAKE3 et limites.
- [x] Format GhostSave v1 et chiffrement authentifié.
- [x] Jeton de migration à usage unique dans le processus courant.
- [x] CLI de validation et workflows GitHub Actions initiaux.
- [x] Découverte best-effort des installations Steam, Epic et de certains emplacements GOG ; sélection manuelle disponible via les chemins CLI.
- [x] Inventaire initial avec empreintes SHA-256, parcours streaming, limites de profondeur/nombre de fichiers et signalement des erreurs.
- [x] Inspection et extraction bornées des Godot PCK v2-v4 non chiffrés avec vérification MD5.
- [x] Inspection et extraction UnityFS non chiffrés (blocs bruts, LZMA, LZ4/LZ4HC) avec validation des chemins et limites de ressources.
- [x] Deterministic inventory snapshot comparison: report added, removed, modified, and unchanged files from two SHA-256 inventories; preserve scan warnings and mark partial comparisons incomplete.
- [ ] Éligibilité DRM/anti-cheat explicite et documentée, sans contournement.
- [ ] Extracteurs BSA, BA2, Unreal PAK et VPK.
- [x] Inspection bornée des headers Unity SerializedFile classiques v9-v21 et modernes v22+, avec lecture du préfixe metadata.
- [x] Index des types et objets SerializedFile Unity v19-v26 ; PathID, offsets et tailles de payload validés.
- [x] Décodage des nœuds TypeTree v19-v26, chaînes locales, scriptID et dépendances de types ; validation des blobs et limites mémoire.
- [x] Lecture des références MonoScript, références externes, tables SerializeReference et entrées de sous-arbres partagés Unity 6.7.
- [x] Extraction bornée d'un payload d'objet Unity par PathID (256 Mio maximum), sans exécution ni interprétation du contenu.
- [x] Index normalisé des fichiers SerializedFile, objets et dépendances externes, avec résolution locale des chemins quand elle est non ambiguë.
- [x] Résolution de la table Unity des chaînes communes TypeTree (114 entrées, offsets vérifiés jusqu'aux types Unity 6.x).
- [x] Extraction des références PPtr depuis les payloads avec TypeTree inline : primitives usuelles, structures, tableaux, chaînes et données typeless, limites de profondeur/taille et avertissements par objet.
- [x] Graphe objet-à-objet : fileID/pathID, chemins de propriétés, résolution des fichiers externes et validation de l'existence des objets cibles.
- [x] Reconstruction structurelle des GameObjects Unity via m_Component, m_GameObject, m_Father et m_Children (Transform/RectTransform).
- [x] Décodage des propriétés scalaires GameObject (nom, layer, tag, active) quand le TypeTree est disponible.
- [x] Décodage des propriétés scalaires des composants et des Transform/RectTransform (position, rotation, échelle locales) avec limites mémoire.
- [x] Association des GameObjects aux fichiers de scène `levelN` qui les contiennent.
- [x] Lecture des objets `SceneRoots` (ClassID 1660057539) et résolution des Transform/GameObjects racines quand leurs références sont présentes.
- [x] Index des `PrefabInstance` (ClassID 1001) : prefab source, parent Transform, overrides de propriétés (cible, chemin de propriété, valeur et référence objet), objets/composants ajoutés ou supprimés et références non résolues.
- [x] Catalogue typé des ressources Unity (Mesh, Texture2D, Material, Shader, AudioClip, Sprite, AnimationClip, Avatar, Font, TextAsset, VideoClip, ComputeShader) avec payloads et références.
- [x] Export borné des payloads d'objets ressources Unity en fichiers bruts, avec manifeste JSON des dépendances et erreurs.
- [x] Extraction bornée des plages externes Texture2D (`m_StreamData`) et AudioClip (`m_Resource.m_Source/m_Offset/m_Size`, repli `m_StreamData`), avec confinement au dossier du jeu, validation offset/taille et manifeste JSON.
- [x] Export d'un manifeste de scènes Unity `levelN` avec SceneRoots, GameObjects, transformations, composants, références MeshFilter/MeshRenderer, slots de matériaux et PrefabInstances.
- [x] Décodage des liens de scène répartis entre fichiers et identification des GameObjects multi-fichiers via SceneRoots ; attribution des PrefabInstances partagés par leur Transform parent lorsqu'elle est non ambiguë.
- [x] Application isolée des overrides scalaires ciblant les composants indexés : chaque PrefabInstance reçoit une copie locale des propriétés modifiées, sans altérer les composants sources partagés.
- [x] Application des overrides scalaires pris en charge aux GameObjects (`m_Name`, `m_Layer`, `m_TagString`, `m_IsActive`) et Transform (`m_LocalPosition`, `m_LocalRotation`, `m_LocalScale`) via des overlays indépendants par instance.
- [x] Export des opérations Prefab d'ajout/suppression avec résolution des références vers les composants et GameObjects indexés ; les opérations restent décrites comme directives et ne sont pas encore fusionnées dans une hiérarchie instanciée.
- [x] Génération d'un snapshot par `PrefabInstance` : objets stripped associés à leur source, overlays scalaires/PPtr, ajouts, suppressions et références non résolues ; les suppressions de GameObjects filtrent aussi leurs Transform, composants possédés et descendants connus du snapshot ; les ajouts sont conservés comme nœuds instanciés. Le snapshot reste explicitement partiel et n'est pas encore fusionné dans la hiérarchie globale de scène.
- [x] Fusion des données de snapshot Prefab dans l'export de scène : overrides GameObject/Transform/composants appliqués aux copies de scène, objets stripped supprimés retirés, GameObjects et composants ajoutés intégrés lorsqu'ils sont résolus ; les enfants ajoutés sont rattachés au Transform parent, les ajouts sans parent deviennent des racines synthétiques explicites, les liens hiérarchiques vers les objets supprimés sont élagués et les liens Mesh/Material sont recalculés après overrides. Les liens parent/enfant sont ensuite réconciliés depuis les parents effectifs après overrides, les références internes obsolètes sont remplacées et les cycles de Transform sont signalés.
- [x] Première attribution vérifiée des PrefabInstances imbriqués : le Transform parent doit avoir un propriétaire GameObject unique et son ascendance doit atteindre la racine du Prefab source ; export isolé des overlays/opérations de l'instance imbriquée.
- [x] Composition des mappings imbriqués à travers l'instance parent : chaînage source enfant → objet intermédiaire du Prefab parent → objet d'instance de scène, avec rejet explicite des correspondances absentes ou multiples.
- [x] Première matérialisation des overlays scalaires des Prefabs imbriqués : GameObject, Transform et propriétés de composants sont appliqués aux copies de scène uniquement via des mappings composés uniques.
- [x] Remappage des PPtr imbriqués lorsque la cible appartient au graphe du Prefab enfant : résolution source enfant → instance intermédiaire → objet de scène, avec rejet des mappings absents ou ambigus ; les références vers des assets externes sont conservées.
- [x] Matérialisation des suppressions imbriquées lorsque les mappings sont uniques : retrait des composants, GameObjects, Transform et descendants concernés, puis élagage des références enfants obsolètes ; les cibles absentes/ambiguës restent signalées.
- [x] Première matérialisation des ajouts imbriqués (GameObjects/composants) lorsque l'objet, son Transform, ses composants et leur propriétaire disposent de mappings uniques vers la scène ; les références internes sans mapping restent non résolues.
- [x] Analyse de l'héritage des Prefab Variants : détection prudente des instances racines dans les assets `.prefab`, chaînage base → dérivée, profondeur d'héritage, détection des cycles et des racines ambiguës.
- [x] Composition des mappings de chaque niveau de variante jusqu'à l'instance concrète de scène ; les mappings absents ou multiples restent non résolus.
- [x] Première matérialisation des overrides des variantes dans l'ordre base → variantes intermédiaires → variante dérivée → instance de scène, en réutilisant le moteur contrôlé des overlays, PPtr et opérations add/remove ; les résultats incomplets sont rapportés par niveau.
- [x] Reconstruire les listes `m_Children` omises à partir des PPtr `m_Father` uniques et valider ce cas par fixture ; les liens ambigus, cycliques ou dont le parent est inconnu restent conservés/diagnostiqués.
- [x] Détecter et rapporter les contradictions entre `m_Father` et `m_Children`, supprimer uniquement les arêtes inverses prouvées obsolètes et reconstruire le parent déclaré unique ; exposer le nombre d'arêtes conflictuelles supprimées.
- [x] Après suppression d'un GameObject/Transform, suivre aussi les composants supprimés avec leurs propriétaires, détecter les PPtr des composants survivants vers les GameObjects, Transforms ou composants supprimés, marquer ces références comme non résolues et empêcher un rapport de matérialisation complète trompeur.
- [x] Refuser les ajouts imbriqués dont le GameObject/Transform cible, le parent ou un enfant est supprimé dans le même lot ; refuser aussi l'ajout d'un composant dont la cible ou le GameObject propriétaire est supprimé, avec diagnostics explicites.
- [x] Étendre la validation des ajouts aux niveaux successifs de Prefab Variants : un ajout dérivé dont le parent a été supprimé par une variante antérieure est refusé si son Transform n'a plus de propriétaire unique dans la scène.
- [x] Tester la priorité add/remove entre niveaux de Prefab Variants lorsque les mappings prouvent la même identité concrète : une variante dérivée peut supprimer un GameObject ajouté par la base (avec ses composants possédés), et peut réintroduire un GameObject supprimé par la base.
- [x] Tester la priorité add/remove des composants entre niveaux de Prefab Variants : une variante dérivée peut supprimer un composant ajouté par la base et réintroduire un composant supprimé par la base, uniquement avec des mappings d'identité explicites.
- [x] Traiter une suppression explicite dans une variante dérivée comme une neutralisation intentionnelle du mapping hérité : ne pas marquer comme unresolved les changements de niveaux antérieurs sur l'objet supprimé, tout en conservant les mappings manquants sans opération remove comme erreurs.
- [x] Vérifier cette neutralisation sur une chaîne de trois niveaux : un composant ajouté par la variante de base puis supprimé par une variante intermédiaire est neutralisé, tandis que les composants frères continuent d'être composés jusqu'à l'instance de scène.
- [x] Contrôler les PPtr survivants après suppression d'un composant seul (sans suppression de GameObject) : marquer la cible non résolue et signaler l'opération restante.
- [x] Après réintroduction d'un GameObject par une variante dérivée, restaurer une référence PPtr survivante uniquement via un mapping composé explicite.
- [x] Refuser l'ajout d'un composant dont un PPtr interne pointe vers un GameObject/Transform/composant supprimé à un niveau précédent, même si un mapping composé vers son ancienne identité existe ; la présence réelle de la cible dans la scène courante est également vérifiée pour les références des composants des GameObjects ajoutés.
- [x] Résoudre les références entre GameObjects ajoutés dans un même lot indépendamment de l'ordre des opérations, y compris les PPtr vers leur GameObject, Transform et composants ; vérifier les identités après matérialisation complète du lot et marquer explicitement les références dont la cible n'a finalement pas été créée.
- [x] Vérifier les dépendances hiérarchiques différées des GameObjects ajoutés : parents et enfants du même lot sont validés après matérialisation, l'ownership du Transform doit être unique, et les liens vers des cibles rejetées ou ambiguës sont diagnostiqués sans déclarer le lot complet.
- [x] Ajouter un test de priorité hiérarchique Prefab Variant : un `m_Father` redéfini par une variante dérivée remplace celui de la base, puis reconstruire les `m_Children` depuis le parent final sans conserver l'ancien lien.
- [x] Reconnecter les GameObjects ajoutés à partir de l'identité réelle de leur Transform (PathID et fichier), avec rattachement idempotent et refus des propriétaires ambigus ; tests couvrant les PathID GameObject/Transform distincts et les Transform externalisés.
- [x] Normaliser les chemins d'assets Unity (séparateurs, casse et préfixe `./`) lors de l'attribution des PrefabInstances aux scènes ; test de régression avec un `m_TransformParent` dont le chemin diffère textuellement de celui du Transform propriétaire.
- [x] Réconcilier la hiérarchie avec l'identité complète des Transforms externalisés (fichier du Transform + PathID), sans substituer le fichier du GameObject ; test de régression couvrant parent et enfant dans `sharedassets` alors que les GameObjects restent dans `level0`.
- [x] Lors d'une suppression explicite de GameObject par Prefab, dériver l'identité de son Transform propriétaire et retirer les PPtrs `m_Father`/`m_Children` ainsi que les SceneRoots correspondantes avec les PathID Transform (distincts des PathID GameObject) ; conserver les références externes et exposer les compteurs de liens supprimés.
- [x] Conserver les PPtr `m_Father` neutralisés par une suppression Prefab comme références différées ; après matérialisation des ajouts, restaurer le parent uniquement si son Transform réapparaît avec un propriétaire unique, puis reconstruire `m_Children`. Les références absentes ou ambiguës restent détachées et diagnostiquées ; tests de restauration, absence et ambiguïté. Test complémentaire : une réaffectation explicite par la variante dérivée vers un autre parent prévaut sur l'ancien parent supprimé et n'est pas écrasée par une restauration différée.
- [ ] Finaliser les conflits add/remove entre niveaux et les cas de réaffectation hiérarchique complexes, puis valider sur des exports Unity réels.
- [x] Découverte récursive des PrefabInstances imbriqués à profondeur multiple et composition de chaque mapping jusqu'à l'instance de scène ; chaque parent intermédiaire doit être unique et prouvé par l'ascendance du Transform jusqu'à la racine du Prefab propriétaire. Les cycles, chaînes ambiguës ou mappings manquants bloquent la matérialisation.
- [x] Première matérialisation des overlays, PPtr, ajouts et suppressions des Prefabs imbriqués profonds lorsque toute la chaîne de mappings est unique.
- [ ] Finaliser la sémantique des changements de hiérarchie et la matérialisation des Prefab Variants, puis valider la reconstruction récursive sur un corpus d'exports Unity réels.
- [ ] Matérialisation complète de la hiérarchie Prefab : rattachement déterministe de tous les objets ajoutés à leurs parents, propagation des modifications de hiérarchie dans les deux sens, Prefabs imbriqués et variantes, validation sur des jeux Unity réels.
- [x] Validation des PPtr d'overrides et des références Prefab : chaque cible résolue est reliée à l'objet indexé ; les cibles absentes restent explicitement marquées non résolues et ne sont jamais déclarées valides par défaut.
- [x] Conservation exhaustive des directives d'ajout/suppression, y compris les références non résolues, sans les faire disparaître de l'export.
- [x] Mapping des objets Prefab stripped vers leurs objets sources et leur `PrefabInstance` propriétaire via `m_CorrespondingSourceObject` et `m_PrefabInstance`, uniquement lorsque les deux références sont résolues.
- [x] Application des overrides PPtr aux références de composants lorsque le PPtr cible et l'arête de propriété correspondante sont tous deux indexés ; la copie de composant de l'instance est modifiée, jamais la ressource source partagée.
- [x] Refus d'appliquer un override visant un objet source externe lorsque le mapping stripped source→instance manque ; l'opération est conservée dans `unapplied_overrides`.
- [x] Application des PPtr GameObject/Transform pris en charge : `m_Father`, `m_Children.Array.data[i]` et `m_Component.Array.data[i].component` sont appliqués à la copie de l'objet instancié lorsque la cible est indexée.
- [ ] Interprétation complète des overrides de Prefab : autres propriétés et types, fusion effective des ajouts/suppressions dans la hiérarchie globale de scène, puis reconstruction des variantes et Prefabs imbriqués.
- [x] Index typé des composants attachés aux GameObjects (Transform, MeshRenderer, Camera, Light, AudioSource, Rigidbody, colliders, Animator, etc.), avec propriétés décodées et références d'assets résolues ou signalées.
- [ ] Couverture complète des formes de payload (map, SerializeReference registry Unity 6.7, types inconnus) et interprétation des blobs de sous-arbres partagés externalisés.
- [ ] Gestionnaire d'outils avec allowlist, hash/signature et sandbox.
- [ ] Interface GhostEngine 2D et mesure du poids inférieur à 50 Mo.

## V2 — Reconstruction
- [x] Décodage Texture2D externe RGB24/RGBA32/BGRA32/DXT1/DXT3/DXT5/BC4/BC5 en RGBA8 et export TGA avec manifeste, limites mémoire et validation des plages.
- [ ] Formats Texture2D restants (BC6H/BC7, ETC/EAC, ASTC, formats HDR) et payloads inline ; conversion PNG/KTX2.
- [x] Décodage des vertex streams Unity non compressés (Float32/Float16, formats normalisés et entiers 8/16/32 bits), positions/normales/tangentes/UV0/couleurs, index buffers UInt16/UInt32 et sous-maillages triangles/lignes/points ; export glTF 2.0 avec buffer binaire compagnon.
- [x] Lecture directe des TypeTrees Mesh Unity pour les vertex/index buffers TypelessData, les descripteurs de canaux et les tables de sous-maillages ; export glTF 2.0 via `export-unity-meshes` pour les Mesh non compressés à vertex stream unique.
- [x] Conversion des topologies quads et line strips en triangles/lignes, prise en charge des UV0 à UV7 et normalisation des données big-endian.
- [x] Décodage des vertex streams multiples Unity : lecture des offsets/strides de chaque stream, affectation des channels à leur stream, vérification des plages et normalisation big-endian par stream.
- [x] Lecture des vertex streams Unity externalisés via m_StreamData (chemins confinés à l'installation, offsets/taille validés, limite 512 Mio) et alimentation du décodeur Mesh multi-stream ; les streams absents, invalides ou hors limites restent des erreurs explicites.
- [x] Décodage des quatre premiers poids et indices d'influence de skinning Unity (channels BlendWeight/BlendIndices) et export glTF JOINTS_0/WEIGHTS_0 avec normalisation des poids.
- [x] Extraction et conservation des matrices Unity m_BindPose (16 composantes vérifiées par matrice) dans les extras du glTF et le manifeste ; leur raccordement aux nœuds de bones reste à faire.
- [x] Export des références m_Bones/m_RootBone des SkinnedMeshRenderer vers les Transform et GameObjects de scène ; les cibles non résolues ou ambiguës restent explicitement qualifiées.
- [x] Encodeur glTF de skin au niveau bibliothèque : hiérarchie de joints, normalisation des quaternions, validation des indices JOINTS_0, contrôle des cycles et export MAT4 inverseBindMatrices avec conversion row-major Unity vers column-major glTF.
- [x] Résolution scène→squelette pour les SkinnedMeshRenderer et raccordement au CLI `export-unity-meshes` : ordre `m_Bones` conservé, propriétaires Transform résolus depuis la scène finale (après overlays Prefab), matrices `m_BindPose` associées ; les références non résolues ou ambiguës restent explicites.
- [x] Export glTF distinct par SkinnedMeshRenderer lorsque plusieurs renderers partagent un Mesh, avec squelette et matrices bind-pose propres à chaque instance ; noms de dossiers différenciés par fichier et PathID du renderer.
- [x] Conservation des Transform intermédiaires absents de `m_Bones` comme nœuds glTF ordinaires entre les joints, avec TRS, chaînes multi-niveaux, branches indépendantes et rejet des ancêtres manquants/ambigus ou cycliques.
- [ ] Influences supplémentaires, blend shapes, formats Mesh compressés et validation sur des jeux Unity réels.
- [x] Conversion des flux externes AudioClip PCM non compressés (8/16/24/32 bits) en WAV, avec validation des métadonnées, plages, alignement des frames et limites RIFF.
- [ ] Décodage des codecs AudioClip compressés (Vorbis, ADPCM, MP3, AAC, etc.) et des payloads inline.
- [x] Extraction des propriétés Material Unity (couleurs, floats, noms de slots), approximation PBR (base color, metallic, roughness, émission, alpha cutoff), conservation des propriétés originales et association des slots MeshRenderer/SkinnedMeshRenderer aux Materials.
- [x] Conversion des Texture2D externes prises en charge en PNG et liaison glTF des slots base color, metallic/roughness, normal, emissive et occlusion dans les matériaux Unity exportés.
- [ ] Payloads Texture2D inline et formats non pris en charge ; traduction des shaders Unity (ShaderLab/HLSL) et mapping de leurs propriétés spécifiques.
- [ ] Conservation des textes, polices, marqueurs audio et animations.
- [ ] Analyse comportementale reproductible.
- [ ] Génération Rust assistée par IA locale, isolée et validée.
- [ ] Adaptateurs Godot, Bevy et UE5 ; ABI C versionnée.
- [ ] GhostEngine 3D après stabilisation V1 2D.

## V3 — Écosystème
- [ ] Dépôts official-registry et community-registry.
- [ ] OWNERS.toml, bot de validation, catalog.json et GitHub Pages.
- [ ] Crash reports opt-in, minimisés et anonymisés.
- [ ] Seuil d'instabilité > 5 signalements par version.
- [ ] Migration contrôlée et build éphémère avec suppression auditée.

Une étape n'est terminée qu'avec tests, fixtures légales, documentation, limites mémoire et CI. Les gains FPS, stockage et fidélité doivent être mesurés.


### Function-boundary recovery across executable formats

- [x] Follow reachable ARMv7 A32 and Thumb direct branches, conditional branches and direct calls.
- [x] Recover ELF and Mach-O function candidates from bounded `.eh_frame` FDE records.
- [x] Recover stripped Mach-O function entry addresses from `LC_FUNCTION_STARTS` ULEB128 deltas.
- [x] Recover bounded Thumb TBB/TBH PC-relative jump tables only when a nearby unsigned CMP is paired with a recognized BHI/BHS/BCS range guard; retain only executable targets and feed recovered destinations into the shared CFG.
- [x] Extend ARM register dataflow across basic blocks using conservative predecessor/merge analysis with strict agreement across analyzed predecessors.
- [x] Resolve ARM/Thumb literal pools outside the current function and code section using bounded executable, data and read-only-data section views.
- [ ] Recover non-PC-relative ARM/Thumb jump tables and complete remaining interworking paths.
- [x] Extract named `DW_TAG_subprogram` / `DW_TAG_inlined_subroutine` DIEs and their address ranges from bounded DWARF `.debug_info` parsing.
- [x] Extract bounded source-line mappings (address, file, line, column, discriminator and statement flag) from DWARF `.debug_line`.
- [x] Verify DWARF line-table extraction against synthetic ELF executables containing real DWARF v4 sections, including GNU `.zdebug_line` Zlib compression and ELF `SHF_COMPRESSED` Zlib/Zstandard section headers, with source-path and line/address assertions.
- [x] Load bounded GNU `.zdebug_*` sections and decompress Zlib/Zstandard payloads with declared-size and total-section budgets; GNU Zlib `.zdebug_line` is covered end-to-end by an ELF fixture.
- [x] Initial external split-DWARF `.dwo`/`.dwp` loading for function names/ranges, strict DWO-ID matching, skeleton attribute relocation and bounded companion parsing; CLI accepts `--dwarf-companion`.
- [x] Add a valid `.dwp` package end-to-end fixture that verifies DWO-ID matching and function/range recovery.
- [x] Merge source-line mappings from matching split `.dwo`/`.dwp` units under a bounded row budget.
- [x] Resolve DWARF `DW_FORM_ref_addr` cross-compilation-unit references used by `DW_AT_abstract_origin` and `DW_AT_specification`, with bounded unit iteration and offset validation.
- [x] Load explicitly supplied supplementary DWARF objects through `.debug_sup` / `.gnu_debugaltlink`, validate the reciprocal marker/checksum or GNU build ID plus object format, byte order and address size, and resolve `DW_FORM_ref_sup4` / `DW_FORM_ref_sup8` references.
- [ ] Validate split-DWARF recovery against broader real-world `.dwp` packages and extend supplementary coverage to additional reference forms and malformed metadata cases.
- [x] Parse Mach-O compact-unwind regular and compressed second-level pages to recover bounded function-entry candidates.
- [x] Parse Mach-O FAT/FAT64 architecture tables, validate slice ranges/alignment/overlap, and disassemble each supported slice independently.
- [ ] Decode compact-unwind register encodings, personalities and LSDA semantics; support additional Mach-O endian/architecture variants and real-world universal-binary corpus validation.

- [x] Résoudre les lectures de littéraux ARM/Thumb dans les sections exécutables, de données et de données en lecture seule autorisées, même lorsque le pool se trouve hors de la tranche de fonction ou de la section de code décodée (lecture bornée, sans étendre le parcours de code à la section entière).

- [x] Reconnaître et résoudre les tables de saut A32 `LDR pc, [pc, Rn, LSL #2]` lorsque le registre d'index est borné par un `CMP` et une branche non signée proche ; valider chaque destination dans une section exécutable et préserver le bit d'interworking ARM/Thumb.

- [x] Reconnaître les tables de branchement A32 `ADD pc, pc, Rm, LSL #2` et décoder uniquement les entrées `B` inconditionnelles bornées par un `CMP` et une garde non signée, avec validation des destinations exécutables.

- [x] Résoudre les tables A32 `LDR pc, [Rn, Rm, LSL #2]` lorsque la base `Rn` est statiquement récupérable et que l'index `Rm` possède une borne explicite ; lire les entrées dans les sections de données bornées et valider les cibles exécutables.

- [x] Résoudre les tables Thumb `TBB`/`TBH` dont la base mémoire est un registre statiquement récupérable (pas uniquement `PC`), y compris lorsque la table réside dans une section de données en lecture seule ; conserver le PC architectural de l'instruction comme base des destinations.


### Unreal IoStore structural inspection

- [x] Parse bounded IoStore TOC versions 1–9, including chunk IDs, chunk locations, compression blocks, method names, signature/directory-index boundaries, chunk metadata and UCAS partition mapping.
- [x] Validate chunk-to-block ranges and block-to-partition payload bounds; report missing UCAS partitions without pretending the data is readable.
- [x] Decode unencrypted IoStore directory indexes: FString mount point/string pool, directory/file tables, validated linked traversal, path-to-chunk-slot and `FIoChunkId` resolution; encrypted indexes remain opaque until explicit user-key support.
- [ ] Validate against legal real-world TOC/UCAS fixtures from multiple Unreal Engine versions and game-specific variants.
- [ ] Add supported AES key-input handling only for user-provided keys; never bypass container protection.
- [x] Extract a selected unencrypted IoStore chunk directly from `.utoc`/`.ucas`: partition-aware block reads, bounded Zlib/Gzip/LZ4/LZ4HC/Zstandard decompression, exact chunk slicing, create-new output and per-block SHA-1 checks when TOC block hashes are present. Encrypted containers, Oodle and unknown codecs are refused.
- [x] Resolve and extract one named file through the decoded IoStore directory index, accepting mount-relative/full paths while rejecting traversal, absolute paths and ambiguous matches; keep the output destination explicit and exclusive.
- [ ] Validate chunk extraction against legal real-world TOC/UCAS fixtures from multiple Unreal Engine versions and game-specific variants.
- [x] Parse bounded Zen package summaries and validate import/export maps, export bundle entries, dependency bundle headers and dependency references when the package chunk has already been extracted; mapped names remain raw until the name maps/global data are decoded.
- [x] Decode already extracted UE 5.3–5.6 IoStore ContainerHeader chunks: package IDs/store records, imported package IDs, shader hashes, optional-segment entries, redirect name map, localized packages, redirects and soft-package references; legacy header versions remain unsupported.
- [x] Bridge IoStore package-store imports (base and optional-segment packages) into the engine-neutral file dependency evidence pipeline when exact package-ID-to-inventory-path mappings are supplied; preserve missing path mappings as unresolved package-ID diagnostics and deduplicate repeated imports.
- [x] Automatically build the package-ID-to-file index from the decoded IoStore directory index by matching UE5 `ExportBundleData` base chunks (type 1, index 0); ignore optional-segment/non-package chunks and refuse duplicate package-ID paths with explicit ambiguity diagnostics.
- [x] Decode `FZenPackageVersioningInfo` (Zen/UE4/UE5/licensee versions and bounded custom-version GUID records) and imported public-export hash arrays.
- [x] Decode the package-local Zen Name Map (bounded UTF-8/UTF-16 batch), resolve package/export `FMappedName` values and parse UE 5.6 cell import/export maps.
- [x] Decode imported package names and the UE5 self-contained global ScriptObjects chunk, including its global NameBatch, mapped names and raw global/outer/CDO object indices.
- [x] Resolve raw UE5 Zen import-map and Verse Cell import-map PackageImport entries into typed references carrying the imported package name, public-export hash and original map/index evidence; reject out-of-range package/hash indices and leave legacy UE4.27 path-hash imports opaque.
- [x] Join UE5 ScriptImport indices to global ScriptObjects and resolve PackageImport references through the two packed FPackageImportReference indices, ContainerHeader imported package IDs and indexed public-export hashes; keep missing/ambiguous targets explicit.
- [x] Materialize Zen dependency-bundle tables into typed per-export Create/Serialize edges, including regular and UE 5.6 Verse Cell imports/exports; validate contiguous entry ownership and combined FPackageIndex bounds.
- [x] Build deterministic package-local topological load orders across Create/Serialize nodes, report cycle-blocked nodes, and count external PackageImport/ScriptImport dependencies under a one-million-node graph budget.
- [x] Resolve regular PackageImport and Verse Cell package-import references across all successfully parsed base packages in the analyzed container using exact package IDs and public-export hashes; enrich dependency edges with the target export/cell-export identity and preserve missing or ambiguous targets.
- [x] Build a deterministic container-wide Create/Serialize topological load order from package-local edges and resolved cross-package arcs, including regular exports and Verse Cell exports; report cycles, unresolved external references and a bounded node-limit status.
- [x] Report optional-segment package-store entries and their imported IDs in the automatic IoStore manifest; distinguish imports targeting known-but-unextracted optional segments from genuinely missing package IDs.
- [x] Resolve Zen PackageImport and Verse Cell package-import targets across explicitly supplied related IoStore containers: index exact package IDs/public-export hashes, report related-container coverage, reject duplicate container/package identities, and enforce aggregate extraction limits. Related packages are dependency targets only; they are not recursively analyzed as source packages.
- [x] Extract uniquely matched optional-segment ExportBundleData chunks with non-zero multi-output indices, enforce the aggregate byte/file budgets, and report extraction/Zen-parse status; keep index-zero replacement and ambiguous multi-segment cases explicit.
- [x] Index parsed optional-segment regular and Verse Cell public-export hashes as import targets for base packages, preserving the resolved segment index.
- [x] Resolve imports originating inside parsed optional segments and include their Create/Serialize dependency edges in the container-wide load-order graph with segment-qualified node identities; recursive discovery of further optional chunks remains out of scope.
- [x] Resolve the four known native Verse VM intrinsics by exact CityHash-derived ScriptCell identity; keep unknown hashes unresolved instead of inventing a global ScriptCells table.
- [ ] Resolve additional Verse ScriptCell identities only when a validated game/package metadata source is available; support index-zero optional replacement packages using validated directory/package metadata.
- [ ] Support legacy separate-name ScriptObjects layouts and validate global ScriptObjects/ScriptCells identity joins against legal real-world UE5 package corpora.
- [x] Add an automatic UE5 IoStore pass: locate/extract ContainerHeader type 6, validate container identity, resolve base package IDs to ExportBundleData type 1 chunks, extract packages and unambiguous non-zero optional-segment chunks, run Zen summary parsing and emit a bounded JSON dependency manifest. UE4 type 10 and index-zero optional replacement packages remain unsupported.
- [x] Expose bounded raw serialized payload extraction for regular Zen exports and Verse Cell exports, with validated absolute serial ranges and a 256 MiB per-export cap; add a CLI command for regular exports. A dedicated CLI command now exposes the Verse Cell export path as well.
- [x] Decode the bounded structural UE unversioned-property header: skip/value fragments, schema property indices, compact zero-mask storage (8/16/32-bit word boundaries) and exact serialized-value start offset; reject truncation, unterminated headers and property-index/fragment budget overruns. Property values remain undecoded until a validated class schema is available.
- [x] Parse bounded binary Unreal usmap versions 0–4: names, enums, class/struct schemas, schema indices, array dimensions and recursive property types; support uncompressed and Zstandard payloads, validate counts/indices and preserve unknown extension identifiers without interpreting their payloads.
- [x] Parse bounded JSON JMAP schema objects (Class, ScriptStruct, Function, Enum), recursive property types and array dimensions; preserve property offsets and construct deterministic schema indices.
- [ ] Reconcile JMAP object names and module-qualified references with binary usmap schema identities; implement validated class-schema lookup for Zen exports.
- [ ] Decode UObject property serialization (tagged and unversioned layouts), including nested structs/arrays/maps, object references and version-dependent terminators; unversioned data requires validated property mappings.
- [ ] Resolve remaining cross-package object identities, legacy ScriptObjects layouts and UObject property serialization.
