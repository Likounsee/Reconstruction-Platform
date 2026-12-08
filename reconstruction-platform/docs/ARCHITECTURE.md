# Architecture technique de référence

Version : 0.1.0  
Statut : base de conception pour la V1  
Langage : Rust Edition 2024  
Plateformes : Windows et Linux

## 1. Objectif et principes

Reconstruction Platform analyse une installation de jeu PC appartenant à l'utilisateur et produit une reconstruction locale jouable, indépendante de l'installation originale après reconstruction. Elle vise progressivement les jeux PC compatibles, quel que soit leur moteur, sans annoncer une compatibilité avant analyse et validation.

Principes non négociables :

- Le jeu original reste intact pendant l'analyse et la reconstruction.
- Les reconstructions sont produites dans un espace temporaire, validées, puis activées atomiquement lorsque le système de fichiers le permet.
- Une reconstruction active reste utilisable si une mise à jour échoue.
- Classic et Enhanced sont deux modes d'une même reconstruction et partagent le gameplay et la progression. Le changement de mode demande un redémarrage.
- Les ressources propriétaires restent sur le PC de l'utilisateur et ne sont pas publiées dans les dépôts de Playbooks.
- Aucun contournement de DRM, d'anti-cheat ou de protection d'accès.
- Les entrées, archives, Footprints, Playbooks et plugins communautaires sont non fiables.
- Une fonctionnalité n'est annoncée comme terminée qu'après tests et validation.
- GhostEngine est un backend possible. La V1 cible son interface native 2D ; le rendu 3D est ultérieur et ne bloque pas la V1.
- L'application native vise moins de 50 Mo. Pas d'Electron, Chromium, WebView2 ou Tauri.

## 2. Vue d'ensemble

Le workspace Rust contient les bibliothèques métier, les adaptateurs et les applications.

Couches :

1. Applications : desktop natif, CLI, services du catalogue.
2. Orchestration : cas d'utilisation, pipeline, scheduler.
3. Domaine : jeux, installations, versions, ressources, analyses, reconstructions, instances, états.
4. Analyse et reconstruction : détection, décodage, modèle intermédiaire, assets, scripts, gameplay, validation.
5. Écosystème : Footprints, Playbooks, profils, moteurs, plugins.
6. Infrastructure : SQLite, cache, artefacts, fichiers, GitHub, sauvegardes.
7. Système : Windows/Linux, cryptographie, diagnostics.

Les crates métier ne dépendent pas de l'interface desktop, de GitHub ou d'un backend graphique concret. Les intégrations passent par des traits et des adaptateurs versionnés.

### Crates Rust actuellement créées

- `reconstruction-domain` : identifiants typés, modèles d'installation, machine à états des tâches et graphe normalisé indépendant des moteurs (provenance, relations et validation structurelle).
- `reconstruction-scanner` : découverte best-effort Steam/Epic/GOG, parcours borné et inventaire SHA-256.
- `reconstruction-binary-inspection` : inspection statique bornée PE/ELF/Mach-O, sections, symboles, imports/exports, métadonnées de build et premières signatures de technologies ; intégré à `analyze`.
- `reconstruction-disassembly` : désassemblage statique borné x86/x86-64 via iced-x86 et AArch64/ARMv7/Thumb via yaxpeax-arm (ARMv7/Thumb avec parcours récursif borné des branches directes), récupération best-effort des fonctions depuis les symboles statiques/dynamiques et le point d'entrée, bornes de fonctions, références directes vers les fonctions connues, graphes de flot de contrôle, parcours récursif des chemins directs et découverte des cibles d'appels directs sans symboles. Les appels/branchements indirects sont inventoriés ; les slots mémoire RIP-relative sont corrélés aux relocations et symboles lorsqu'une correspondance unique existe, les slots IAT et Delay-IAT PE32/PE32+ sont associés aux DLL et symboles importés via les tables standard et différées, et les plages de fonctions PE x64 `.pdata`, ELF/Mach-O `.eh_frame` ainsi que les entrées Mach-O `LC_FUNCTION_STARTS` sont récupérées. Les DIE DWARF nommés (`DW_TAG_subprogram` et `DW_TAG_inlined_subroutine`) fournissent aussi des plages et noms lorsque les sections de débogage sont disponibles, dans des budgets bornés. Les compagnons split-DWARF `.dwo`/`.dwp` peuvent enrichir les noms/plages de fonctions après rapprochement strict des DWO IDs avec les unités squelette ; les line tables split, les objets supplementary et les références cross-unit restent à intégrer. Les tables de saut x86/x64 indexées peuvent fournir des entrées absolues ou relatives bornées après validation de leurs destinations dans des sections exécutables ; les cibles retenues deviennent des arêtes `jump_table` du CFG et des entrées supplémentaires du parcours récursif, sous budget d'instructions. Les bornes exactes et la découverte des tables imbriquées restent à faire. Les adresses de fonctions importées à l'exécution ne sont pas devinées. Aucune exécution du binaire.
- `reconstruction-analysis` : classement heuristique multi-fichiers des familles de moteurs, fingerprints séparés de composants (Mono/IL2CPP, IoStore/PAK, GDScript/GDExtension, VPK, etc.), preuves par chemin et enrichissement des versions depuis les métadonnées validées ; aucune compatibilité ni présence active d'un composant n'est déduite du seul classement.
- `reconstruction-formats` : inspection bornée UnityFS/Godot PCK et extraction en staging des PCK v2-v4 non chiffrés avec vérification MD5, ainsi que des nœuds UnityFS non chiffrés utilisant des blocs bruts/LZMA/LZ4/LZ4HC.
- `reconstruction-footprints` : Footprints et format binaire des Playbooks.
- `reconstruction-save-crypto` : format GhostSave existant.
- `reconstruction-cli` : commandes de validation, découverte, inventaire et analyse.

La découverte automatique reste best-effort : les dossiers autonomes et bibliothèques personnalisées sont pris en charge par sélection manuelle. Le scanner ne suit pas les liens symboliques, calcule les empreintes en flux et impose des limites de profondeur et de nombre de fichiers. Le crate formats lit les métadonnées UnityFS (formats 6 à 8) et Godot PCK (formats 0 à 4). Il parse les index non chiffrés des PCK v2 à v4 avec limites de taille, de nombre d’entrées et de longueur des chemins, puis valide les plages de données. Les PCK chiffrés ne sont pas déchiffrés. L’extraction Godot refuse les chemins dangereux, les entrées chiffrées/sparse et vérifie le MD5 des fichiers. UnityFS décompresse les blocs bruts/LZMA/LZ4/LZ4HC, reconstruit les nœuds même lorsqu’ils traversent plusieurs blocs et extrait dans un dossier de staging neuf ; LZHAM, les archives protégées et les indicateurs ambigus restent refusés. Le drapeau 0x200 est interprété selon la version du moteur afin de distinguer le padding historique des protections plus récentes. Les deux extracteurs appliquent des limites de taille et suppriment leur staging en cas d’échec. L’analyseur peut extraire une version exacte depuis ces en-têtes ou les PCK Godot, et laisse la version indéterminée si plusieurs versions se contredisent.

## 3. Modèle de domaine

Entités principales :

- Game : identité stable d'un jeu.
- GameInstallation : emplacement d'une installation originale détectée ou ajoutée manuellement.
- GameVersion : version/édition identifiée.
- GameFile : fichier inventorié avec taille, chemin relatif, empreinte et classification.
- GameAnalysis : résultats, preuves, incertitudes et dépendances découvertes.
- EngineDescriptor / EngineComponent : moteur et capacités de ses composants.
- EngineProfile : combinaison validée de backends et composants.
- SourceFootprint : connaissances d'un moteur/format source et de ses versions.
- TargetFootprint : capacités et contraintes du runtime cible.
- Playbook : procédure déclarative, versionnée et testable.
- Reconstruction : résultat technique d'une reconstruction.
- ReconstructionInstance : installation concrète sur une machine.
- BuildJob / BuildStep : tâche, état, dépendances et checkpoints.
- Artifact : sortie immuable identifiée par empreinte et provenance.
- TestReport : preuves de validation et limitations.
- Save / SyncJob : sauvegarde chiffrée et synchronisation.
- Plugin : extension déclarative avec permissions minimales.

Les identifiants sont opaques et stables. Les chemins locaux ne servent jamais d'identifiants permanents. Les versions des schémas sont explicites.

## 4. Pipeline de reconstruction

1. Discovery : détecter Steam, Epic, GOG et installations autonomes ; permettre l'ajout manuel.
2. Snapshot : inventorier les fichiers, calculer SHA-256 et détecter les changements.
3. Eligibility : écarter les titres nécessitant un contournement de DRM/anti-cheat ou incompatibles avec les règles du projet.
4. Analysis : identifier moteurs, versions, formats, ressources, scripts, scènes, dépendances et systèmes.
5. Decode : décoder les formats accessibles légalement avec limites de ressources.
6. Normalize : convertir les données comprises en Normalized Game Model indépendant du moteur.
7. Reconstruct : produire ressources, comportements et gameplay avec le profil sélectionné.
8. Validate : tests d'intégrité, fonctionnalités, comportement, visuel/audio et stabilité.
9. Stage : préparer le résultat dans un répertoire distinct.
10. Activate : bascule validée, en préservant l'installation active précédente et le rollback.

Chaque étape est idempotente lorsque possible et enregistre ses entrées, versions d'outils, paramètres, sorties, erreurs et checkpoints. Une sortie de processus positive ne suffit pas à valider une étape.

## 5. Analyse et modèle intermédiaire

Le Game Analyzer identifie les formats à partir de signatures, structures, métadonnées et relations, pas uniquement des extensions. Toute découverte porte une provenance et un niveau de confiance. Les inconnues sont représentées explicitement.

Le Normalized Game Model est le contrat intermédiaire partagé par les adaptateurs de moteurs et de formats. L'analyse d'installation le peuple déjà avec un graphe de fichiers et de répertoires construit depuis l'inventaire : les nœuds conservent type, signature, taille, empreinte SHA-256 et provenance du scanner, et les arêtes `Contains` conservent la structure des dossiers. Ce premier graphe est volontairement descriptif ; il ne prétend pas encore inférer les dépendances sémantiques entre ressources. Il utilise des identifiants opaques, des catégories neutres, des propriétés JSON extensibles et une provenance explicite (format, chemin, identifiant source, décodeur et version). Les détails propres à Unity, Unreal, Godot ou à un format de sauvegarde restent dans les propriétés/provenances de l'adaptateur ; ils ne deviennent pas des dépendances du domaine. Le validateur commun vérifie la version de schéma, l'unicité des identifiants et des arêtes, l'existence des extrémités, l'unicité du parent hiérarchique et l'absence de cycles `ParentOf`. Les cycles de références et de dépendances restent autorisés : ils ne sont pas assimilés à des cycles de hiérarchie. Les données inconnues ne sont pas supprimées ni interprétées arbitrairement.

Le modèle expose actuellement les catégories et relations de base suivantes ; leur sémantique métier détaillée continuera à être enrichie par des lots testés :

- World, Scene, Entity, Component.
- Transform, Mesh, Material, Texture, Shader.
- Skeleton, Animation, AudioEvent.
- ScriptBehavior, StateMachine, GameEvent.
- PhysicsBody, GameplaySystem, UIElement.
- Localization, SaveSchema, Dependency.

Le modèle conserve les données source utiles, les relations, les métadonnées et les limites connues. Il ne fabrique pas les données absentes.

## 6. Asset, scripts et gameplay

Asset Pipeline : textures, matériaux, maillages, squelettes, animations, scènes, audio, polices, shaders et UI. Les convertisseurs déclarent formats supportés, limites, versions et déterminisme. Cache adressé par contenu et paramètres complets.

Script Reconstruction : analyse statique, représentation comportementale, génération Rust quand cela est fiable, sinon réimplémentation ou adaptation runtime. Les comportements sont validés par scénarios et traces. Une traduction syntaxique seule n'est pas considérée comme une reconstruction.

Gameplay Runtime : monde, entités, physique, personnages, combat, inventaire, quêtes, dialogues, IA, événements, UI, audio, sauvegardes et localisation. Les systèmes déclarent leurs capacités et dépendances et ne dépendent pas directement du rendu.

Fidélité par élément : identique, équivalent fonctionnel, approximatif, non reproduit ou inconnu. Les bugs qui constituent une mécanique peuvent être préservés ; les autres peuvent être corrigés sans altérer intentionnellement le gameplay.

## 7. Backends et profils

Un EngineBackend déclare son identifiant, sa version, ses capacités et ses contraintes. Il reçoit le modèle normalisé et produit des artefacts. Un profil est déclaratif, versionné et vérifié avant toute reconstruction.

Les capacités obligatoires manquantes bloquent le démarrage. Les capacités facultatives peuvent être fournies par un composant compatible. Les moteurs externes peuvent compléter GhostEngine. Le changement de backend après reconstruction implique une migration/reconstruction contrôlée, pas un simple changement de configuration.

Classic et Enhanced partagent le modèle, le gameplay, la progression et les sauvegardes. Seules les couches de présentation et ressources explicitement autorisées diffèrent. Enhanced ne modifie pas automatiquement la physique ou les règles du jeu.

## 8. Footprints et Playbooks

Footprints décrivent moteurs, versions, formats, systèmes, comportements observés, contraintes et preuves. Ils sont versionnés par version de moteur et mis à jour avec provenance.

Playbooks décrivent des opérations déclaratives, entrées/sorties, paramètres, outils, dépendances, limites, tests, compatibilité, historique et provenance. Ils ne contiennent pas d'assets propriétaires, de code protégé ou de secrets.

Statuts : Incompatible, Experimental, Functional, Certified. Les statuts Official/Community sont distincts du niveau de fonctionnalité. La certification officielle exige une revue humaine. Les Playbooks communautaires restent des alternatives clairement identifiées ; aucun remplacement silencieux d'un Playbook officiel.

## 9. Plugins et confiance

Les plugins déclarent version API, capacités, permissions, formats, limites et empreintes. L'exécution est isolée ; WASM avec hôtes limités est la cible initiale à évaluer. Aucun plugin communautaire ne s'exécute avec les privilèges du cœur. Le chargement, l'accès fichiers, réseau, processus, CPU et mémoire sont contrôlés.

Les archives, Footprints, Playbooks, outils et artefacts sont non fiables jusqu'à validation. Les parsers imposent limites de taille, profondeur, allocations et temps. Les workflows de contributions ne reçoivent aucun secret d'écriture. La validation automatique ne remplace jamais l'approbation humaine.

## 10. Stockage local

SQLite contient métadonnées, index, états, relations, historique et checkpoints ; les gros fichiers sont stockés à part. Transactions et migrations versionnées. Les fichiers sont adressés par empreinte et manifestes de provenance.

Arborescence logique :

- config/ : paramètres et profils.
- database/ : base locale.
- cache/tools, downloads, temporary, artifacts.
- knowledge/footprints et playbooks.
- games/{game}/reconstructions/{reconstruction}/common, classic, enhanced.
- games/{game}/instances/{instance}.
- games/{game}/saves.
- plugins/, logs/, reports/.

Le cache est adressé par contenu et inclut hash d'entrée, version d'outil, paramètres et format de sortie. Nettoyage sûr : aucun artefact référencé ou utilisé ne peut être supprimé.

## 11. Sauvegardes et cryptographie

Les sauvegardes sont toujours conservées localement et chiffrées avant écriture persistante ou synchronisation. GhostSave v1 existant (ChaCha20-Poly1305) reste lisible ; toute évolution de format utilise une nouvelle version et une migration testée.

Direction cible : clé commune à une reconstruction, clé par instance et clé aléatoire par sauvegarde, avec enveloppe de clé et AEAD. Les instances d'une même reconstruction doivent pouvoir lire les mêmes sauvegardes. La clé commune distribuée aux clients peut être extraite : ce mécanisme protège les données au repos, pas contre un utilisateur déterminé ni contre la triche. Aucun secret codé en dur. Nonces uniques, contexte authentifié, limites de décompression, rotation/versionnement et gestionnaire sécurisé de clés OS.

Synchronisation GitHub automatique ou manuelle. Si le service est indisponible, les sauvegardes locales continuent. En conflit, conserver les deux versions et demander à l'utilisateur. Pas d'écrasement silencieux. Le stockage utilise des objets chiffrés versionnés et une rétention bornée, pas un historique Git illimité.

## 12. Identité, catalogue et GitHub

GitHub est le fournisseur d'identité initial. Le scope de connexion est distinct de l'autorisation de sauvegarde. Aucun accès général aux dépôts n'est demandé pour l'identité seule. Jetons stockés via le coffre-fort OS.

Dépôts officiels : Footprints, Playbooks certifiés, outils et références. Dépôt communautaire : contributions et analyses. Catalogue public : recherche par jeu/version/moteur/compatibilité/statut/historique. Les utilisateurs analysent localement et soumettent avec consentement. Les assets et binaires propriétaires ne sont pas distribués.

L'API catalogue est versionnée. Les profils GitHub publics sont facultatifs. Pas de commentaires, notes ou abonnements requis pour la V1.

## 13. Exécution locale et cloud

Une reconstruction principale à la fois sur le PC. Les tâches cloud indépendantes peuvent s'exécuter en parallèle si le PC est disponible. Le scheduler gère dépendances, priorités, ressources, checkpoints et reprises.

GitHub Actions est un worker éphémère limité, non une capacité de calcul illimitée. Vérifier quotas, coûts, durée, taille des artefacts et disponibilité. Ne pas envoyer automatiquement les fichiers originaux du jeu. Transferts minimaux, chiffrés lorsque nécessaires et autorisés. Nettoyage garanti même après échec.

Profils : performance maximale, équilibré, personnalisé CPU/RAM/GPU. Reprise après interruption à partir d'artefacts vérifiés.

## 14. Validation et activation

Niveaux : intégrité technique, fonctionnalité, jouabilité, fidélité, validation approfondie. Les rapports indiquent les éléments testés, les résultats, la configuration, les preuves et les limitations.

Activation uniquement après validation configurée. Le résultat est d'abord préparé en staging. L'activation utilise une opération sûre pour le système de fichiers, avec journal de récupération et rollback. Une panne ne doit pas rendre l'installation active inutilisable.

## 15. Diagnostics et télémétrie

Les logs structurés contiennent task_id, étape, code stable, gravité, versions, durée et références d'artefacts. Aucun secret, jeton, clé ou donnée personnelle inutile. Les rapports communautaires sont strictement opt-in, prévisualisés et minimisés. Aucun envoi automatique après crash.

## 16. Tests et qualité

- Unitaires pour chaque crate.
- Intégration entre crates et contrats.
- Fixtures légales et documentées pour les formats.
- Fuzzing des parseurs et conteneurs.
- Tests de limites mémoire, taille, compression et chemins.
- Tests Windows et Linux.
- Tests de reprise, rollback et interruption.
- Tests différentiels de comportements.
- Benchmarks avec mesures reproductibles.
- CI format, clippy, tests, builds cibles et vérification de dépendances.

Aucun statut Certified sans revue humaine et rapport de validation.

## 17. Découpage de développement

V1 fondations : domaine, scanner, inventaire SHA-256, détection de moteurs/formats, Footprints/Playbooks, gestionnaire d'outils, extracteurs légaux, modèle normalisé, pipeline d'assets, CLI, interface native 2D, staging et tests.

V2 reconstruction : scripts, gameplay, backends, profils, fidélité Classic/Enhanced, validations avancées.

V3 écosystème : synchronisation cloud, catalogue, dépôts officiels/communautaires, plugins, certification et optimisation multi-configuration.

Les décisions encore ouvertes (format définitif du modèle normalisé, stratégie de conversion des sauvegardes entre versions, fournisseur de runtime et limites exactes cloud) restent derrière des interfaces versionnées et ne bloquent pas les fondations.


### Cross-format function-boundary evidence

The disassembler combines symbol tables with PE x64 `.pdata`, ELF/Mach-O `.eh_frame` FDE ranges and Mach-O `LC_FUNCTION_STARTS` entry addresses. These sources produce bounded candidates, not guaranteed source-level functions. ARMv7 A32 and Thumb use recursive control-flow traversal with aligned-PC Thumb BLX-immediate interworking. A bounded same-basic-block resolver handles BX/BLX register targets and PC writes backed by MOV/MOVW/MOVT, ADD/SUB or PC-relative literal LDR values; unproven targets remain explicit limitations. GNU `.zdebug_*` DWARF sections are loaded with bounded Zlib/Zstandard decompression; GNU Zlib `.zdebug_line` and ELF `SHF_COMPRESSED` Zlib/Zstandard layouts are covered by end-to-end synthetic ELF fixtures. External `.dwo`/`.dwp` pairing and cross-unit name references remain future work. Mach-O compact-unwind regular and compressed pages provide additional bounded function-entry candidates; their register-save encodings, personalities and LSDA are not yet interpreted. Mach-O FAT/FAT64 slices are range/alignment/overlap checked and each supported architecture is analyzed into a nested slice report with a divided instruction budget. Mach-O `LC_MAIN` file offsets are translated to VM addresses before control-flow analysis. DWARF `.debug_line` source mappings are exposed in disassembly reports and tested against a synthetic ELF executable containing real DWARF v4 sections. Source-line extraction is independent of the function-candidate limit.
