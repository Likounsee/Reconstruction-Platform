# Reconstruction Platform

**Reconstruction Platform** est un projet open source en Rust dont l'objectif est d'analyser localement des jeux PC et de préparer leur reconstruction technique vers un moteur moderne, sans publier les exécutables, les assets ou les données propriétaires des jeux.

Le projet est encore en développement. Il possède déjà des outils d'inspection et d'extraction partielle de formats, ainsi qu'un premier pipeline d'analyse de décompilation Ghidra. Il ne sait pas encore reconstruire automatiquement un jeu complet ni produire une version jouable équivalente.

- **Code :** Rust, workspace Cargo.
- **Traitement :** local, sur la machine de l'utilisateur.
- **Cible initiale d'étude :** GTA IV, puis d'autres jeux et moteurs.
- **Documentation technique et commandes disponibles :** [reconstruction-platform/README.md](reconstruction-platform/README.md).

## Vision du projet

L'objectif à long terme est de construire un moteur générique capable de :

1. **Découvrir et inventorier** les fichiers, exécutables, formats et ressources d'un jeu.
2. **Analyser le programme** : fonctions, appels, données, dépendances et comportements observés pendant l'exécution.
3. **Comprendre les ressources** et relier autant que possible les assets, scènes, scripts et fonctions qui les utilisent.
4. **Reconstituer les systèmes du jeu** dans une architecture moderne, avec du code Rust testable plutôt qu'une simple traduction mécanique du pseudocode.
5. **Compiler pour plusieurs architectures**, en commençant par x86-64 et ARM64 selon les plateformes prises en charge.
6. **Corriger les défauts historiques** lorsque le comportement attendu peut être établi et testé.
7. **Préparer plusieurs profils graphiques** : rendu classique fidèle, rendu amélioré et profil normal. Le rendu devra être indépendant du rythme de simulation/physique.
8. **Optimiser les ressources** : textures, mipmaps, niveaux de détail, mémoire et budget GPU, avec des traitements contrôlés.

Le moteur doit rester générique : GTA IV est un premier cas d'étude, pas la limite du projet.

## État actuel

### Déjà présent dans le dépôt

- Workspace Rust et CLI.
- Inventaire local de fichiers, empreintes et détection de moteurs/formats.
- Premiers lecteurs et extracteurs partiels pour des formats Godot, Unity et Unreal.
- Analyse de structures Unity : objets, références, scènes, meshes, matériaux et certaines ressources.
- Pont Ghidra pour lancer une décompilation headless et exporter les fonctions en JSON.
- Module `reconstruction-ghidra-analysis` : index des fonctions, graphe d'appels directs inféré depuis le pseudocode, regroupement lexical par sous-systèmes et indicateurs de qualité.
- Tests automatisés et workflow GitHub Actions.

### En cours / à construire

- Graphe d'appels plus complet : appels indirects, pointeurs de fonction, références croisées et résolution des symboles.
- Analyse des données globales, structures, classes et systèmes d'événements.
- Instrumentation dynamique et collecte de traces d'exécution, avec accord et environnement de test adaptés.
- Corrélation entre fonctions, fichiers, assets et comportements observés.
- Représentation intermédiaire indépendante du décompilateur.
- Reconstruction sémantique et génération de Rust vérifiable.
- Tests de conformité entre le jeu de référence et les systèmes reconstruits.
- Runtime cible, rendu, physique, audio, scripts et intégration dans le jeu.
- Profils graphiques classique/amélioré et gestion intelligente des budgets mémoire/GPU.

**Important :** une fonction marquée « completed » par Ghidra n'est pas nécessairement correcte. Un graphe d'appels extrait du pseudocode ne voit pas tous les appels indirects. Les catégories de sous-systèmes sont des indices, pas des certitudes. Le module d'analyse actuel prépare et priorise le travail ; il ne convertit pas encore les fonctions en code Rust.

## Analyse locale d'un export Ghidra

Après avoir exporté un exécutable avec Ghidra sur ton PC, lance l'analyse depuis le dossier `reconstruction-platform` :

```powershell
cargo run -p reconstruction-cli -- analyze-ghidra-export --path "./analysis/gtaiv-decompilation-fixed.json"
```

La commande produit un rapport JSON sur les fonctions, les appels directs détectés, les sous-systèmes candidats et les éléments nécessitant une vérification.

Pour décompiler avec Ghidra (qui doit être installé localement) :

```powershell
cargo run -p reconstruction-cli -- decompile-ghidra --path "./GTAIV.exe" --ghidra "C:/ghidra/support/analyzeHeadless.bat" --project-dir "./ghidra-project" --output "./analysis/gtaiv-decompiled.json"
```

Les autres commandes sont documentées dans [le README technique](reconstruction-platform/README.md).

## Garder le projet léger

Une contrainte importante du projet est de pouvoir avancer avec le moins de matériel et de dépendances possible.

- Le cœur d'analyse doit fonctionner **sur CPU** ; un GPU n'est pas requis pour les commandes d'inventaire, d'inspection et d'analyse statique.
- Ghidra est un outil externe facultatif, nécessaire uniquement aux workflows qui s'appuient sur sa décompilation.
- Les analyses doivent être bornées : tailles maximales, limites de parcours, validation des offsets et refus explicite des formats non pris en charge.
- Les gros traitements doivent progressivement adopter le streaming, le traitement par lots, la mise en cache et la reprise après interruption.
- Les fonctions coûteuses (instrumentation dynamique, génération lourde d'assets, rendu amélioré) devront rester optionnelles.
- L'accélération GPU sera un complément pour les tâches qui en tirent réellement parti, pas une condition pour utiliser la plateforme.

Les besoins matériels minimaux exacts ne sont pas encore certifiés. Ils devront être mesurés avec des jeux de test représentatifs avant d'annoncer une configuration minimale. L'analyse Ghidra d'un gros exécutable peut demander nettement plus de mémoire et de temps que les commandes ordinaires.

## Confidentialité et données de jeu

- Les exécutables, exports Ghidra, assets et données de jeu doivent rester dans les répertoires locaux de l'utilisateur.
- Ne pas committer de jeux, exécutables, assets extraits, dumps mémoire ou pseudocodes propriétaires.
- Les rapports de test publiables doivent être expurgés des données propriétaires.
- Le dépôt doit contenir le code, les tests, les formats de rapports et la documentation, pas les fichiers commerciaux analysés.
- Les opérations doivent respecter les droits applicables, les licences et les conditions des logiciels concernés. L'analyse privée ne donne pas automatiquement le droit de redistribuer un jeu ou un dérivé.

Le projet vise d'abord le développement et les essais privés. Toute transmission de matériel propriétaire ou exploitation publique/commerciale devra être encadrée par les autorisations et accords nécessaires avec les ayants droit.

## Construire et tester

Prérequis : Rust et Cargo (version minimale déclarée dans le workspace : Rust 1.85).

Depuis `reconstruction-platform/` :

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo build -p reconstruction-cli
```

Sous Windows, les mêmes commandes fonctionnent dans PowerShell si la toolchain Rust est installée.

## Principes de développement

- Rust sûr par défaut ; le workspace interdit le code `unsafe`.
- Résultats déterministes lorsque possible.
- Pas de supposition silencieuse : les formats et cas non pris en charge doivent être signalés.
- Chaque nouveau décodeur ou transformateur doit avoir des tests sur les entrées valides, tronquées, malformées et surdimensionnées.
- Préserver les données sources ; écrire les sorties dans des répertoires dédiés.
- Ne jamais confondre pseudocode, hypothèse de reconstruction et comportement vérifié.

## Feuille de route proposée

1. **Fiabiliser l'analyse statique** : tests, qualité des pseudocodes, symboles, appels directs et indirects.
2. **Construire un modèle de programme** : fonctions, types, données globales, dépendances et graphe unifié.
3. **Ajouter l'observation dynamique** : traces contrôlées, appels réels et accès aux ressources.
4. **Relier code et ressources** : scènes, textures, meshes, audio, scripts et fichiers.
5. **Définir une représentation intermédiaire** et commencer la reconstruction Rust de petits systèmes isolés.
6. **Valider par tests différentiels** avant d'élargir à des sous-systèmes complets.
7. **Développer le runtime cible** : simulation, rendu indépendant, audio, ressources et profils graphiques.
8. **Étendre progressivement** à d'autres jeux, moteurs et architectures.

La priorité est la fiabilité et la consommation maîtrisée, pas la quantité de code générée. Une petite partie reconstruite et vérifiée vaut mieux qu'un jeu entier traduit automatiquement mais incorrect.
