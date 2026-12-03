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

Les extracteurs, pipeline d'assets, déduction comportementale, IA locale, runtimes et intégrations moteur restent à développer. Voir docs/ROADMAP.md.

Depuis ce dossier : cargo test --workspace.
