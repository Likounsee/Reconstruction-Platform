# Roadmap Technique

## V1 — Fondations et reconstruction locale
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
- [ ] Snapshot différentiel et détection fiable des changements entre analyses.
- [ ] Éligibilité DRM/anti-cheat explicite et documentée, sans contournement.
- [ ] Extracteurs BSA, BA2, Unreal PAK et VPK.
- [x] Inspection bornée des headers Unity SerializedFile classiques v9-v21 et modernes v22+, avec lecture du préfixe metadata.
- [x] Index des types et des objets SerializedFile Unity v19-v26 ; offsets et tailles des payloads validés, blobs TypeTree ignorés avec limites strictes ; commandes CLI dédiées.
- [ ] Décodage complet des nœuds TypeTree, MonoScript, références externes, SerializeReference, sous-arbres partagés et payloads d'objets.
- [ ] Gestionnaire d'outils avec allowlist, hash/signature et sandbox.
- [ ] Interface GhostEngine 2D et mesure du poids inférieur à 50 Mo.

## V2 — Reconstruction
- [ ] Conversion KTX2/BC7 et glTF 2.0.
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
