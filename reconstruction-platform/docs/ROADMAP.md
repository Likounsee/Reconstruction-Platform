# Roadmap Technique

## V1 — Fondations et reconstruction locale
- [x] Workspace Rust Edition 2024 et toolchain verrouillée.
- [x] Modèles Source/Target Footprint versionnés.
- [x] Playbook Bincode 2 + Zstandard avec intégrité BLAKE3 et limites.
- [x] Format GhostSave v1 et chiffrement authentifié.
- [x] Jeton de migration à usage unique dans le processus courant.
- [x] CLI de validation et workflows GitHub Actions initiaux.
- [ ] Scanner Steam, Epic, GOG et chemins locaux.
- [ ] Snapshot SHA-256 et mise à jour différentielle.
- [ ] Filtrage DRM/anti-cheat sans contournement.
- [ ] Extracteurs streaming BSA, BA2, PAK, VPK et Unity bundles.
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
