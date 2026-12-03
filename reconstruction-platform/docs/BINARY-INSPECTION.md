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

## Sécurité et limites

- Taille maximale d'entrée : 512 Mio.
- Sorties bornées à 4 096 sections et 8 192 symboles.
- Aucune exécution, injection, chargement de bibliothèque ou modification du fichier source.
- Une signature textuelle ou une bibliothèque importée est une preuve heuristique, pas une preuve d'utilisation effective.
- Les imports et exports sont limités à 8 192 entrées chacun.
- Les dépendances chargées dynamiquement, binaires dépouillés de symboles et chaînes obfusquées peuvent ne pas être détectés.
- Cette étape ne réalise pas encore le désassemblage, l'analyse de flot de contrôle ni l'identification exacte des versions de moteurs.

La crate utilise le parseur Rust `object`, qui fournit une API unifiée de lecture des formats PE/COFF, ELF et Mach-O. Les décodeurs spécialisés et la détection multi-fichiers viendront ensuite.
