# Inspection binaire universelle

La crate `reconstruction-binary-inspection` inspecte statiquement les exécutables PE, ELF et Mach-O. Elle ne charge jamais le programme dans le système d'exploitation et ne l'exécute pas.

## Commande

Depuis le workspace `reconstruction-platform` :

```sh
cargo run -p reconstruction-binary-inspection -- path/to/game.exe
```

La commande produit un rapport JSON contenant :
- le format reconnu, l'architecture CPU, la largeur et l'endianness ;
- les sections et symboles disponibles dans les tables analysables ;
- les premières signatures de moteurs, runtimes, APIs graphiques, audio et physique ;
- les offsets des marqueurs trouvés et les limites de l'analyse.

## Sécurité et limites

- Taille maximale d'entrée : 512 Mio.
- Sorties bornées à 4 096 sections et 8 192 symboles.
- Aucune exécution, injection, chargement de bibliothèque ou modification du fichier source.
- Une signature textuelle est une preuve heuristique, pas une preuve d'utilisation effective.
- Les dépendances chargées dynamiquement, binaires dépouillés de symboles et chaînes obfusquées peuvent ne pas être détectés.
- Cette étape ne réalise pas encore le désassemblage, l'analyse de flot de contrôle ni l'identification exacte des versions de moteurs.

La crate utilise le parseur Rust `object`, qui fournit une API unifiée de lecture des formats PE/COFF, ELF et Mach-O. Les décodeurs spécialisés et la détection multi-fichiers viendront ensuite.
