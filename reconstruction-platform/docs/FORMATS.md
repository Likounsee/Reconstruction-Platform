# Formats et Contrats

## Playbook
Bincode 2, compression Zstandard, puis enveloppe : magic RPLAYBK1 (8 octets), longueur compressée (u64 little-endian), hash BLAKE3 (32 octets), payload compressé. Le décodeur impose des limites avant allocation/désérialisation.

## GhostSave v1 — en-tête de 68 octets
| Offset | Taille | Signification |
|---|---:|---|
| 0 | 8 | Magic/version GHSTSV01 |
| 8 | 16 | Timestamp Unix millisecondes, u128 little-endian |
| 24 | 12 | Nonce ChaCha20-Poly1305 |
| 36 | 32 | MAC BLAKE3 keyed de l'en-tête 0..36 et du ciphertext |
| 68 | variable | Ciphertext ChaCha20-Poly1305, tag AEAD inclus |

Le magic intègre la version (01) car les huit octets de GHSTSAVE occupent déjà tout le champ. Le MAC BLAKE3 keyed n'est pas HMAC. Le payload est sérialisé, compressé puis chiffré.
