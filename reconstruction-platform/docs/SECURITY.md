# Modèle de Sécurité

Les archives, Footprints et Playbooks sont des entrées non fiables. Les outils téléchargés sont exécutables et doivent être épinglés par version, hash et signature lorsque disponible. Les workflows de PR ne doivent pas exécuter de code non fiable avec des secrets ou un jeton d'écriture.

Aucun contournement de DRM, chiffrement d'accès ou anti-cheat. Les jeux inéligibles sont ignorés. Les assets commerciaux ne quittent jamais le PC du joueur. Un Playbook partagé contient des descriptions et transformations, pas des données extraites, clés propriétaires ou scripts protégés.

ChaCha20-Poly1305 authentifie le payload. Le champ BLAKE3 de GhostSave est un MAC BLAKE3 keyed, pas HMAC-BLAKE3. L'AEAD authentifie déjà le payload et les données associées ; le MAC additionnel est redondant. La clé vient d'un gestionnaire externe et n'est jamais codée en dur. Une clé embarquée/obfusquée peut être extraite : le format ne constitue pas un anti-triche inviolable. Un jeu compétitif exige une autorité serveur.

Les identifiants de profil/personnage servent de contexte de dérivation. La progression ne participe pas à la dérivation puisqu'elle est dans le payload chiffré. Le jeton de migration est consommable une fois dans le processus courant ; une garantie après redémarrage exige un registre durable atomique et protégé.
