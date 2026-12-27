# Ribambelle

Outil d'enquête sur un compte Microsoft 365 compromis. Il collecte les journaux d'un compte en lecture seule, les relie par l'identifiant de session, laisse l'analyste juger, puis en déduit ce que l'attaquant a fait.

## Ce que fait l'outil

- **Collecte** : connexions et audit Entra, audit unifié (Purview), règles, transferts et réglages de la boîte Exchange.
- **Sessions** : regroupement des connexions, étiquettes (code d'appareil, voyage impossible, rafale d'échecs…), verdict de l'analyste.
- **Attribution** : chaque action est rattachée à l'attaquant ou à l'employé, avec la raison, ou laissée à « on ne sait pas ».
- **Analyse** : point d'entrée, changements du compte, applications autorisées, données sorties, personnes touchées, synthèse.
- **Valeur de preuve** : l'outil dit quand un journal était coupé, expiré ou pas lu, au lieu d'afficher « rien trouvé ».
- **Partage** : exports Excel, CSV et PDF, copie pseudonymisée pour une IA.

## Installation

Windows, Python 3.13 et Windows PowerShell 5.1.

```powershell
.\setup.ps1
.\start.ps1
```

`start.ps1` ouvre l'outil dans le navigateur, sur `127.0.0.1` seulement.

Le module PowerShell `ExchangeOnlineManagement` est nécessaire pour lire la boîte aux lettres.

## Avertissement

À n'utiliser que sur un tenant dont le propriétaire a donné son accord. L'outil ne demande que des droits de lecture ; il laisse chez le client un consentement et des recherches d'audit, visibles des administrateurs.
