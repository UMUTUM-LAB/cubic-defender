---
title: "Nguba — Guide d'installation"
subtitle: "Version 0.17.0"
author: "METSIEM Éric Gabriel"
lang: fr
---

# Configuration requise

| Élément | Minimum |
|---|---|
| Système | Windows 10 version 2004 (mai 2020) ou plus récent, Windows 11 ; 64 bits (x64) |
| Processeur, mémoire | 2 cœurs, 4 Go de mémoire |
| Disque | 200 Mo pour le logiciel + la taille du coffre de documents (5 Go par défaut, réglable) |
| Composants Windows | WebView2 (présent d'office sur Windows 10 récent et Windows 11) ; `pktmon` pour la capture (Windows 10 2004+) |
| Droits | Un compte administrateur, ou le mot de passe d'un administrateur, pour activer la protection |
| Réseau | Accès HTTPS à `raw.githubusercontent.com` pour les mises à jour (facultatif) |

Pendant la phase de développement, testez d'abord sur une machine virtuelle ou un ordinateur de test, et gardez Windows Defender actif.

# Version portable (recommandée actuellement)

1. Téléchargez `Nguba-0.17.0-portable.zip` et, si possible, vérifiez son empreinte : dans PowerShell, `Get-FileHash .\Nguba-0.17.0-portable.zip` doit donner la valeur publiée dans le fichier `.sha256` livré à côté.
2. Décompressez l'archive dans un dossier durable, par exemple `C:\Nguba`.
3. Lancez `nguba-ui.exe`. Si SmartScreen affiche « Windows a protégé votre ordinateur » : **Informations complémentaires**, puis **Exécuter quand même** (les programmes ne sont pas encore signés).
4. Suivez l'assistant : il active la protection (fenêtre UAC), déclare le réseau local et règle les notifications.

Contenu du dossier :

| Fichier | Rôle |
|---|---|
| `nguba-ui.exe` | Interface |
| `nguba.exe` | Ligne de commande et actions administrateur |
| `nguba-service.exe` | Service de protection (copié dans `C:\Program Files\NGUBA` à l'activation) |
| `WebView2Loader.dll` | Chargement de WebView2 |
| `LISEZ-MOI-EN-PREMIER.txt`, `README.md` | Notes de version et documentation courte |
| `LICENSE`, `NOTICE`, `licences\` | Licence Apache 2.0 et licences des composants tiers |
| `SHA256SUMS.txt` | Empreintes de chaque fichier |

**Mettre à jour une version portable** : depuis la 0.14, utilisez **Réglages › Mise à jour de l'application**. Sinon, décompressez la nouvelle version dans un nouveau dossier, lancez-la, puis cliquez sur **Désactiver** puis **Activer la protection** sur l'accueil : le service utilisera les nouveaux programmes.

# Installateur

L'installateur `Nguba-Setup-x.y.z.exe` (Inno Setup) installe le logiciel dans `C:\Program Files\NGUBA`, crée un raccourci dans le menu Démarrer, active la protection en temps réel et propose une icône sur le bureau. La désinstallation (Paramètres › Applications) retire aussi le service.

Installation silencieuse (déploiement en entreprise) :

```
Nguba-Setup-x.y.z.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

L'installateur est compilé par l'intégration continue ; il n'est pas produit par la compilation locale actuelle. Sa dernière validation sur Windows date de la 0.11 (installation silencieuse, détection d'EICAR, désinstallation).

# Après l'installation

- Vérifiez sur l'accueil que le bouclier est vert et que **Protection en temps réel** est active.
- Vérifiez la version des règles (carte **Virus reconnus**) ; cliquez sur **Mettre à jour** si besoin.
- Facultatif : téléchargez un fichier de test EICAR (fichier inoffensif reconnu par tous les antivirus) dans Téléchargements ; il doit être mis en quarantaine en quelques secondes.

# Ligne de commande (administrateurs)

```
nguba info                               version du logiciel et des règles
nguba scan --quick                       analyse rapide
nguba scan --full --quarantine           analyse complète avec quarantaine
nguba quarantine list                    contenu de la quarantaine
nguba update                             mise à jour des règles (administrateur)
nguba net scope add-local                ajoute le réseau local au périmètre
nguba net scan 192.168.1.0/24 --profile standard
nguba protect vault-status               état du coffre de documents

nguba-service status                     état du service
nguba-service enable | disable           active / désactive la protection
nguba-service configure --schedule quick --frequency weekly --day 3 --time 12:30 --usb on
```

Codes de sortie de `nguba` : `0` rien trouvé, `1` menace détectée, `2` erreur, `3` action réseau refusée (hors périmètre).

# Désinstallation

- **Installateur** : Paramètres Windows › Applications › Nguba › Désinstaller.
- **Version portable** : sur l'accueil, **Désactiver** (retire le service) ; quittez l'application (clic droit sur l'icône près de l'horloge › Quitter) ; supprimez le dossier du logiciel. Pour effacer aussi les données : supprimez `%ProgramData%\Nguba` (en administrateur ; contient la quarantaine et le coffre) et `%LOCALAPPDATA%\Nguba`. Les règles de pare-feu créées par le logiciel commencent par « NGUBA - » et peuvent être retirées depuis le pare-feu Windows.

# Dépannage

| Problème | Solution |
|---|---|
| « IO error … os error 2 » à l'activation | Le service pointait vers un ancien dossier supprimé : cliquez sur **Activer la protection**, le chemin est réparé automatiquement (depuis 0.9.1) |
| Les mises à jour échouent | Vérifiez l'accès à `raw.githubusercontent.com` (proxy, pare-feu d'entreprise) |
| L'interface ne s'ouvre pas | Vérifiez que WebView2 est installé (« Microsoft Edge WebView2 Runtime » dans Applications) |
| La capture est grisée | `pktmon` absent : Windows 10 2004 ou plus récent requis |
| Un programme légitime est arrêté par la garde anti-exploit | Réglages › Protection avancée : passez l'arrêt automatique sur « off » le temps d'identifier la règle, puis signalez-le |
