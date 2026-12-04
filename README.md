# CUBIC DEFENDER

Antivirus open source pour Windows, écrit en Rust. Licence Apache 2.0.

> **État : MVP en cours.** Scanner en ligne de commande basé sur
> [YARA-X](https://virustotal.github.io/yara-x/) + service Windows de protection en
> temps réel (analyse des nouveaux fichiers, sans pilote noyau pour l'instant).
> Les exécutables ne sont pas signés : testez-les dans une machine virtuelle.

## Installation

Téléchargez `CubicDefender-Setup-x.y.z.exe` depuis la page des releases et lancez-le.
Il installe le logiciel dans `Program Files`, ajoute un raccourci au menu Démarrer
et active la protection en temps réel. La désinstallation (Paramètres > Applications)
retire aussi le service.

## Règles de détection et mises à jour

- Règles de base intégrées : EICAR + 1 240 règles
  [ReversingLabs](https://github.com/reversinglabs/reversinglabs-yara-rules) (licence MIT).
- Le service cherche de nouvelles règles toutes les 6 heures. Les paquets sont
  **signés (Ed25519)** : un paquet modifié ou non signé est refusé.
- Mise à jour manuelle : `cubic-defender update` (administrateur) ou le lien
  « Mettre à jour » dans l'interface. `cubic-defender info` affiche la version des règles.

## Utilisation

```
cubic-defender scan C:\Users\moi\Downloads          analyse un dossier
cubic-defender scan --quarantine C:\chemin          analyse + mise en quarantaine
cubic-defender scan --rules C:\mes-regles C:\chemin  ajoute vos règles .yar
cubic-defender scan --json C:\chemin                 sortie JSON
cubic-defender quarantine list                       liste la quarantaine
cubic-defender quarantine restore <id>               restaure un fichier
cubic-defender quarantine delete <id>                supprime définitivement
```

Codes de sortie : `0` rien trouvé, `1` menace détectée, `2` erreur.

La quarantaine est dans `%ProgramData%\CubicDefender\Quarantine`
(il faut lancer la console en administrateur, ou passer `--quarantine-dir`).

## Interface graphique

Lancez `cubic-defender-ui.exe` (les trois `.exe` doivent rester dans le même dossier).
Elle permet d'activer ou désactiver la protection, de lancer une analyse rapide ou
d'un dossier, de gérer la quarantaine et de consulter le journal. Les actions
sensibles (service, restauration) demandent l'autorisation administrateur.
L'interface utilise WebView2, déjà présent sur Windows 10 et 11.

## Anti-rançongiciel (analyse comportementale)

Le service repère un programme qui se comporte comme un rançongiciel, même
inconnu des règles : beaucoup de fichiers modifiés en peu de temps, contenu
devenu chiffré, renommages en `.locked` & co, notes de rançon, et **fichiers-pièges**
cachés (`!cubic-canary.docx`, `~cubic-canary.pdf`) dans les dossiers surveillés.
Le processus responsable est identifié grâce à ETW (journal d'événements du
noyau Windows), arrêté, et son exécutable est mis en quarantaine. Les processus
de Windows et l'Explorateur ne sont jamais arrêtés (alerte seulement).

Réglages dans `config.json` : `behavior`, `canaries`, `kill_ransomware` (tous `true`
par défaut). Un faux rançongiciel inoffensif (`crates/cubic-testtools`, jamais livré)
sert à tester cette protection dans la CI.

## Protection en temps réel (service)

Dans une console **administrateur** :

```
cubic-defender-service install      installe le service (démarrage automatique)
cubic-defender-service start        active la protection
cubic-defender-service status       état du service
cubic-defender-service stop         arrête la protection
cubic-defender-service uninstall    désinstalle
cubic-defender-service console      même chose, mais dans la fenêtre (pour tester)
```

Par défaut, il surveille Téléchargements, Bureau, Documents et Temp de chaque
utilisateur. Tout nouveau fichier y est analysé et mis en quarantaine s'il est
détecté. Fichiers dans `%ProgramData%\CubicDefender` :

| Fichier | Rôle |
|---|---|
| `config.json` | dossiers surveillés, quarantaine auto, taille max... |
| `events.jsonl` | journal des détections (une ligne JSON par événement) |
| `Quarantine\` | fichiers isolés (gérés avec `cubic-defender quarantine ...`) |

Limite connue : sans pilote noyau, l'analyse a lieu juste *après* l'écriture du
fichier. Le pilote prévu en V1 bloquera le fichier *avant* qu'il puisse s'exécuter.

## Tester avec EICAR

Le fichier [EICAR](https://www.eicar.org/download-anti-malware-testfile/) est un faux
virus inoffensif, reconnu par tous les antivirus. Dans une VM, téléchargez `eicar.com`
(Windows Defender peut le supprimer : désactivez la protection en temps réel de la VM
ou ajoutez une exclusion), puis :

```
cubic-defender scan -v C:\dossier-de-test
```

## Organisation du code

| Dossier | Rôle |
|---|---|
| `crates/cubic-engine` | Moteur : compilation des règles YARA-X, analyse, quarantaine |
| `crates/cubic-engine/rules` | Règles intégrées à l'exécutable |
| `crates/cubic-cli` | Exécutable `cubic-defender.exe` (scanner à la demande) |
| `crates/cubic-monitor` | Surveillance des dossiers en temps réel + configuration |
| `crates/cubic-service` | Exécutable `cubic-defender-service.exe` (service Windows) |
| `crates/cubic-ui` | Exécutable `cubic-defender-ui.exe` (interface Tauri, pages dans `ui/`) |
| `.github/workflows` | Compilation et tests automatiques sous Windows |

## Compiler

```
cargo test
cargo build --release
```

L'exécutable se trouve dans `target/release/cubic-defender.exe`.
