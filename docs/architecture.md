---
title: "Nguba — Architecture technique"
subtitle: "Version 0.17.0 — 10 décembre 2026"
author: "METSIEM Éric Gabriel"
lang: fr
---

# Vue d'ensemble

Nguba (« bouclier » en douala ; nom précédent : CUBIC DEFENDER) est un logiciel de sécurité pour Windows 10 et 11 (x64), écrit en Rust, distribué sous licence Apache 2.0 (modèle « open core »). Il réunit dans une seule application :

- un **antivirus** : moteur YARA-X, protection en temps réel, analyses planifiées et USB, quarantaine, règles signées mises à jour automatiquement ;
- une **protection comportementale** : anti-rançongiciel avec coffre de documents et restauration automatique, garde anti-exploit, score de risque des programmes inconnus ;
- une **analyse réseau sur périmètre autorisé** : découverte, scan de ports et services, vérifications de sécurité notées de A à E, capture de trafic, rapport d'audit ;
- un **renseignement en sources ouvertes** (OSINT) : géolocalisation hors ligne, listes de blocage, CVE ;
- une **intelligence réseau** : apprentissage du comportement normal de chaque programme, anomalies expliquées, riposte simulée puis appliquée ;
- un volet **confidentialité** : trafic par programme, alertes de fuite, programmes au démarrage, caméra et micro, pare-feu.

Les diagrammes UML du dossier `docs/uml/` complètent ce document.

![Composants](uml/composants.png)

# Principes de conception

1. **Pas de pilote noyau avant la V1.** Tout fonctionne en mode utilisateur, avec ETW pour l'observation. Conséquence : la réaction est faite après coup (environ une seconde) et un attaquant administrateur peut contourner la protection. Le pilote minifiltre est prévu en V1.
2. **Un service SYSTEM minimal, une interface sans privilège.** Le service ne lit aucune donnée modifiable par l'utilisateur qui pourrait changer son comportement (pas de cache de règles, programme copié dans `Program Files`). L'interface demande l'élévation UAC pour chaque action sensible, avec des arguments filtrés.
3. **Tout ce qui vient de l'extérieur est signé.** Règles et application sont signées en Ed25519 ; la clé publique est compilée dans le programme.
4. **Traçabilité des actions réseau.** Toute action active (découverte, scan, capture, traceroute) passe par `nguba_net::ops::check` : vérification du périmètre déclaré, puis inscription dans le journal d'audit, refus compris.
5. **Rien n'est envoyé en ligne** en dehors des téléchargements listés dans la politique de confidentialité. Pas de télémétrie.
6. **Ne jamais figer l'interface.** Toute commande qui touche le disque ou le service est asynchrone (`spawn_blocking`), chaque appel JavaScript a un délai maximal de 10 s, le moteur se charge en arrière-plan.
7. **Riposte en deux temps.** Toute action de blocage ou d'isolement est d'abord simulée (effets, commandes exactes, retour arrière) puis appliquée sur confirmation.

# Programmes livrés

| Programme | Rôle | Droits |
|---|---|---|
| `nguba-ui.exe` | Interface Tauri 2 (WebView2, HTML/JS sans framework), icône près de l'horloge, notifications, intelligence réseau (toutes les 5 s) | utilisateur |
| `nguba.exe` | Ligne de commande complète ; exécute aussi les actions administrateur demandées par l'interface | utilisateur ou administrateur |
| `nguba-service.exe` | Service Windows `Nguba` : temps réel, planificateur, USB, ETW, autoprotection, mises à jour des règles, installation des mises à jour de l'application | SYSTEM |

# Bibliothèques (crates)

| Crate | Responsabilité | Fichiers principaux |
|---|---|---|
| `nguba-engine` | Moteur YARA-X (1 241 règles : EICAR + ReversingLabs), analyse parallèle des cibles, quarantaine, paquets de règles signés, score de risque PE | `lib.rs`, `quarantine.rs`, `bundle.rs`, `targets.rs`, `risk.rs` |
| `nguba-monitor` | Surveillance des dossiers (`notify`), configuration `config.json`, coffre de documents et restauration | `lib.rs`, `config.rs`, `vault.rs` |
| `nguba-behavior` | Analyse comportementale anti-rançongiciel (entropie, renommages, fichiers-pièges), règles anti-exploit | `lib.rs`, `exploit.rs` |
| `nguba-update` | Mises à jour des règles et de l'application, outil de publication `nguba-rules-tool` | `lib.rs`, `app.rs` |
| `nguba-net` | Périmètre, audit, découverte, scan TCP/UDP, empreintes, OS probable, capture `pktmon`, analyse pcapng, vérifications A-E, historique, inventaire, traceroute, rapport HTML | 18 modules |
| `nguba-osint` | Géolocalisation DB-IP embarquée, opérateurs (ASN), listes de blocage, carte, CVE (NVD + KEV) | `geo.rs`, `asn.rs`, `blocklist.rs`, `map.rs`, `vulns.rs` |
| `nguba-privacy` | Trafic par programme (ETW Kernel-Network), démarrage, caméra/micro, signatures Authenticode, pare-feu | 8 modules |
| `nguba-intel` | Profils appris, détecteurs, explications (MITRE ATT&CK), riposte | `lib.rs`, `collect.rs`, `domains.rs`, `explain.rs`, `respond.rs` |
| `nguba-testtools` | Faux rançongiciel inoffensif pour les tests | `bin/nguba-fake-ransom.rs` |

Taille du code : environ 22 000 lignes de Rust, plus l'interface (`crates/nguba-ui/ui`, HTML/CSS/JS).

![Classes principales](uml/classes.png)

# Déploiement et données

![Déploiement](uml/deploiement.png)

| Emplacement | Contenu | Accès |
|---|---|---|
| `C:\Program Files\NGUBA\` | Programme du service (copie protégée) ; programmes de l'installateur | administrateurs |
| `%ProgramData%\Nguba\` | `config.json`, `events.jsonl` (rotation à 5 Mo), `rules\`, `net-usage.json`, `schedule-state.json` | SYSTEM et administrateurs ; lecture pour les utilisateurs |
| `%ProgramData%\Nguba\Quarantine\` | Fichiers isolés (brouillés par XOR) + métadonnées JSON | SYSTEM et administrateurs ; dépôt par les utilisateurs |
| `%ProgramData%\Nguba\Vault\` | Coffre : objets par SHA-256, `remnants\` ; index `vault-index.jsonl` | SYSTEM et administrateurs |
| `%LOCALAPPDATA%\Nguba\` | Périmètre et audit réseau, historique, appareils, captures, rapports, OSINT, état de l'intelligence réseau, cache des règles de l'interface, réglages de l'interface | utilisateur |

# Fonctionnement détaillé

## Analyse et quarantaine

L'analyse (`Engine::scan_targets`) répartit les fichiers sur plusieurs fils (la moitié des cœurs par défaut), ignore les fichiers trop gros, la quarantaine et les règles. L'analyse rapide cible les dossiers sensibles, les programmes au démarrage et les processus en cours. Une détection produit un `FileReport` ; la quarantaine retire le fichier et en garde une copie brouillée avec ses métadonnées (chemin d'origine, SHA-256, menace, date).

![Séquence analyse et quarantaine](uml/sequence-analyse-quarantaine.png)

## Protection en temps réel

Le service surveille les dossiers configurés. Après un court délai de stabilisation, chaque fichier créé ou modifié est analysé ; une menace est mise en quarantaine et inscrite dans `events.jsonl`. L'interface lit ce journal toutes les 4 secondes et affiche une notification Windows.

![Séquence temps réel](uml/sequence-temps-reel.png)

## Anti-rançongiciel et coffre

ETW (Kernel-File, Kernel-Process) attribue chaque écriture à un processus. `nguba-behavior` calcule un score (entropie du contenu, renommages en masse, extensions inconnues, fichiers-pièges modifiés). Au niveau « Block », le processus est arrêté et mis en quarantaine. Si l'arrêt a réussi, les fichiers touchés sont restaurés depuis le coffre dans leur version antérieure au début de l'attaque ; les copies chiffrées sont mises de côté dans `Vault\remnants`.

Le coffre garde 5 versions par document (50 Mo par fichier au plus, 5 Go au total par défaut), dédupliquées par empreinte, et refuse d'enregistrer une version qui semble chiffrée.

![Séquence rançongiciel](uml/sequence-rancongiciel-restauration.png)

## Garde anti-exploit et score de risque

Une session ETW `Nguba-ExploitGuard` (Kernel-Process) voit chaque lancement de processus ; la ligne de commande est lue par `NtQueryInformationProcess`. Les règles de `nguba-behavior/src/exploit.rs` reconnaissent notamment : document Office qui lance un interpréteur, suppression des clichés instantanés, PowerShell caché ou encodé qui télécharge, outils Windows détournés (LOLBins), navigateur qui lance un shell, vol d'identifiants, tâche planifiée suspecte, désactivation de l'antivirus, faux processus Windows. Le niveau d'arrêt automatique est réglable (off, critique, haute).

Le score de risque (`nguba-engine/src/risk.rs`) est un modèle additif et explicable fondé sur l'analyse PE de YARA-X (signature, sections compressées, imports inhabituels…). Ce n'est pas un modèle d'apprentissage automatique.

## Mises à jour

![Séquence mises à jour](uml/sequence-mises-a-jour.png)

- **Règles** : le service vérifie toutes les 6 heures `rules-bundle.json` et sa signature sur le dépôt public `cubic-defender-updates`. Un paquet n'est installé que s'il est signé et plus récent.
- **Application** : l'interface lit `nguba-latest.json` (`app-latest.json` pour les versions 0.16 et antérieures ; signé, avec le SHA-256 de chaque programme), télécharge les programmes dans un dossier préparé, puis lance `nguba-service.exe app-update` en administrateur, qui revérifie tout, arrête le service, remplace les programmes et relance.
- **Publication** : `nguba-rules-tool build|sign|verify|app-manifest`, avec la clé privée dans la variable d'environnement `RULES_SIGNING_KEY`.

## Analyse réseau

![Séquence scan réseau](uml/sequence-scan-reseau-perimetre.png)

- **Périmètre** : `net-scope.json` (réseaux et adresses déclarés, avec une note). Toute cible est résolue puis comparée au périmètre ; 4 096 adresses au maximum par action ; réseaux locaux limités à /20.
- **Découverte** : ping ICMP (`IcmpSendEcho`, 64 fils) + table ARP (`GetIpNetTable2`) + noms ; les réponses ARP par procuration sont ignorées.
- **Scan** : connexion TCP complète (pas de droits administrateur, pas de pilote de capture), sondes UDP par protocole, empreintes propres (HTTP, TLS, SSH, FTP, SMTP, SMB, RDP, bases de données…), OS probable. Nmap n'est pas intégré (licence incompatible avec un usage commercial).
- **Profils** : rapide, standard, complet, discret.
- **Vérifications** : constats de sécurité avec gravité et correction, note A à E ; comparaison avec le scan précédent ; CVE des logiciels repérés (NVD + catalogue KEV de la CISA).
- **Capture** : `pktmon` (intégré à Windows 10 2004+), un filtre par entrée du périmètre, conversion en pcapng, analyse maison (DNS, SNI TLS, hôte HTTP, signes de balayage ou d'usurpation ARP, identifiants en clair détectés mais jamais stockés).

## Intelligence réseau

Le moteur `nguba-intel` tourne dans le processus de l'interface (toutes les 5 s), avec les listes OSINT de l'utilisateur. Il observe les connexions (tables TCP/UDP) et le cache DNS de Windows, sans aucune requête réseau. Après une heure d'apprentissage (et 30 minutes de grâce pour chaque nouveau programme), il signale : adresse sur liste de blocage, port réputé dangereux, balise (intervalle régulier), balayage du réseau local, programme non signé lancé depuis un dossier temporaire, nouveau pays, nouveau port, nouvelle écoute, domaines générés (DGA), DNS dynamique, tunnel DNS. Chaque constat est expliqué en français avec sa référence MITRE ATT&CK. La riposte (blocage d'un programme ou d'une adresse, coupure d'Internet, isolement total, fin de l'isolement) utilise des règles du pare-feu Windows nommées `NGUBA - …`.

## Autoprotection

- DACL du processus du service : seul SYSTEM peut l'arrêter ou y injecter du code ; les administrateurs peuvent seulement l'interroger.
- DACL des données, de la quarantaine et du coffre (voir le tableau ci-dessus).
- Actions de récupération du gestionnaire de services : relance après 2 s, 5 s, 30 s ; un marqueur permet de signaler l'arrêt anormal.
- Priorité processeur basse.

# Choix techniques

| Choix | Raison |
|---|---|
| Rust | Sécurité mémoire pour un logiciel qui lit des fichiers et des paquets hostiles avec des privilèges élevés |
| YARA-X | Moteur moderne en Rust, licence BSD-3, compatible avec les règles YARA du marché |
| Tauri 2 + WebView2 | Interface légère (pas de Chromium embarqué), WebView2 présent sur Windows 10 et 11 |
| ETW plutôt que pilote | Pas de certificat EV ni d'attestation Microsoft nécessaires pour le MVP |
| `pktmon` plutôt que Npcap | Intégré à Windows, pas de licence Npcap à négocier |
| Ed25519 | Signatures courtes, vérification rapide, implémentation Rust auditée (`ed25519-dalek`) |
| Pas de code GPL | Compatibilité avec la licence Apache 2.0 et un usage commercial (ni libclamav, ni Nmap, ni Unicorn) |

# Construction

```
# Linux, compilation croisée vers Windows (méthode actuelle, ~7 min)
cargo build --release --target x86_64-pc-windows-gnu --workspace

# Windows
cargo build --release --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Installateur (Inno Setup 6)
ISCC /DAppVersion=0.17.0 /DSrcDir=target\release installer\nguba.iss
```

# Limites connues et suite

- Pas de pilote noyau (V1 : minifiltre, rappels de processus, WFP).
- Exécutables non signés (certificat de signature de code à acquérir).
- Analyse réseau : pas de scan SYN ni de scan furtif (choix délibéré, pas de pilote de capture).
- Intelligence réseau exécutée dans l'interface : elle s'arrête si l'utilisateur quitte l'application.
- Voir le rapport de tests et de pentest pour les faiblesses à corriger avant la 1.0.
