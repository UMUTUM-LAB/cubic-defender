---
title: "Nguba — Mode d'emploi"
subtitle: "Version 0.17.0 — pour tous les utilisateurs"
author: "METSIEM Éric Gabriel"
lang: fr
---

# Bienvenue

Nguba protège votre ordinateur Windows. Il fait trois choses :

- il **arrête les virus** : chaque nouveau fichier est vérifié, et les fichiers dangereux sont enfermés dans une « quarantaine » où ils ne peuvent plus nuire ;
- il **surveille votre réseau** : il vous montre les appareils connectés chez vous, avec qui vos programmes communiquent, et il vous prévient quand quelque chose change ;
- il **protège vos documents et votre vie privée** : copie de sauvegarde de vos documents en cas de rançongiciel, alerte quand un programme envoie beaucoup de données, liste des programmes qui utilisent la caméra ou le micro.

Ce mode d'emploi explique chaque écran avec des mots simples. Vous n'avez pas besoin de connaissances en informatique.

> **Les images de ce guide** montrent l'application remplie avec des exemples (noms de fichiers, adresses, pays). Sur votre ordinateur, vous verrez vos propres informations. Elles ont été prises avant le changement de nom : le logo et le nom « CUBIC DEFENDER » qui y figurent correspondent à l'ancien nom de Nguba.

## Ce qu'il vous faut

- Un ordinateur sous **Windows 10 (version 2004 ou plus récente) ou Windows 11**, 64 bits.
- Environ 200 Mo d'espace libre pour le logiciel, plus la place du coffre de documents (5 Go au maximum par défaut, réglable).
- Un compte qui peut donner l'**autorisation administrateur** : certaines actions (activer la protection, restaurer un fichier) affichent la fenêtre bleue ou jaune de Windows « Voulez-vous autoriser cette application à apporter des modifications ? ». Répondez **Oui** quand c'est vous qui venez de demander l'action.

## Les mots à connaître

| Mot | Ce que cela veut dire |
|---|---|
| Analyse | Vérification de fichiers à la recherche de virus |
| Quarantaine | Coffre fermé où sont rangés les fichiers dangereux. Ils ne peuvent plus s'ouvrir ni se lancer |
| Protection en temps réel | Vérification automatique de chaque nouveau fichier, sans rien faire de votre part |
| Rançongiciel | Programme qui chiffre vos documents pour vous demander une rançon |
| Coffre de documents | Copies de vos documents, gardées à l'abri pour pouvoir les récupérer |
| Périmètre autorisé | Liste des réseaux et appareils que vous avez le droit d'analyser (votre maison, votre entreprise) |
| Signatures / règles | Descriptions des virus connues du logiciel, mises à jour automatiquement |

# Installer et démarrer

## Version portable (archive .zip)

1. Ouvrez l'archive `Nguba-0.17.0-portable.zip`.
2. Copiez le dossier `Nguba-0.17.0` dans un endroit durable, par exemple `C:\Nguba`. Ne le lancez pas directement depuis l'archive ni depuis « Téléchargements » si vous risquez de le supprimer.
3. Double-cliquez sur **`nguba-ui.exe`**.
4. Si Windows affiche « Windows a protégé votre ordinateur », cliquez sur **Informations complémentaires** puis **Exécuter quand même**. Cet avertissement apparaît parce que le logiciel n'est pas encore signé par un certificat ; il disparaîtra dans une prochaine version.

Les trois programmes (`nguba-ui.exe`, `nguba.exe`, `nguba-service.exe`) doivent rester ensemble dans le même dossier.

## L'assistant de premier lancement

Au premier lancement, un assistant en quatre étapes vous accueille.

![L'assistant de bienvenue](images/01-assistant-bienvenue.jpg)

1. **Bienvenue** : cliquez sur **Commencer**.
2. **Protection** : l'assistant active la protection en temps réel. Windows demande l'autorisation administrateur : répondez **Oui**.
3. **Réseau** : l'assistant ajoute votre réseau local (votre box, vos appareils) au périmètre autorisé, pour que la vue Réseau puisse les montrer.
4. **Préférences** : choisissez si vous voulez les notifications Windows et le lancement avec Windows (recommandé). Cliquez sur **Terminer et lancer une analyse rapide**.

![Dernière étape : vos préférences](images/02-assistant-preferences.jpg)

Vous pouvez cliquer sur **Passer** à tout moment ; tous ces choix restent modifiables dans **Réglages**.

## Près de l'horloge

Quand vous fermez la fenêtre, Nguba **continue de veiller** : son icône reste près de l'horloge, en bas à droite de l'écran. Un **clic droit** sur l'icône propose : **Ouvrir**, **Analyse rapide**, **Quitter**. La protection en temps réel, elle, est assurée par un service Windows : elle continue même si vous quittez l'interface.

# L'écran d'accueil

![Accueil : le centre de sécurité](images/03-accueil.jpg)

L'accueil répond à une seule question : **suis-je protégé ?**

- **En haut**, le grand bouclier et la phrase « Vous êtes protégé » (en vert), ou un message en orange ou rouge qui dit exactement quoi faire. Le **niveau de sécurité** sur 100 résume l'état de l'ordinateur. Les boutons **Désactiver** / **Activer la protection** et **Analyse rapide** sont toujours à portée de main.
- **Quatre cartes** :
  - **Virus reconnus** : nombre de familles de virus connues et date de la dernière mise à jour. Le lien **Mettre à jour** force une mise à jour immédiate.
  - **Menaces arrêtées** : ce qui a été bloqué ces derniers jours.
  - **En quarantaine** : nombre de fichiers isolés ; **Voir les fichiers isolés** ouvre la quarantaine.
  - **Connexions Internet** : nombre de programmes qui communiquent en ce moment, et dans combien de pays.
- **Communications en direct** : une carte du monde montre en temps réel les pays avec lesquels votre ordinateur échange.
- **Modules de défense** : un voyant par protection (temps réel, anti-rançongiciel, autoprotection, règles, intelligence réseau, protection avancée). Vert = actif.

**Les couleurs** : vert, tout va bien ; jaune, à vérifier quand vous avez le temps ; rouge, agissez maintenant (le message dit quoi faire).

# Analyser l'ordinateur

## Choisir une analyse

Cliquez sur **Analyse** dans le menu de gauche.

![Les trois types d'analyse](images/04-analyse-choix.jpg)

| Analyse | Ce qu'elle vérifie | Durée |
|---|---|---|
| **Rapide** | Les dossiers sensibles (Téléchargements, Bureau, dossiers temporaires…), les programmes lancés au démarrage et ceux en cours d'exécution | Quelques minutes |
| **Complète** | Tous les fichiers de tous les disques | Une heure ou plus |
| **Personnalisée** | Les dossiers, fichiers ou disques (clé USB) que vous choisissez avec **Ajouter des dossiers…** ou **Ajouter des fichiers…** | Selon la taille |

Laissez cochée la case **Mettre automatiquement les menaces en quarantaine** : c'est le plus sûr.

## Pendant l'analyse

![Analyse en cours](images/05-analyse-en-cours.jpg)

La barre de progression montre le nombre de fichiers vérifiés. Vous pouvez **mettre en pause** ou **arrêter**. Vous pouvez aussi continuer à utiliser votre ordinateur : l'analyse tourne en priorité basse pour ne pas le ralentir.

À la fin, la liste des menaces trouvées s'affiche, avec pour chacune le nom du fichier, le type de menace et ce qui a été fait.

## Analyses automatiques

![Planification et clés USB](images/06-analyses-automatiques.jpg)

En bas de l'écran Analyse :

- **Analyse planifiée** : choisissez rapide ou complète, chaque jour ou chaque semaine, le jour et l'heure. Si l'ordinateur est éteint à l'heure prévue, l'analyse est faite au démarrage suivant.
- **Analyser les clés USB et disques branchés** : dès qu'un disque apparaît, il est entièrement vérifié, même si la fenêtre est fermée.

Cliquez sur **Enregistrer** (Windows demande l'autorisation administrateur).

# La quarantaine

Un fichier en quarantaine est enfermé et brouillé : il ne peut plus s'ouvrir ni se lancer. Le fichier d'origine a été retiré de son dossier.

Dans **Quarantaine** (menu de gauche), chaque ligne montre le fichier, son emplacement d'origine, la menace et la date. Deux boutons :

- **Restaurer** : remet le fichier à sa place. Ne le faites que si vous êtes **certain** que le fichier est sain (par exemple un outil que vous connaissez, détecté par erreur). Nguba refuse de restaurer un élément dans un dossier de Windows ou des programmes (message « dossier protégé ») : un tel élément peut avoir été déposé par un logiciel malveillant. Supprimez-le.
- **Supprimer** : efface définitivement le fichier.

Ces deux actions demandent l'autorisation administrateur.

# Le réseau

La vue **Réseau** montre les appareils connectés à votre réseau et vérifie leur sécurité.

> **Règle importante.** Nguba n'analyse que les réseaux et appareils de votre **périmètre autorisé** : votre maison, votre entreprise, ou un réseau pour lequel vous avez une autorisation écrite. Chaque action est inscrite dans un **journal d'audit**. Analyser le réseau de quelqu'un d'autre sans son accord est interdit par la loi dans la plupart des pays.

## Le périmètre autorisé

Onglet **Périmètre** : la liste des réseaux que vous avez le droit d'analyser. L'assistant y a ajouté votre réseau local. Pour ajouter un réseau ou une adresse, saisissez-le (par exemple `192.168.1.0/24`) avec une note (« Bureau », « Mission client X ») puis **Ajouter**.

## Découvrir les appareils et les analyser

![Profils d'analyse et appareils découverts](images/07-reseau-profils.jpg)

1. Choisissez un **profil** :
   - **rapide** : les ports les plus courants, en quelques secondes ;
   - **standard** : les services et leurs versions, avec des vérifications de sécurité (recommandé) ;
   - **complet** : tous les ports, long ;
   - **discret** : lent et doux, pour ne pas saturer un petit appareil (caméra, imprimante).
2. Cliquez sur **Découvrir** pour lister les appareils, puis **Analyser** pour vérifier leurs ports et services.

## Le bilan de sécurité

![Bilan de sécurité de A à E](images/08-reseau-bilan.jpg)

Chaque appareil reçoit une **note de A (très bien) à E (dangereux)**. Pour chaque problème trouvé (mot de passe par défaut possible, service ancien, partage ouvert…), l'écran explique le risque et **comment le corriger**. Le bouton **CVE** recherche les failles connues des logiciels repérés (base publique NVD).

## Appareils connus

![Appareils connus](images/09-appareils-connus.jpg)

L'onglet **Appareils connus** garde la liste des appareils déjà vus. Quand un **appareil inconnu** se connecte à votre réseau, vous recevez une notification. Marquez vos appareils comme **fiables** et donnez-leur un nom (« Téléphone de Marie »).

Les onglets **Historique** (comparaison avec l'analyse précédente) et **Traceroute** (chemin jusqu'à une adresse) servent aux utilisateurs avancés.

## Rapport d'audit

![Rapport d'audit imprimable](images/10-rapport-audit.jpg)

Le bouton **Rapport** produit un rapport complet (appareils, notes, problèmes, corrections). Il s'ouvre dans le navigateur : faites **Ctrl+P** puis « Enregistrer au format PDF » pour le garder ou l'envoyer.

## Capture du trafic

![Capture en direct](images/11-capture-en-direct.jpg)

Pour les utilisateurs avancés : **Capture** enregistre pendant quelques secondes ou minutes le trafic des appareils du périmètre, puis l'analyse (sites visités, mots de passe envoyés en clair, signes de balayage). Les mots de passe ne sont jamais enregistrés. Windows demande l'autorisation administrateur.

# La carte des menaces

![Carte des menaces](images/12-carte.jpg)

La vue **Carte** montre sur un planisphère les pays des serveurs avec lesquels votre ordinateur communique. Une adresse connue comme malveillante apparaît en rouge. Le pays est calculé **sur votre ordinateur**, sans envoyer vos adresses sur Internet. **Mettre à jour** télécharge les listes publiques d'adresses malveillantes (quelques kilo-octets).

# L'intelligence réseau

![Intelligence réseau](images/13-intelligence.jpg)

Pendant la **première heure**, Nguba apprend comment vos programmes communiquent d'habitude. Ensuite, il vous prévient quand l'un d'eux **change de comportement** : contact avec une adresse malveillante, contact régulier d'un serveur (« balise », typique d'un logiciel espion), balayage de votre réseau, programme non signé lancé depuis Téléchargements, nom de domaine fabriqué au hasard, nouveau pays…

## Comprendre une anomalie

![Une anomalie expliquée](images/14-anomalie-expliquee.jpg)

Cliquez sur une anomalie. Elle est expliquée en quatre parties :

- **Ce qui se passe** ;
- **Pourquoi c'est suspect** ;
- **Explications sans danger possibles** (par exemple : un logiciel qui vérifie ses mises à jour) ;
- **Que faire**, étape par étape.

Si c'est normal, cliquez sur **C'est normal** : vous ne serez plus prévenu pour ce cas. **Vu** la retire de la liste « À examiner ».

## Riposter

![Riposte simulée avant application](images/15-riposte-simulee.jpg)

Les boutons **Bloquer le programme**, **Bloquer l'adresse**, **Couper Internet** (le réseau local reste accessible) et **Isoler complètement** montrent d'abord **ce qui va se passer** (simulation), puis vous demandent de confirmer. Rien n'est changé sans votre accord. Pour revenir en arrière, utilisez **Fin de l'isolement** ou **Débloquer** dans l'onglet **Riposte et isolement**.

# Confidentialité

La vue **Confidentialité** a cinq onglets.

![Trafic par programme](images/16-confidentialite-trafic.jpg)

- **Trafic** : combien chaque programme envoie et reçoit. Vous êtes prévenu quand un programme accède à Internet pour la première fois, ou quand il **envoie beaucoup de données** (fuite possible ; le seuil est réglable).
- **Démarrage** : les programmes lancés avec Windows, avec leur signature. Un interrupteur permet de **désactiver** un programme au démarrage (sans le désinstaller).

![Programmes au démarrage](images/17-demarrage.jpg)

- **Caméra et micro** : quels programmes ont utilisé la caméra ou le micro, et quand.

![Historique caméra et micro](images/18-camera-micro.jpg)

- **Non signés** : les programmes en cours d'exécution sans signature valide de leur éditeur (pas forcément dangereux, mais à connaître).
- **Pare-feu** : bloquer un programme pour qu'il ne puisse plus du tout communiquer, et le débloquer.

# Protection avancée

![Protection avancée](images/19-protection-avancee.jpg)

Cette vue regroupe ce qui arrête les attaques que personne ne connaît encore.

## Le coffre de documents et la récupération après rançongiciel

![Le coffre de documents](images/20-coffre.jpg)

Nguba garde une **copie de chaque version** de vos documents (dossiers Documents, Bureau, Images, Musique, Vidéos ; 5 versions par fichier ; 5 Go au total par défaut) dans un dossier que seuls Windows et les administrateurs peuvent ouvrir. La première copie se fait doucement en arrière-plan après l'activation de la protection.

Si un **rançongiciel** est détecté et arrêté, les fichiers qu'il a eu le temps de chiffrer sont **remis automatiquement** dans leur état d'avant l'attaque. Les copies chiffrées et les notes de rançon sont mises de côté dans le coffre.

Pour récupérer vous-même une ancienne version : onglet **Coffre**, cherchez le fichier, choisissez la version dans la liste, puis **Restaurer** (remplace le fichier) ou **Copie à côté** (garde les deux).

## La garde anti-exploit

Elle arrête les lancements typiques d'une attaque : un document Word ou PDF qui lance PowerShell, la suppression des sauvegardes de Windows, une commande cachée qui télécharge du code, le vol de mots de passe… Chaque intervention est listée avec une explication.

![Tester une commande](images/21-tester-commande.jpg)

**Tester une commande** : si un site ou un message vous demande de « copier-coller une commande » dans Windows, collez-la d'abord ici. Nguba vous dit ce qu'elle ferait, **sans l'exécuter**.

## Le score de risque

![Score de risque d'un programme](images/22-score-risque.jpg)

Chaque nouveau programme téléchargé reçoit un **score de 0 à 100**. Chaque point est expliqué (programme non signé, contenu compressé ou caché, fonctions inhabituelles…). Au-delà de 60, vous êtes prévenu. **Analyser un programme** calcule le score de n'importe quel fichier.

# Le journal

![Le journal](images/24-journal.jpg)

Le **Journal** liste tout ce qui s'est passé : menaces bloquées, analyses, mises à jour, alertes réseau, interventions de la protection avancée. Utile pour comprendre une notification que vous avez manquée.

# Réglages

![Réglages](images/23-reglages.jpg)

- **Notifications** Windows : activer ou désactiver, et tester.
- **Lancer avec Windows** : l'icône près de l'horloge démarre avec l'ordinateur.
- **Thème** : trois thèmes au choix (aussi en bas du menu de gauche).
- **Mise à jour de l'application** : vérifie s'il existe une nouvelle version, la télécharge, contrôle sa signature, puis l'installe (autorisation administrateur). Une version plus ancienne que celle installée est toujours refusée.
- Réglages de la **protection avancée** : garde anti-exploit, niveau d'arrêt automatique, seuil du score de risque, taille du coffre, récupération automatique.

## Les trois thèmes

| Cobalt (par défaut) | Graphite et violet | Clair |
|---|---|---|
| ![](images/26-theme-cobalt.jpg) | ![](images/27-theme-graphite.jpg) | ![](images/28-theme-clair.jpg) |

# Questions fréquentes

**Le bouclier est orange ou rouge, que faire ?**
Lisez la phrase sous le bouclier : elle dit exactement quoi faire (par exemple « Activer la protection » ou « Mettre à jour les signatures »).

**Windows me demande souvent l'autorisation administrateur. Est-ce normal ?**
Oui, pour les actions qui changent la protection ou restaurent un fichier. Depuis la 0.19.0, la fenêtre affiche le nom du programme Nguba (`nguba.exe` ou `nguba-service.exe`). Répondez Oui seulement si vous venez de cliquer sur une action dans Nguba. Si la fenêtre affiche un autre programme, par exemple « Processeur de commandes Windows », répondez **Non**.

**Un fichier que je connais a été mis en quarantaine.**
Si vous êtes certain qu'il est sain, restaurez-le depuis la Quarantaine. En cas de doute, laissez-le en quarantaine.

**Est-ce que Nguba envoie mes données sur Internet ?**
Non. Il télécharge seulement ses mises à jour et des listes publiques ; il n'envoie ni vos fichiers, ni votre historique, ni vos adresses. Voir la politique de confidentialité.

**Puis-je garder Windows Defender ?**
Nguba est en cours de développement. Pendant cette période, gardez Windows Defender actif à côté.

**Une notification parle d'un « nouvel appareil sur le réseau ».**
Ouvrez Réseau > Appareils connus. Si vous reconnaissez l'appareil, marquez-le comme fiable. Sinon, changez le mot de passe Wi-Fi de votre box.

**Comment désinstaller ?**
Version installée : Paramètres Windows > Applications > Nguba > Désinstaller. Version portable : cliquez sur **Désactiver** sur l'accueil (cela retire le service), quittez l'application depuis l'icône près de l'horloge, puis supprimez le dossier.

# Assistance et crédits

Nguba est créé par **METSIEM Éric Gabriel**, distribué sous licence Apache 2.0. L'écran **À propos** (menu de gauche) indique la version, la licence et les composants tiers.

![À propos](images/25-a-propos.jpg)

Composants et données tiers : moteur YARA-X (VirusTotal, BSD-3-Clause), règles YARA de ReversingLabs (MIT), données d'apprentissage EMBER2024 (Apache 2.0) et SOREL-20M (Sophos-ReversingLabs, utilisé avec l'autorisation écrite de Sophos Limited ; Sophos est une marque déposée de Sophos Limited), géolocalisation IP by DB-IP (CC BY 4.0), fond de carte Natural Earth (domaine public), liste Feodo Tracker d'abuse.ch (CC0), données de vulnérabilités du NVD (ce produit utilise l'API du NVD mais n'est ni approuvé ni certifié par le NVD) et catalogue KEV de la CISA.
