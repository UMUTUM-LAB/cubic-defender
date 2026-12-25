# Journal des modifications

Toutes les versions de Nguba (appelé CUBIC DEFENDER jusqu'à la 0.16.0), de la plus récente à la plus ancienne.
Format inspiré de « Keep a Changelog » ; numérotation `majeure.mineure.correctif`.

## 1.0.0 — 26/12/2026 — Nguba pour tout le monde sur Android

- **Visite guidée** à la première ouverture, puis **aide** avec recherche : questions fréquentes, mots difficiles et marches à suivre pour chaque réglage à corriger.
- **Diagnostic** : Nguba vérifie qu'elle marche bien sur ce téléphone (reconnaissance d'un faux virus d'essai, listes, surveillance, alertes, batterie, erreurs récentes) et propose le geste qui corrige.
- **Rapport sans données personnelles** : l'état de Nguba et son journal, sans nom d'application, de fichier, de site ou de personne. Il est montré en entier avant d'être enregistré ou partagé.
- **Français ou anglais** : toute l'application, ses notifications, ses rapports et le module Nguba SMS. Les arnaques écrites en anglais sont mieux reconnues, et le mot secret accepte « alarm » et « location ».
- **Accueil à votre goût** : fonctions à ranger ou à cacher, affichage simple à gros boutons, widget, raccourcis sur l'icône.
- **Confort de lecture** : trois tailles de texte en plus de celle du téléphone, thème automatique, contraste fort, page annoncée aux lecteurs d'écran, menu à gauche et deux colonnes sur tablette et téléphone pliable, sans animation sur Android Go.
- **Dossier d'audit et texte de confidentialité** dans `docs/android/`.
- **APK signées sur la page de téléchargement** : à chaque version publiée, elles sont vérifiées puis ajoutées à côté des programmes Windows.
- **Android 16** ajouté aux essais automatiques.
- **Corrigé** : une analyse complète demandée pendant une analyse rapide, depuis l'accueil ou le bouton « Urgence », était oubliée. Elle part maintenant juste après.
- **Bibliothèques mises à jour** (`wasmtime` 48.0.12, `serde_json` 1.0.157) : 20 failles connues corrigées, sur Android comme sur Windows.

## 0.32.0 — 25/12/2026 — Réseau et urgence sur Android

- **Bouton « Urgence »** : coupe Internet pour toutes les applications sauf Nguba, lance une analyse complète, puis guide pas à pas (banque, droits dangereux, renvois d'appel, mots de passe). Les appels et les SMS marchent toujours.
- **SOS par SMS** : message de détresse à cinq proches au plus, avec la dernière position connue puis une position précise, après cinq secondes pour annuler. Le résultat de chaque envoi est affiché. Sans le module Nguba SMS, l'application de messages s'ouvre avec le texte prêt.
- **Sécurité maximale** : toutes les protections d'un coup, applications suspectes privées d'Internet, puis retour aux réglages d'avant.
- **Publicités et traqueurs** : 24 000 serveurs bloqués au choix (listes d'AdAway, d'Anudeep ND et de Steven Black). Chaque serveur peut être rouvert.
- **Internet par application** : protégée, coupée (Android 10 et plus) ou laissée hors protection. Une application qui connaît déjà l'adresse de ses serveurs peut échapper à la coupure.
- **Graphiques** : connexions bloquées par jour, par menace et par application, sur 7 ou 30 jours.
- **Banque ouverte** : alerte si une application douteuse peut s'afficher par-dessus ou lire l'écran.
- **Contrôle de Nguba** : signature et empreinte de l'APK installée ; une autre application qui se présente comme Nguba est signalée.

## 0.31.1 — 25/12/2026 — Mise à jour réparée sur PC

- **L'interface s'ouvre après la mise à jour** : le programme de la 0.30.1 mis en ligne avait besoin de `WebView2Loader.dll`, que la mise à jour intégrée n'envoie pas. Les trois programmes n'ont plus besoin d'aucun fichier à part, ni de Visual C++, et un programme incomplet ne peut plus être publié.
- **Mise à jour** : sur un PC lent ou occupé, Nguba n'attendait que 20 secondes le redémarrage de la protection, puis affichait « le service n'a pas atteint l'état Running » alors que la mise à jour était installée. Il attend maintenant jusqu'à 4 minutes tant que la protection est en train de démarrer.
- **Vraie panne** : si la protection s'arrête pendant son démarrage, sa cause est affichée tout de suite dans le message.
- La durée de chaque étape du démarrage est gardée dans `%ProgramData%\Nguba\service-start.json`.

## 0.31.0 — 25/12/2026 — Mots de passe et coffre sur Android

- **Gestionnaire de mots de passe** : comptes chiffrés dans le téléphone (XChaCha20-Poly1305, Argon2id) et ouverts par un seul mot de passe principal, ou par l'empreinte (Android 10 et plus). Générateur, cinq anciens mots de passe gardés par compte, copie effacée du presse-papiers après 45 secondes.
- **Remplissage automatique** dans les applications et les navigateurs, toujours après un geste de l'utilisateur. Un compte n'est proposé que sur son site exact, ou dans l'application qui porte la même signature. Un faux site, une application copiée ou un navigateur inconnu déclenche un avertissement ; un site d'arnaque connu n'est jamais rempli.
- **Contrôle** : mots de passe faibles et réutilisés.
- **Sauvegarde** : un seul fichier déjà chiffré, à ranger dans Google Drive, sur une clé USB ou un ordinateur, relu après l'écriture. La reprise ajoute ce qui manque sans rien effacer.
- **Coffre** : jusqu'à cinq coffres, chacun avec son mot de passe, et plusieurs versions d'un même document.

## 0.30.1 — 25/12/2026 — Intrusions : passage en administrateur et commandes à distance

Mesurée contre les techniques de Decepticon, un outil d'attaque piloté par des agents d'IA, la 0.24.3 ne voyait pas plusieurs étapes d'une intrusion. Elles sont maintenant reconnues.

- **Passage en administrateur** : contournement de la demande d'autorisation de Windows (UAC) et outils connus de prise des droits du système arrêtés ; service Windows redirigé vers un dossier temporaire et recherche automatique de faiblesses signalés.
- **Commandes lancées depuis un autre ordinateur** (WMI, services, tâches planifiées) : arrêtées quand leur forme est celle des outils d'intrusion, signalées sinon. Les sessions PowerShell à distance (WinRM) sont signalées.
- **Vol de mots de passe** : les outils sont reconnus à leurs commandes, même renommés. La copie de la partie « SYSTEM » du registre est signalée.
- **Accès gardé** : logiciel de prise de contrôle installé en silence (AnyDesk, ScreenConnect, Atera...), compte Windows créé, compte ajouté aux administrateurs et programme temporaire mis au démarrage sont signalés. Une installation faite depuis la fenêtre d'AnyDesk ne déclenche rien.
- **Tunnels cachés** reconnus même quand l'outil est renommé.
- **Commandes très courtes** : Nguba ne pouvait pas toujours lire la commande d'un programme terminé en quelques millisecondes (`reg`, `net`, `sc`...). Il la reçoit maintenant du noyau de Windows.
- Un mot de passe écrit dans une commande (`net user nom motdepasse /add`) est masqué dans le journal, et une commande déjà terminée n'est plus décrite comme un « processus vital de Windows ».

## 0.30.0 — 24/12/2026 — Analyses et applications sur Android

- **Analyses plus rapides** : un fichier sain et inchangé n'est pas relu, plusieurs fichiers sont analysés de front. Tout est relu après une mise à jour des signatures, et au moins une fois par mois. Les clés USB sont toujours relues.
- **Analyse complète la nuit**, entre 23 h et 6 h, seulement si le téléphone est en charge.
- **Avant d'installer** : une APK reçue est vérifiée dès son arrivée, avec un rapport sur les droits qu'elle pourra demander. Nguba peut aussi ouvrir une APK touchée dans un gestionnaire de fichiers : la copie vérifiée est celle remise à Android. Une application déjà installée avec une autre signature est signalée.
- **Applications** : tri par risque, date, taille ou droits, historique des installations et des suppressions, désinstallation de plusieurs applications à la suite.
- **Fichiers reçus** : WhatsApp, Telegram, Bluetooth, Xender, SHAREit et Documents sont surveillés comme Téléchargements. Une clé USB ou une carte est analysée quand on la branche, si Android permet de la lire.
- **Notifications** en trois niveaux (dangers, à vérifier, informations), avec des boutons pour désinstaller, mettre en quarantaine ou faire confiance.
- **Rapport PDF** de la dernière analyse, et courbe de la note du téléphone sur trois mois.
- **Nouvelle version de Nguba** : avis signé, sans rien installer tout seul.
- **Batterie faible** : relevés espacés sous 20 %.

## 0.29.1 — 24/12/2026 — Autorisation des SMS sur Android

- **Nguba SMS** : quand Android refuse l'accès aux SMS (« paramètre restreint », pour toute application installée hors du Play Store), le module montre les étapes pour lever ce blocage, et garde ce guide affiché jusqu'à l'accord.

## 0.29.0 — 24/12/2026 — SMS, appels et téléphone perdu sur Android

- **Nguba SMS** : petite application à part, installée par un bouton de Nguba, facultative et sans accès à Internet, qui a seule le droit de lire les SMS. Google Play Protect peut refuser une application venue d'Internet qui lit les SMS : Nguba reste installable sans elle.
- **SMS suspects** : chaque SMS est vérifié à son arrivée, avec une alerte qui dit pourquoi. Il n'est ni gardé, ni envoyé. Les SMS écrits sans accents sont mieux compris.
- **Mot secret** : envoyé par SMS depuis un autre téléphone, il fait sonner la sirène, l'arrête ou renvoie la position (cinq réponses par heure au plus).
- **Appels** (Android 10 et plus) : refus des numéros masqués, d'un autre pays, de débuts de numéro ou de tous les inconnus ; liste noire et liste blanche. Les contacts et les numéros courts passent toujours. Nguba ne lit ni les contacts, ni le journal d'appels.
- **Alarme antivol** : photos par la caméra avant quand la sirène sonne, si l'utilisateur l'accepte, et essai sans la sirène. Bouton vers la localisation de Google.
- **Faux sites** : un nom qui associe une banque, un opérateur ou un grand service à un mot de piège (« orange-money-cadeau ») est bloqué avant l'ouverture, même s'il n'est dans aucune liste. Aucune fausse alerte sur le million de sites les plus visités.

## 0.28.0 — 24/12/2026 — QR codes, Wi-Fi piégés, coffre et alarme sur Android

- **QR code** : lu par l'appareil photo ou dans une image, vérifié comme un message. Nguba montre où il mène et n'ouvre rien tout seul. Il reconnaît aussi les codes qui relient à un Wi-Fi, composent un numéro ou préparent un SMS ou un paiement.
- **Wi-Fi piégé** : à chaque Wi-Fi rejoint, ou sur demande, Nguba vérifie que les certificats, les adresses et une page témoin arrivent intacts. Une page d'inscription d'hôtel n'est pas prise pour une attaque.
- **Coffre** : photos et documents chiffrés (XChaCha20-Poly1305, clé protégée par Argon2id), relus en entier avant de proposer de supprimer les originaux, affichés sans capture d'écran possible, avec une sauvegarde chiffrée dans Documents. Un mot de passe oublié ne peut pas être retrouvé.
- **Alarme antivol** : sirène au maximum si le téléphone posé est déplacé ou débranché, jusqu'à son déverrouillage.

## 0.27.0 — 24/12/2026 — Arnaques et vols de comptes sur Android

- **Sites d'arnaque** : 380 000 faux sites connus (Phishing.Database, licence MIT) sont bloqués quand la protection réseau est active. Les vrais sites très visités ont été retirés de la liste, et un site bloqué à tort se rouvre d'un bouton.
- **Vérifier un message** : collez un SMS ou un lien, ou partagez-le avec Nguba depuis n'importe quelle application. Il reconnaît les sites connus, les adresses qui imitent une marque (Orange, MTN, WhatsApp, banques, livreurs), les demandes de code, les faux dépôts et les faux gains. Rien n'est ouvert, envoyé ni gardé.
- **Mes comptes** : applications qui peuvent lire l'écran, les SMS, les notifications ou le clavier, ou s'afficher par-dessus votre banque, avec un bouton qui ouvre le réglage pour retirer chaque droit.
- Les listes de familles et de sites se mettent à jour toutes seules une fois par jour.

## 0.26.0 — 24/12/2026 — Protection réseau et « Suis-je sur écoute ? » sur Android

- **Protection réseau** (désactivée par défaut, un bouton dans « Réseau ») : un VPN qui reste dans le téléphone note quelle application contacte quel serveur et refuse les serveurs des espions et des virus connus (5 295 serveurs). Les outils honnêtes de suivi sont signalés sans être coupés. Historique de 7 jours, gardé sur le téléphone et effaçable. Le contenu des connexions n'est jamais lu. Sur Android 8 et 9, le nom de l'application n'est pas connu. Un seul VPN à la fois : c'est une limite d'Android.
- **Sécurité de la connexion** : alerte sur un Wi-Fi sans mot de passe ou mal protégé (Android 12 et plus), et sur un relais (proxy) qui voit passer les connexions.
- **« Suis-je sur écoute ? »** : réunit logiciels espions connus, usage caché du micro et de la caméra, serveurs contactés, applications qui lisent l'écran ou invisibles, et réglages dangereux, avec une réponse claire. Codes pour vérifier les renvois d'appel. Les limites sont écrites : ni l'écoute chez l'opérateur, ni les fausses antennes, ni les espions les plus avancés ne se voient depuis une application.
- Six serveurs partagés avec des applications saines (mesure d'audience Umeng, démonstration de Google, tunnels et machines loués à tous) retirés de la liste des espions.

## 0.25.1 — 24/12/2026 — Moins de fausses alertes sur Android

- Nguba ne prend plus son propre installateur pour un virus : les règles intégrées sont compressées et les règles Android ne s'appliquent qu'aux fichiers Android. Le défaut touchait aussi la version Windows à venir.
- L'identifiant d'une application ne suffit plus à la dire espionne quand sa signature n'est pas celle de l'espion : certains copient l'identifiant de vraies applications (exemple : une application de yoga du Play Store).
- Les morceaux d'application (langue, écran, processeur) copiés par Xender et autres ne sont plus jugés seuls ; un fichier seulement « à surveiller » n'est plus signalé.
- Outils honnêtes de suivi ou d'antivol (Traccar, Find My Kids, Cerberus...) : signalés comme outils de suivi, plus comme logiciels espions.
- Menaces nommées en clair (« logiciel espion BadBazaar ») au lieu du nom technique de la règle. Après une mise à jour, les anciennes alertes sont revérifiées toutes seules.

## 0.25.0 — 24/12/2026 — Nguba pour Android

- **Application Android** (Android 8 et plus, téléphones 64 et 32 bits), bâtie sur le même noyau Rust que la version Windows : mêmes règles YARA signées, mêmes mises à jour, même quarantaine, mêmes modèles d'apprentissage pour les programmes Windows trouvés sur le téléphone.
- **Analyse des applications installées** : contenu de l'APK (code DEX, bibliothèques, applications cachées dans l'application), certificats, 181 familles malveillantes ou espionnes connues (654 identifiants, 485 certificats, 882 empreintes, 5 301 serveurs ; listes d'Echap, ESET, MVT, Amnesty International et PRODAFT) et 21 règles YARA pour Android (Telekom Security, Volexity, WithSecure, Sekoia.io), puis indices expliqués et additionnés : contrôle de l'écran, faux écrans, lecture des SMS, absence d'icône, code chiffré, imitation d'une marque, installation hors magasin. Les indices seuls ne donnent jamais « dangereuse ».
- **Surveillance** : chaque application est analysée dès son installation et chaque fichier dès son arrivée dans Téléchargements, avec une notification en cas de danger. Signatures et analyse rapide une fois par jour.
- **Comportements** : chaque allumage de la caméra ou du micro est noté, avec l'application probable, la durée et une alerte si elle n'est pas à l'écran ou si l'écran est éteint. Alerte aussi quand une application obtient un droit de contrôle (accessibilité, administration, notifications, SMS, clavier) ou envoie beaucoup de données en arrière-plan. Android ne donne pas le nom de l'application : Nguba le déduit avec l'accès aux données d'utilisation (Android 10 et plus pour les applications cachées).
- **Bilan du téléphone** noté de A à E : verrouillage, correctifs, débogage USB et sans fil, root, certificats ajoutés, droits spéciaux accordés.
- Tout est analysé sur le téléphone. Une application Android n'a pas accès aux autres programmes en cours : la surveillance des processus, le pare-feu et le Bouclier IA restent propres à Windows.

## 0.24.3 — 24/12/2026 — Aucune attaque rendue invisible

- La réduction des fausses alertes de la 0.24.2 laissait passer quatre formes d'attaque que la 0.24.1 signalait, sauf si un fichier-piège était touché. Elles sont de nouveau arrêtées : copie chiffrée déplacée par-dessus l'original, documents remplis de zéros, documents remplacés par du texte codé, copies chiffrées par un programme pendant qu'un autre efface les originaux.
- Mieux que la 0.24.1 : une copie chiffrée d'extension inconnue suivie de l'effacement de l'original est maintenant arrêtée, même si le travail est partagé entre deux programmes.
- 7-Zip et les autres logiciels d'archives restent sans alerte.
- Dix attaques simulées sont vérifiées à chaque modification du logiciel : une future réduction des alertes ne pourra plus les rendre invisibles sans être remarquée.

## 0.24.2 — 24/12/2026 — Beaucoup moins de fausses alertes

- **7-Zip n'est plus pris pour un rançongiciel.** La protection comptait tous les fichiers écrits par un programme, y compris ceux qu'il venait de créer : une décompression d'une cinquantaine de fichiers suffisait à arrêter 7-Zip et à le mettre en quarantaine. Elle suit maintenant qui a créé chaque fichier et ne compte que les fichiers *existants* modifiés, renommés ou effacés. Un fichier en cours d'écriture (encore rempli de zéros) n'est plus jugé « chiffré », `Cargo.lock` ou `yarn.lock` ne sont plus des extensions de rançongiciel, compresser des journaux ou renommer des photos `.jpeg` en `.jpg` ne déclenche plus rien.
- Les rançongiciels restent bloqués : réécriture sur place, copie chiffrée puis effacement de l'original (mieux reconnue qu'avant, même avec une extension inconnue), renommage en plusieurs étapes, fichier-piège modifié.
- **Nguba ne se met plus lui-même en quarantaine.** `nguba-service.exe` 0.24.1 contenait en clair des noms d'outils qu'il recherche et une règle communautaire le prenait pour Mimikatz. Ces noms et les signatures intégrées sont maintenant brouillés ou compressés, et l'exécutable 0.24.1 est reconnu par son empreinte. Les règles communautaires sont de nouveau contrôlées après chaque mise à jour du logiciel.
- **Un fichier restauré n'est plus repris** : sortir un fichier de quarantaine l'autorise (par son empreinte : modifié, il est de nouveau analysé). Nouvelle liste « Fichiers autorisés » dans l'écran Quarantaine, avec un bouton pour retirer l'autorisation ; commandes `nguba quarantine allowed` et `nguba quarantine disallow`.
- Un programme installé dans Program Files et mis en quarantaine par le service peut être restauré à sa place ; auparavant la restauration était refusée.
- Les programmes retenus à tort comme « rançongiciel arrêté » par l'apprentissage sont oubliés une fois à la mise à jour : sinon 7-Zip aurait été arrêté à chaque lancement pendant un an.
- Un fichier portant la signature valide d'un éditeur et accusé seulement par une règle communautaire est signalé, sans quarantaine automatique.
- Un simple changement d'attribut sur un fichier-piège (logiciels de sauvegarde ou de synchronisation) n'est plus pris pour une attaque.

## 0.24.1 — 22/12/2026 — Correctif de l'écran Quarantaine

- **« Erreur : Accès refusé (os error 5) »** dans l'écran Quarantaine : les fiches des fichiers isolés par le service n'étaient lisibles que par les administrateurs, et une seule suffisait à bloquer toute la page (l'accueil et l'assistant annonçaient en plus une quarantaine vide). Les fiches (nom, date, menace) sont maintenant lisibles par les utilisateurs, en lecture seule. Le contenu des fichiers isolés reste fermé.
- Installations existantes : le service corrige les droits des fiches déjà présentes à son démarrage. En attendant, les éléments protégés sont affichés avec les informations du journal au lieu d'une erreur.
- Les droits sont posés après vérification du fichier ouvert : un lien, une jonction ou un lien physique déposé dans la quarantaine est refusé.

## 0.24.0 — 21/12/2026 — Assistant vocal (façon « Jarvis »)

- **Assistant vocal**, désactivé par défaut et activable dans Réglages : dites « Nguba » puis votre question (« état de la protection », « lance une analyse rapide », « mets à jour les signatures », « quelles sont les dernières alertes », « explique la dernière alerte », « qu'y a-t-il en quarantaine », « qui est connecté à Internet », « y a-t-il une attaque », « isole ce programme », « coupe Internet », « ouvre le journal »…), ou cliquez sur le micro. Réponses à voix haute avec les voix françaises de Windows, conversation écrite dans la nouvelle vue « Assistant vocal », bulle de réponse sur les autres écrans, annonce de la fin d'une analyse lancée à la voix.
- **Tout en détail** : après chaque réponse, « détails » (ou « … en détail » dans la question) donne l'information complète : état complet (version, dossiers surveillés, signatures, alertes datées, réseau, bouclier), chaque alerte avec date, gravité, programme, commande, technique d'attaque, réaction de NGUBA et conseil, contenu de la quarantaine, anomalies réseau avec explications possibles sans danger et étapes à suivre.
- **100 % sur l'ordinateur** : le son est transcrit par whisper.cpp (licence MIT), jamais enregistré ni envoyé. Le modèle de transcription (« Précis » 190 Mo, recommandé, ou « Standard » 60 Mo) est téléchargé une fois depuis le dépôt officiel, à une révision figée, et son empreinte SHA-256 est vérifiée au téléchargement et à chaque chargement. Mesuré sur 42 phrases dites par des voix de synthèse : 88 % comprises avec « Précis », aucune commande déclenchée par une conversation ordinaire. Pendant que NGUBA parle, le micro ignore sa propre voix.
- **Voix du propriétaire (super admin)** : enregistrez votre voix (8 phrases) ; son empreinte (WeSpeaker, CC BY 4.0, calculée sur l'ordinateur) est gardée dans le dossier protégé de NGUBA, modifiable seulement en administrateur, sans aucune commande de retrait, et conservée à la désinstallation. Votre voix peut tout demander ; ce qui affaiblit la protection (la désactiver, rétablir Internet, débloquer un programme, sortir un fichier de quarantaine) demande votre confirmation puis l'autorisation administrateur de Windows, car une voix peut être imitée. Les autres voix n'obtiennent que des réponses simples et ne peuvent pas confirmer à votre place.
- Sans voix de propriétaire enregistrée, rien de ce qui affaiblit la protection n'est possible à la voix. Isoler un programme, couper Internet et lancer une analyse complète demandent toujours une confirmation (« confirme » ou un clic). Les programmes indispensables à Windows ne sont jamais isolés à la voix.
- Nouvelle commande `nguba voix-proprietaire definir|etat` (administrateur), utilisée par l'interface.

## 0.23.0 — 18/12/2026 — Second modèle d'apprentissage (SOREL-20M)

- **Second modèle d'apprentissage** entraîné sur SOREL-20M (Sophos-ReversingLabs), utilisé avec l'autorisation écrite de Sophos Limited : 810 arbres de décision (LightGBM) appris sur 1 247 028 programmes Windows vus pour la première fois entre janvier 2017 et novembre 2018 (seulement les caractéristiques publiées, aucun programme téléchargé). Il complète le modèle EMBER2024 (2023-2024) avec des familles plus anciennes, encore très répandues.
- Mesures sur 212 825 programmes plus récents, jamais vus à l'entraînement (à partir du 12 janvier 2019) : au seuil « suspect » (0,1 % de faux positifs), 94,7 % des programmes malveillants reconnus ; au seuil « très suspect » (0,01 %), 87,7 %.
- Caractéristiques « EMBER v2 » recalculées en Rust (`crates/nguba-ml/src/ember18.rs`) à l'identique de la bibliothèque LIEF 0.10.1 utilisée par Sophos : 0 différence sur 2 435 programmes sains, 6 000 programmes volontairement abîmés et les vecteurs publiés de SOREL.
- Score de risque : l'avis retenu est celui du modèle le plus inquiet, toujours limité à 30 points et plafonné avec les indices de structure. Faux positifs mesurés : 0 sur 2 435 programmes sains pour chacun des deux modèles ; sur 1 099 programmes sains compressés par UPX, SOREL en signale 2 au seuil « suspect », tous déjà signalés par EMBER2024 (aucun signalement en plus).
- « Analyser un programme » affiche l'avis de chaque modèle avec ses propres seuils. Crédits SOREL-20M et EMBER2024 ajoutés dans « À propos », NOTICE, README et manuel. Sophos est une marque déposée de Sophos Limited.

## 0.22.0 — 18/12/2026 — Bouclier contre les attaques par agents d'IA (ARTEX)

Réponse aux alertes du FBI (FLASH-20261113-001, 13/11/2026) et de Microsoft Threat Intelligence (5 et 25 novembre, 14 décembre 2026) sur ARTEX, cadre d'attaque automatisé piloté par des modèles d'IA, et plus largement sur les attaques menées par des agents d'IA.

- **Garde contre les attaques automatisées** (avec la garde anti-exploit) : rafale de commandes de reconnaissance à vitesse de machine (6 familles en 90 s : whoami, net, nltest, ipconfig, reg query, cmdkey...), balayage de plusieurs familles de secrets (clés SSH, identifiants cloud, mots de passe des navigateurs, .env, base SAM...), même outil relancé en boucle avec des paramètres qui changent, serveur Web ou base de données qui lance un shell (porte dérobée Web), dossiers et scripts aux noms d'« intentions » numérotées (`C:\ProgramData\zz9911probe`), scripts de démarrage et de stratégie de groupe, services de collecte (webhook.site, ngrok...), tunnels (Chisel, frp, SoftEther), outils de vol de tickets Kerberos (Mimikatz, Rubeus, DCSync). Les commandes passées par `cmd /c` sont rattachées au programme qui les donne : c'est lui qui est arrêté et mis en quarantaine (sauf s'il est signé ou fait partie de Windows).
- **Agents d'IA détournés** : une action dangereuse (désactiver l'antivirus, créer un compte, télécharger et exécuter, envoyer des secrets...) lancée par Claude Code, Codex, Aider, Gemini CLI... est arrêtée ; l'agent lui-même n'est jamais arrêté.
- **Agents d'IA installés** : inventaire des outils MCP et des réglages de Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Gemini CLI, Codex et Cline ; alerte (notification) à chaque outil ajouté ou réglage risqué (actions sans confirmation, programme lancé depuis Téléchargements, connexion non chiffrée, clé secrète en clair, consignes cachées).
- **Consignes cachées pour les IA** (« injection de prompt ») : vérification d'un fichier, d'un dossier de projet ou d'un texte avant de le confier à un agent (texte invisible en caractères Unicode « étiquettes », décodé et affiché ; caractères de largeur nulle ; commentaires HTML et texte masqué ; consignes en français et en anglais ; exfiltration par image Markdown ; fichiers de règles CLAUDE.md, AGENTS.md, .cursorrules).
- **Fichiers pièges** : fausse clé SSH, faux identifiants AWS, faux fichier de comptes et faux .env, cachés dans chaque profil (jamais à la place d'un vrai fichier, sous des noms qu'aucun logiciel réel ne lit). Leur ouverture par un programme est repérée (ETW Kernel-File) : alerte critique, et arrêt si le programme est non signé et installé dans un dossier d'utilisateur.
- **Essais de mots de passe en rafale** (journal de sécurité de Windows, événements 4625 et 4624) : force brute, pulvérisation sur plusieurs comptes, attaque distribuée, connexion réussie après des échecs (critique). L'adresse Internet de l'attaquant est bloquée 24 h au pare-feu ; jamais une adresse du réseau local.
- **Posture adaptative** : niveau de menace (normal, vigilance, alerte, siège) calculé à partir de toutes les alertes, qui décroît de moitié toutes les 20 minutes ; en vigilance la garde arrête aussi la gravité « haute », en alerte tout programme non signé qui ouvre un piège est arrêté, en siège l'isolement d'Internet est proposé (jamais automatique).
- **Apprentissage** : chaque programme arrêté pour une attaque ou qui a ouvert un piège est retenu un an par son chemin et son empreinte, et arrêté dès son lancement même sous un autre nom ; les adresses d'attaque sont retenues. Bouton « Oublier » en cas d'erreur (`nguba-service forget`).
- **Intelligence réseau** : programme inconnu, non signé ou mal placé qui appelle une API d'IA (DeepSeek, Claude, GPT, GLM, Grok, Kimi, Gemini, OpenRouter...) ou le revendeur cité par le FBI (xcai.pro) ; programme qui contacte un service de collecte, de tunnel ou un robot Telegram.
- **Rapport comportemental imprimable** du réseau et des applications : synthèse, toutes les alertes (réseau, applications, pièges, connexions), comportement de chaque application (risque, pays et ports contactés, alertes), domaines notables, appareils du réseau local, agents d'IA, posture et apprentissage, recommandations ; ouvert dans le navigateur avec un bouton « Imprimer » (ou PDF).
- Nouvelle vue **Bouclier IA** (alertes, agents d'IA, vérification de fichiers, apprentissage, rapport, tableau de couverture ARTEX, réglages) ; nouveaux réglages `agent_guard`, `decoys`, `logon_watch`, `auto_block_attackers`, `adaptive` (activés par défaut), options `--agent-guard`, `--decoys`, `--logon-watch`, `--auto-block`, `--adaptive` de `nguba-service configure`.
- Garde anti-exploit : la sauvegarde de la base SAM (`reg save HKLM\SAM`) est traitée comme un vol de mots de passe.
- Non testé sur un vrai Windows : ouverture des pièges par ETW, lecture du journal de sécurité, blocage au pare-feu, arrêt du programme donneur d'ordres.

## 0.21.0 — 13/12/2026 — Détection par apprentissage automatique

- **Modèle d'apprentissage** intégré au score de risque : 1 000 arbres de décision (LightGBM) entraînés sur 1,2 million de programmes Windows du jeu de données public EMBER2024 (licence Apache 2.0 ; seulement les caractéristiques publiées, aucun programme malveillant téléchargé). Il estime la probabilité qu'un exécutable soit malveillant à partir d'environ 2 500 caractéristiques (répartition des octets, chaînes, en-têtes, sections, fonctions importées et exportées, outils de compilation). Fonctionne hors ligne, environ 10 ms par programme ordinaire.
- Mesures sur 1 058 738 programmes jamais vus à l'entraînement (les 12 semaines les plus récentes d'EMBER2024) : au seuil « suspect » (0,1 % de faux positifs), 87 % des programmes 32 bits, 93 % des 64 bits et 89 % des programmes .NET malveillants reconnus ; au seuil « très suspect » (0,01 %), 74 %, 84 % et 71 %. Sur 4 868 malwares passés inaperçus de la plupart des antivirus à leur sortie : 37 % et 31 %.
- Le modèle ajoute au plus 30 points au score et ne décide pas seul : ses points sont limités quand le programme présente déjà des anomalies de structure (compression...). Banc `nguba evaluer` : 0 faux positif au score élevé sur 2 435 programmes sains et 249 programmes sains compressés par UPX ; le rapport indique aussi l'avis du modèle.
- La lecture des programmes reproduit celle de la bibliothèque `pefile` utilisée pour EMBER2024 : caractéristiques identiques sur 1 721 programmes de référence.

## 0.20.0 — 13/12/2026 — Détection et performance

- **Cache des verdicts** : un fichier sain déjà analysé avec les mêmes règles et inchangé depuis (taille, dates de modification et de changement, numéro de fichier) n'est plus relu. Seconde analyse d'un même dossier environ 150 fois plus rapide. Jamais utilisé par la protection en temps réel ; vidé à chaque changement de règles ; chaque verdict expire après 30 jours. Option `nguba scan --sans-cache`, réglage `verdict_cache`.
- **Banc d'évaluation** `nguba evaluer` : contrôles intégrés (EICAR et variantes, programmes construits pour imiter un logiciel malveillant), faux positifs sur des fichiers sains, taux de détection sur un corpus malveillant fourni à part, débit avec et sans cache, rapport Markdown.
- **Score de risque** : les indices dus à la compression d'un programme (section modifiable et exécutable, point d'entrée en fin de fichier, très peu d'imports) ne sont plus comptés trois fois. Programmes sains compressés par UPX au score élevé : 31 sur 32 avant, 0 après.
- **Carte du réseau** : relations entre les appareils eux-mêmes, déduites d'une écoute passive (requêtes ARP, découverte de services mDNS et SSDP, DHCP, noms NetBIOS et LLMNR, échanges visibles) ; disposition automatique, légende filtrable, fiche complète de chaque appareil au clic droit (noms, adresse MAC, système, services proposés et recherchés, ports ouverts, relations, première et dernière apparition).
- **Intelligence réseau** : balises à rythme irrégulier volontaire (« jitter » jusqu'à 50 %) ; nouvelle détection des déplacements latéraux (administration à distance de 3 machines du réseau ou plus en 10 minutes : partage Windows, RPC, WinRM, bureau à distance, SSH) ; noms de domaine attribués au programme qui les a demandés (suivi DNS du service), gravité ajustée selon la signature du programme.
- **Analyse des scripts exécutés** (AMSI) : PowerShell, VBScript, JScript, macros Office et .NET, analysés après désobfuscation par Windows (contournement de l'AMSI, téléchargement puis exécution en mémoire, injection, vol de mots de passe, suppression des sauvegardes...) et par les règles YARA ; arrêt du processus si le script est très dangereux.
- Non testé sur un vrai Windows : identité des fichiers du cache, suivi DNS par programme, analyse des scripts AMSI, filtre ARP de la capture.

## 0.19.0 — 11/12/2026 — Corrections de sécurité (tests d'intrusion)

- Mise à jour de l'application : chaque programme est lu une seule fois, vérifié puis installé à partir des mêmes octets (plus de substitution possible entre la vérification et l'installation) ; une version plus ancienne ou identique est refusée (pas de retour arrière) ; le nouveau service est lancé depuis `C:\Program Files\NGUBA`, jamais depuis le dossier de l'application.
- Coffre et quarantaine : le service refuse de suivre un lien ou une jonction glissé dans un chemin ; lecture, suppression et restauration vérifiées sur le fichier réellement ouvert.
- Quarantaine : un élément ne peut plus être restauré automatiquement dans un dossier de Windows ou des programmes.
- Élévation : l'outil est lancé directement (la fenêtre UAC affiche Nguba et non « Processeur de commandes Windows »), sa sortie revient par un canal privé au lieu d'un fichier dans `%TEMP%`, et chaque valeur est protégée (aucune valeur ne peut ajouter d'option).
- Règles : `include` interdit, délai maximal de 20 s par analyse (un fichier piégé ne peut plus geler la protection).
- Capture réseau : nom DNS de plus de 253 caractères refusé.
- 32 nouveaux tests d'intrusion automatisés (liens et jonctions, substitution pendant la mise à jour, retour arrière, faux élément de quarantaine, injection d'arguments, paquets de règles piégés, droits des dossiers et du processus du service, fichiers de capture, bannières et exécutables mal formés).

## 0.18.0 — 11/12/2026 — Arrêts expliqués et bases de signatures

- Arrêts et redémarrages expliqués d'après le journal de Windows (redémarrage demandé, Windows Update, coupure, écran bleu, plantage, arrêt forcé) ; plus de fausse alerte d'arrêt forcé.
- Plus aucune réaction ne tue un processus marqué critique par Windows.
- Vue « Bases de signatures » ; base communautaire YARA Forge (paquet « core ») filtrée par licence, score et essai sur des programmes sains.

## 0.17.0 — 10/12/2026 — Nouveau nom : Nguba

- CUBIC DEFENDER devient **Nguba** (« bouclier » en douala).
- Programmes : `nguba.exe`, `nguba-ui.exe`, `nguba-service.exe` ; service Windows `Nguba` ; dossiers `%ProgramData%\Nguba`, `%LOCALAPPDATA%\Nguba`, `C:\Program Files\NGUBA` (les anciens dossiers sont repris automatiquement).
- Documentation complète : mode d'emploi, guide d'installation, architecture, dossier UML, rapport de tests et de pentest, politique de confidentialité, présentation.
- Les dépôts GitHub gardent pour l'instant leur nom (`cubic-defender`, `cubic-defender-updates`).

## 0.16.0 — 10/12/2026 — Protection avancée

- Coffre de documents : copie de chaque version des documents (Documents, Bureau, Images, Musique, Vidéos ; 5 versions, 50 Mo par fichier, 5 Go au total), accessible seulement à SYSTEM et aux administrateurs.
- Récupération automatique après un rançongiciel arrêté ; restauration manuelle de n'importe quelle version (onglet Coffre, `protect vault-restore`, `protect vault-rollback`).
- Garde anti-exploit (ETW) : document piégé, suppression des sauvegardes, PowerShell caché, outils Windows détournés, vol de mots de passe, persistance, désactivation de l'antivirus ; onglet « Tester une commande ».
- Score de risque (0 à 100, expliqué) des nouveaux programmes ; bouton « Analyser un programme ».
- Vue « Protection avancée » (5 onglets) et voyant sur l'accueil.

## 0.15.0 — 10/12/2026 — Intelligence réseau

- Apprentissage du comportement normal de chaque programme (1 h), puis détection : adresse malveillante, port dangereux, balise, balayage du réseau, programme non signé dans un dossier temporaire, domaines générés, tunnel DNS, DNS dynamique, nouveau pays, port ou écoute.
- Explication de chaque anomalie en français (quoi, pourquoi, explications sans danger, que faire) avec la référence MITRE ATT&CK.
- Riposte simulée puis appliquée : blocage d'un programme ou d'une adresse, coupure d'Internet, isolement total, fin de l'isolement.

## 0.14.0 — 09/12/2026 — Finition vers la 1.0

- Nouveau logo, assistant de premier lancement, écran Réglages.
- Notifications Windows, icône près de l'horloge, démarrage avec Windows.
- Autoprotection du service (DACL, relance automatique, alerte d'arrêt anormal) ; service copié dans `Program Files`.
- Mise à jour de l'application signée et vérifiée.

## 0.13.1 — 09/12/2026

- Écran « À propos », mention du créateur dans les programmes, le README, NOTICE et les rapports.

## 0.13.0 — 09/12/2026 — Analyse réseau avancée

- Profils de scan (rapide, standard, complet, discret), vérifications de sécurité notées de A à E avec correction, historique et comparaison, appareils connus et alerte de nouvel appareil, traceroute, rapport d'audit HTML.

## 0.12.0 — 09/12/2026 — Confidentialité

- Trafic par programme, alertes « premier accès à Internet » et « fuite de données possible », programmes au démarrage (désactivation), historique caméra et micro, programmes non signés, blocage au pare-feu.

## 0.11.0 — 08/12/2026 — Antivirus complet

- Analyses rapide, complète et personnalisée en parallèle ; analyse planifiée avec rattrapage ; analyse automatique des clés USB et disques branchés.
- Mise en page stable (blocs de taille fixe), carte des menaces visuelle, recherche automatique des CVE après un scan.

## 0.10.0 — 08/12/2026

- Capture en direct, rafraîchissement automatique partout, recherche des CVE (NVD + catalogue KEV de la CISA).

## 0.9.1 — 08/12/2026

- Corrections : service pointant vers un dossier supprimé, programmes sans nom, en-têtes de tableaux fixes.

## 0.9.0 — 06/12/2026

- Tableau de bord de sécurité animé, niveau de sécurité sur 100.

## 0.8.0 — 06/12/2026

- Carte mondiale des menaces : géolocalisation hors ligne (DB-IP), opérateurs, listes de blocage.

## 0.7.0 — 05/12/2026

- Capture de paquets avec `pktmon` et analyse du trafic.

## 0.6.0 — 05/12/2026

- Services et versions, scan UDP, système d'exploitation probable.

## 0.5.0 — 05/12/2026

- Analyse réseau sur périmètre autorisé, journal d'audit.

## 0.4.1 — 04/12/2026

- Interface jamais figée au lancement, service en priorité basse.

## 0.4.0 — 04/12/2026

- Anti-rançongiciel : analyse comportementale, attribution ETW, arrêt du processus.

## 0.3.0 — 04/12/2026

- 1 240 règles ReversingLabs, mises à jour signées (Ed25519), installateur Windows, interface adaptée à la taille de l'écran.

## 0.2.0 — 04/12/2026

- Interface graphique (Tauri) avec trois thèmes : Cobalt, Graphite et violet, Clair.

## 0.1.0 — 04/12/2026

- Premier scanner en ligne de commande : moteur YARA-X, règle EICAR, quarantaine ; service de protection en temps réel.
