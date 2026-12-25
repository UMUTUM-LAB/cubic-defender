# Nguba pour Android : vie privée

En vigueur à partir de la version 1.0.0. *English version below.*

Responsable : METSIEM Éric Gabriel, créateur et éditeur de Nguba.

## En bref

Nguba travaille sur votre téléphone. Il n'y a ni compte, ni publicité, ni mesure d'utilisation, ni serveur qui reçoit vos données.

## Ce qui sort du téléphone

| Connexion | Quand | Ce qui est envoyé | Vers |
|---|---|---|---|
| Listes de menaces et avis de nouvelle version | une fois par jour, ou à votre demande | une demande de téléchargement | GitHub |
| Essai du réseau | quand vous rejoignez un Wi-Fi, ou à votre demande | une connexion sans contenu personnel | GitHub et Google |
| Questions de noms de sites | si vous activez la protection réseau | les noms demandés par vos applications, comme sans Nguba | les serveurs de noms de votre réseau |
| SMS de SOS | quand vous touchez « SOS » | votre message et, si vous l'avez choisi, votre position | les proches que vous avez choisis |
| Réponse au mot secret | quand un SMS contient votre mot secret | la position et la batterie du téléphone | le numéro qui a envoyé ce SMS |

Comme pour tout site visité, GitHub et Google voient l'adresse Internet de votre connexion.

## Ce que Nguba garde sur le téléphone

- Les résultats des analyses, les 300 dernières lignes du journal et vos réglages.
- Les serveurs contactés par chaque application, sur 7 jours, et les totaux par jour, sur 30 jours, si la protection réseau est active. Vous pouvez les effacer.
- Les utilisations de la caméra et du micro relevées.
- Le coffre et les mots de passe, chiffrés par votre mot de passe. Personne ne peut les ouvrir sans lui, l'éditeur compris.
- Les 12 dernières photos prises par l'alarme antivol, si vous avez activé cette option.

Un SMS vérifié n'est ni gardé, ni envoyé. Ces données sont dans la partie du téléphone réservée à Nguba, sauf les copies que vous faites vous-même. Désinstaller Nguba les efface ; Android peut proposer de les garder.

## Autorisations

Toutes sont facultatives. Sans l'une d'elles, seule la fonction concernée manque. L'application Nguba ne demande ni vos contacts, ni votre position, ni vos SMS, ni le micro. Les SMS et la position ne sont demandés que par le module « Nguba SMS », à part, qui n'a pas accès à Internet.

## Demander de l'aide

Le rapport du « Diagnostic » ne contient aucun nom d'application, de fichier, de site ou de personne, ni numéro, ni position. Il contient la marque, le modèle et la version d'Android. Il vous est montré en entier, et ne part que si vous le partagez.

Le rapport d'analyse en PDF, lui, contient des noms d'applications et de fichiers : ne le donnez qu'à une personne de confiance.

---

# Nguba for Android: privacy

In force from version 1.0.0. Published by METSIEM Éric Gabriel, creator of Nguba.

**In short.** Nguba works on your phone. There is no account, no advertising, no usage measurement, and no server that receives your data.

**What leaves the phone.** A download request to GitHub for the threat lists and the new-version notice, once a day. A connection without personal content to GitHub and Google to test a network. If you turn on network protection, the site names your apps ask for go to your network's name servers, as they do without Nguba. An SOS message, with your location if you chose so, goes to the people you selected. A reply to your secret word, with the location and battery level, goes to the number that sent it. GitHub and Google see the Internet address of your connection, as with any site you visit.

**What stays on the phone.** Scan results, the last 300 journal lines, your settings, servers contacted over 7 days and daily totals over 30 days if network protection is on, recorded camera and microphone use, the vault and the passwords (encrypted with your password, which nobody else can open), and the last 12 alarm photos if you turned that option on. A checked SMS is neither kept nor sent. Uninstalling Nguba erases all this, except the copies you made yourself; Android may offer to keep it.

**Permissions.** All are optional. The Nguba app asks for neither your contacts, your location, your SMS nor the microphone. Only the separate "Nguba SMS" module asks for SMS and location, and it has no Internet access.

**Asking for help.** The Diagnostics report contains no name of an app, file, site or person, no number and no location. It contains the brand, model and Android version. You see all of it, and it only leaves if you share it. The PDF scan report does contain names of apps and files: give it only to someone you trust.
