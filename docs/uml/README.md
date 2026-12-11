---
title: "Nguba — Dossier UML"
subtitle: "Version 0.17.0 — 10 décembre 2026"
author: "METSIEM Éric Gabriel"
lang: fr
---

# Contenu du dossier

Chaque diagramme existe sous trois formes :

- `*.puml` : source PlantUML, à ouvrir avec n'importe quel outil PlantUML (extension VS Code, plantuml.jar, serveur PlantUML) ;
- `*.svg` : rendu vectoriel, net à toutes les tailles ;
- `*.png` : image prête à insérer dans un document.

Les rendus SVG et PNG sont produits par `generer_uml.py` (sans outil externe), à partir du nom défini dans `docs/produit.json`. Pour tout régénérer : `python3 docs/outils/construire.py`.

| Diagramme | Ce qu'il montre |
|---|---|
| Cas d'utilisation | Ce que l'utilisateur, l'administrateur, le service et les services externes peuvent faire |
| Composants | Les trois programmes, les huit bibliothèques et leurs dépendances |
| Déploiement | Où chaque programme s'exécute, avec quels droits, et où sont les données |
| Classes | Les types principaux du moteur, de la surveillance, du réseau, des mises à jour et de l'intelligence réseau |
| Séquence : analyse et quarantaine | Analyse lancée depuis l'interface, puis restauration |
| Séquence : temps réel | Nouveau fichier écrit dans un dossier surveillé |
| Séquence : mises à jour signées | Règles (automatique) et application (à la demande) |
| Séquence : rançongiciel et restauration | Détection, arrêt du processus, restauration depuis le coffre |
| Séquence : scan réseau et périmètre | Contrôle du périmètre et journal d'audit avant toute action réseau |

# Cas d'utilisation

![Cas d'utilisation](cas-utilisation.png)

# Composants

![Composants](composants.png)

# Déploiement

![Déploiement](deploiement.png)

# Classes

![Classes](classes.png)

# Séquence : analyse et quarantaine

![Analyse et quarantaine](sequence-analyse-quarantaine.png)

# Séquence : protection en temps réel

![Temps réel](sequence-temps-reel.png)

# Séquence : mises à jour signées

![Mises à jour](sequence-mises-a-jour.png)

# Séquence : rançongiciel arrêté puis fichiers restaurés

![Rançongiciel](sequence-rancongiciel-restauration.png)

# Séquence : scan réseau avec contrôle du périmètre

![Scan réseau](sequence-scan-reseau-perimetre.png)
