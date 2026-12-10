# Documentation de Nguba

Nguba (« bouclier » en douala ; anciennement CUBIC DEFENDER) est un logiciel de sécurité pour Windows : antivirus, analyse réseau sur périmètre autorisé et protection de la vie privée.

| Document | Pour qui | Source |
|---|---|---|
| Mode d'emploi | Tous les utilisateurs | [manuel-utilisateur.md](manuel-utilisateur.md) |
| Guide d'installation | Utilisateurs, administrateurs | [installation.md](installation.md) |
| Présentation (diaporama) | Partenaires, clients, financeurs | [outils/presentation.py](outils/presentation.py) |
| Rapport de tests et de pentest | Équipe, auditeurs | [rapport-tests-pentest.md](rapport-tests-pentest.md) |
| Architecture technique | Développeurs | [architecture.md](architecture.md) |
| Dossier UML | Développeurs | [uml/](uml/README.md) |
| Politique de confidentialité | Tous | [confidentialite.md](confidentialite.md) |
| Politique de sécurité | Chercheurs en sécurité | [../SECURITY.md](../SECURITY.md) |
| Journal des modifications | Tous | [../CHANGELOG.md](../CHANGELOG.md) |

## Produire les versions Word, PDF et PowerPoint

```
python3 docs/outils/construire.py --sortie <dossier>
```

Il faut `pandoc`, LibreOffice (`soffice`), Python avec `python-docx` et `python-pptx`, et Node.js avec Playwright (Chromium) pour les PDF et les images des diagrammes.

## Changer le nom du produit

Le nom affiché vient de [produit.json](produit.json) (`nom`, `nom_majuscules`). Pour un futur changement de nom, renseignez aussi `remplacements` (ancien texte → nouveau texte, par exemple les noms de programmes) : le script les applique à tous les documents, diagrammes et au diaporama au moment de la production, sans toucher aux sources.

Les captures d'écran (`images/`) ont été prises avant le changement de nom et montrent encore l'ancien logo. Elles se refont avec le kit de captures du projet (`outils-captures/`).
