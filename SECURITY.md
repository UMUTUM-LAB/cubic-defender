# Politique de sécurité de Nguba

## Versions suivies

| Version | Corrections de sécurité |
|---|---|
| Dernière version publiée | oui |
| Versions précédentes | non : mettez à jour (Réglages › Mise à jour de l'application) |

## Signaler une vulnérabilité

Merci de **ne pas ouvrir de ticket public** pour une faille de sécurité.

Utilisez le signalement privé de GitHub : onglet **Security** du dépôt
`UMUTUM-LAB/cubic-defender`, puis **Report a vulnerability**. Indiquez :

- la version concernée (écran À propos, ou `nguba info`) ;
- la description du problème et son impact (par exemple : élévation de privilèges, contournement de la détection, mise à jour malveillante) ;
- les étapes pour le reproduire, idéalement sur une machine virtuelle Windows propre ;
- si vous le souhaitez, le nom sous lequel vous voulez être remercié.

Engagements de l'éditeur :

- accusé de réception sous 7 jours ;
- première évaluation de la gravité sous 14 jours ;
- correctif ou mesure de contournement sous 90 jours pour une faille grave, avec publication coordonnée ;
- remerciements publics dans le journal des modifications, sauf demande contraire.

## Périmètre

Sont concernés : les trois programmes, le service Windows, l'installateur, la chaîne de mise à jour (règles et application) et le dépôt de mises à jour.

Ne sont pas des vulnérabilités au sens de cette politique : un virus non détecté (signalez-le comme faux négatif dans un ticket normal), un faux positif, et les limites documentées dans `docs/rapport-tests-pentest.md` (absence de pilote noyau notamment).

## Recherche de bonne foi

Les recherches menées de bonne foi, sur vos propres machines, dans le respect de cette politique, ne feront l'objet d'aucune action de la part de l'éditeur. N'analysez jamais des systèmes qui ne vous appartiennent pas.
