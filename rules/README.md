# Règles de détection

Tout ce dossier est compilé dans les exécutables (règles de base) **et** publié
comme paquet de mise à jour signé.

| Dossier | Contenu | Licence |
|---|---|---|
| `nguba/` | Règles propres à NGUBA (dont EICAR) | Apache 2.0 |
| `third_party/reversinglabs/` | Règles ReversingLabs (rançongiciels, chevaux de Troie...) | MIT |
| `third_party/android/` | Applications Android malveillantes (Telekom, Volexity, WithSecure, Sekoia.io) | MIT, BSD, DRL 1.1 |

`VERSION` : numéro du jeu de règles (AAAAMMJJNN). **À augmenter à chaque
modification**, sinon les PC déjà installés ne prendront pas la mise à jour.

N'ajoutez ici que des règles sous licence permissive (MIT, BSD, Apache 2.0...).
