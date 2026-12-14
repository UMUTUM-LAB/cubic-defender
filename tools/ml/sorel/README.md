# Variante SOREL-20M (préparation, ne pas distribuer)

Les conditions de SOREL-20M (Sophos / ReversingLabs) interdisent de distribuer
des œuvres dérivées. Le modèle entraîné ici **n'est ni intégré à Nguba ni
publié** tant que Sophos n'a pas donné son accord écrit. Ce dossier ne contient
que nos propres scripts ; aucune donnée ni aucun modèle SOREL.

## Ce qui est prêt

- `crates/nguba-ml/src/ember18.rs` : extracteur Rust des 2381 caractéristiques
  « EMBER v2 » telles que Sophos les a calculées pour SOREL-20M.
  Sophos a utilisé EMBER avec **LIEF 0.10.1** (et non 0.9) : les fonctions
  exportées y sont hachées sous la forme `str(Function)` (« nom - 0xadresse »).
- Vérifications :
  - 2 programmes sains présents dans SOREL : vecteur Rust = vecteur de Sophos ;
  - 3 000 fichiers communs EMBER 2018 / SOREL : calcul des vecteurs identique
    (hors fonctions importées/exportées, calculées par une autre version de LIEF) ;
  - 2 435 programmes sains : identique à LIEF 0.10.1 (référence `ember18_ref.py`) ;
  - 6 000 fichiers abîmés exprès (`mutate.py`) : identique à LIEF 0.10.1.

## Refaire

1. LIEF 0.10.1 : paquets conda-forge `liblief-0.10.1` et `py-lief-0.10.1` (py38),
   Python 3.8 avec numpy.
2. `sorel_stream.py` : lecture des vecteurs dans `ember_features/data.mdb` (S3)
   sans tout télécharger ; `train_sorel.py` : LightGBM.
3. `ember18_ref.py vecfiles` (référence) et `nguba-ml-tool ember18` (Rust),
   puis `cmp18.py` / `cmpmut.py`.

Mesures du modèle (période de test SOREL, 212 825 programmes) : AUC 0,9984 ;
94,7 % détectés à 0,1 % de fausses alertes ; 87,7 % à 0,01 %.
