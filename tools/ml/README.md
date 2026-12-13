# Entraînement du modèle d'apprentissage (crate `nguba-ml`)

Aucun programme malveillant n'est téléchargé : seulement les caractéristiques
publiées du jeu de données EMBER2024 (licence Apache 2.0).

1. Télécharger les archives `Win32_*`, `Win64_*`, `Dot_Net_*` et `challenge.zip`
   depuis https://huggingface.co/datasets/joyce8/EMBER2024 (environ 23 Go).
2. Convertir en vecteurs avec le code Rust de NGUBA (même code qu'à l'analyse) :
   `unzip -p Win64_train.zip | nguba-ml-tool vectorize /data/vec/win64_train -`
   (option `--every N` pour ne garder qu'une ligne sur N). Résultat : `.x`
   (f32, `vector::DIM` valeurs par ligne), `.y` (étiquettes), `.meta.jsonl`.
3. Entraîner : `python3 train.py /data/model/m1 1000` (LightGBM ≥ 4.7, environ
   10 Go de mémoire pour 1,2 million de lignes). Le script mesure le taux de
   détection aux seuils de 1 %, 0,1 % et 0,01 % de faux positifs sur les 12
   dernières semaines d'EMBER2024.
4. Copier le modèle : `gzip -9 -c m1.txt > crates/nguba-ml/model/model.txt.gz`
   et reporter seuils et mesures dans `crates/nguba-ml/model/meta.json`.
5. Vérifier : `nguba-ml-tool score-x m1.txt <fichier.x> 3000` doit donner les
   mêmes probabilités que LightGBM ; `nguba evaluer --sains <dossiers>` sur des
   programmes sains (et des copies compressées par UPX).

Contrôle de la lecture PE : `ref_pefile.py` calcule les caractéristiques avec
`pefile` (référence d'EMBER2024), `compare.py` et `compare2.py` les comparent
à celles calculées en Rust (`nguba-ml-tool extract`).

Toute modification de `crates/nguba-ml/src/vector.rs` ou `raw.rs` impose de
refaire les étapes 2 à 5 et d'augmenter `vector::LAYOUT_VERSION`.
