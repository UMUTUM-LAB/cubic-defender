# Nguba pour Android

Une interface (Kotlin + page locale) posée sur le noyau Rust `crates/nguba-mobile`, qui réutilise `nguba-engine`.

```sh
export ANDROID_HOME=... ANDROID_NDK_HOME=...
tools/mobile/build_native.sh                  # noyau pour arm64-v8a, armeabi-v7a et x86_64
gradle -p android :app:assembleRelease -PparProcesseur   # une APK par processeur, signée si NGUBA_KEYSTORE et NGUBA_KEYSTORE_PASS sont définis
tools/mobile/essai_emulateur.sh app-debug.apk leurre-debug.apk captures sms-debug.apk   # essai de bout en bout par adb
node tools/mobile/apercu/captures.js dossier  # captures de l'interface avec des données inventées
```

- `app/` : l'application. `Noyau.kt` est le pont vers Rust, `Analyse.kt` les analyses, `Surveillance.kt` la garde permanente.
- `Comportements.kt` : caméra, micro, nouveaux droits et envois en arrière-plan ; le verdict vient de `behavior.rs`.
- `Reseau.kt` et `GardeReseau.kt` : protection réseau. Un VPN local ne reçoit que les questions DNS (lues et fabriquées par `network.rs`), note qui les pose et refuse les serveurs connus ; sécurité du Wi-Fi.
- `message.rs` et `sites.rs` : liens et messages douteux, sites d'arnaque (`tools/mobile/build_sites.py`) ; `guard.rs` : droits qui permettent de voler un compte.
- « Suis-je sur écoute ? » : faits réunis par `Telephone.kt`, réponse de `wiretap.rs`.
- `sms/` : « Nguba SMS », module facultatif sans accès à Internet, seul à lire les SMS et la position. Joint à l'APK de Nguba (`ModuleJoint.kt`) et relié par une permission de signature (`Distance.kt`, `sms.rs`).
- `Appels.kt` et `calls.rs` : filtrage des appels ; `Alarme.kt`, `Sirene.kt`, `Photo.kt` : alarme antivol.
- `leurre/` : application factice qui demande les droits d'un cheval de Troie et allume caméra et micro en arrière-plan, sans rien garder. Sert aux essais, jamais distribuée.
- Familles malveillantes connues : `python3 -I tools/mobile/build_indicators.py DOSSIER_DES_DEPOTS AAAAMMJJNN crates/nguba-mobile/indicators/mobile-indicators.json`.
- Toute mise à jour doit être signée avec la même clé, sinon Android la refuse.

## APK sur la page de téléchargement

La clé de signature n'est pas sur GitHub. Pour chaque version Android :

1. fabriquer et signer les APK, puis les déposer dans `cubic-defender-updates`, dossier `android/VERSION/` ;
2. mettre à jour `apk-signees.txt` : commit et dossier de dépôt, empreintes ;
3. publier une version sur GitHub : `.github/workflows/apk-release.yml` vérifie les empreintes et le certificat, puis ajoute les APK à la page.
