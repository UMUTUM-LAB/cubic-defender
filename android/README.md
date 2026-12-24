# Nguba pour Android

Une interface (Kotlin + page locale) posée sur le noyau Rust `crates/nguba-mobile`, qui réutilise `nguba-engine`.

```sh
export ANDROID_HOME=... ANDROID_NDK_HOME=...
tools/mobile/build_native.sh                  # noyau pour arm64-v8a, armeabi-v7a et x86_64
gradle -p android :app:assembleRelease -PparProcesseur   # une APK par processeur, signée si NGUBA_KEYSTORE et NGUBA_KEYSTORE_PASS sont définis
tools/mobile/essai_emulateur.sh app-debug.apk leurre-debug.apk   # essai de bout en bout par adb
node tools/mobile/apercu/captures.js dossier  # captures de l'interface avec des données inventées
```

- `app/` : l'application. `Noyau.kt` est le pont vers Rust, `Analyse.kt` les analyses, `Surveillance.kt` la garde permanente.
- `leurre/` : application factice sans code, qui demande les droits d'un cheval de Troie. Sert aux essais, jamais distribuée.
- Liste des logiciels espions : `python3 -I tools/mobile/build_indicators.py ioc.yaml AAAAMMJJNN crates/nguba-mobile/indicators/mobile-indicators.json`.
- Toute mise à jour doit être signée avec la même clé, sinon Android la refuse.
