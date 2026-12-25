# Nguba pour Android : dossier d'audit

Version 1.0.0. Ce dossier aide une personne extérieure à vérifier Nguba sans devoir tout redécouvrir. Il dit aussi ce qui n'est pas prouvé. Aucun audit extérieur n'a encore eu lieu.

## 1. Où est le code

| Partie | Dossier | Langage |
|---|---|---|
| Noyau mobile : analyse, coffre, mots de passe, messages, QR, listes | `crates/nguba-mobile` | Rust |
| Moteur commun avec Windows : règles YARA, quarantaine, listes signées, modèles | `crates/nguba-engine`, `crates/nguba-ml` | Rust |
| Application Android | `android/app/src/main/java` | Kotlin, sans bibliothèque tierce |
| Interface | `android/app/src/main/assets/ui` | HTML, CSS et JavaScript, sans bibliothèque tierce |
| Module « Nguba SMS » | `android/sms` | Kotlin |
| Applications d'essai, jamais distribuées | `android/leurre`, `android/banque` | Kotlin |

Le Kotlin appelle le Rust par JNI : toutes les entrées sont dans `crates/nguba-mobile/src/jni_api.rs`. Une panique du Rust y est arrêtée et rendue comme une erreur. L'interface appelle le Kotlin par un seul point, `Pont.appeler` dans `MainActivity.kt`.

## 2. Ce que Nguba protège, et contre qui

| Bien | Menace étudiée | Défense |
|---|---|---|
| Le contenu du coffre et des mots de passe | voleur qui a le téléphone, le fichier de sauvegarde ou une copie du stockage | XChaCha20-Poly1305, clé tirée du mot de passe par Argon2id (32 Mo, 3 passes), captures d'écran interdites, fermeture après une minute |
| Les listes de menaces | serveur de mise à jour piraté, réseau piégé | signature Ed25519 vérifiée avant usage, refus d'une version plus ancienne |
| L'application elle-même | copie modifiée | signature d'Android, contrôle du certificat (`own.rs`), empreinte publiée |
| Le noyau | fichier ou APK fabriqué pour l'attaquer | Rust, tailles bornées, arrêt des paniques |
| L'interface | nom d'application ou de fichier qui contient du code | tout nom est posé comme texte, jamais comme HTML ; politique de contenu (CSP) sans réseau ni code en ligne |
| Le module SMS | autre application qui voudrait envoyer un SMS ou lire la position | permission de niveau `signature` : seule une application signée par la même clé peut l'appeler |
| Les mots de passe remplis | faux site, application copiée | site exact ou paquet et certificat identiques, accord de l'utilisateur à chaque fois |

Hors de portée, et dit dans l'application : espion installé avec les droits du système, écoute chez l'opérateur, téléphone débridé contrôlé par un tiers, copie modifiée de Nguba qui mentirait sur elle-même.

## 3. Entrées non sûres à examiner d'abord

1. **APK et fichiers ZIP** : `apk.rs`, `manifest.rs` (Android binaire XML, bloc de signature).
2. **Listes téléchargées** : `sites.rs` (binaire), `indicators.rs` (JSON), `release.rs`, `bundle.rs` du moteur. Elles sont lues après contrôle de la signature.
3. **Fichiers du coffre, des mots de passe et des sauvegardes** : `vault.rs`, `passwords.rs`, `Sauvegarde.kt` (ZIP).
4. **Images de QR code** : `qr.rs`, et le décodeur d'images d'Android.
5. **Paquets DNS** : `guard.rs` et `GardeReseau.kt`, qui lisent ce qu'envoient toutes les applications.
6. **SMS et textes partagés** : `sms.rs`, `message.rs`.
7. **Intentions reçues** par `MainActivity` : elles ouvrent une page ou une vérification. Les actions d'essai (`essai_*`) n'existent que dans la version de développement (`FLAG_DEBUGGABLE`).

## 4. Formats chiffrés

**Clé scellée** (89 octets) : version (1), sel (16), nonce (24), clé de 32 octets chiffrée avec son sceau (48). La clé qui la scelle vient d'Argon2id 1.3, 32 Mio, 3 passes, 1 voie.

**Fichier du coffre** : marque `NGCOFFRE`, clé scellée, préfixe de nonce (19), puis morceaux de 64 Kio en mode « flux » de XChaCha20-Poly1305 : retirer, déplacer ou couper un morceau est détecté. Le nom et la date du fichier sont chiffrés aussi.

**Mots de passe** : marque `NGMOTSPA`, clé scellée, nonce, puis la liste en JSON chiffrée d'un bloc.

**Empreinte** : la clé est gardée par le magasin de clés d'Android, utilisable seulement après une empreinte, et annulée si une empreinte est ajoutée.

**Listes** : fichier et signature Ed25519 séparée. La clé publique est dans le code. La clé privée n'est pas dans le dépôt.

Points à discuter avec un auditeur : la taille minimale du mot de passe du coffre (6 caractères) laisse à l'utilisateur la responsabilité d'en choisir un solide, et 32 Mio est un compromis pour les petits téléphones.

## 5. Autorisations

| Autorisation | Usage | Facultative |
|---|---|---|
| `QUERY_ALL_PACKAGES` | lister les applications à analyser | non |
| `MANAGE_EXTERNAL_STORAGE` | analyser les fichiers | oui |
| `PACKAGE_USAGE_STATS` | nommer l'application qui utilise la caméra | oui |
| `INTERNET` et état du réseau | listes, essai du réseau, DNS | non |
| VPN local | protection réseau, urgence | oui |
| `CAMERA` | QR code, photo du voleur | oui |
| `REQUEST_INSTALL_PACKAGES` | module SMS, APK vérifiée ; Android demande toujours confirmation | oui |
| `REQUEST_DELETE_PACKAGES` | bouton « Désinstaller » ; Android demande toujours confirmation | oui |
| Services au premier plan, démarrage, notifications | surveillance et alertes | oui |
| Filtrage des appels, saisie automatique, empreinte | fonctions du même nom | oui |

Module SMS : `RECEIVE_SMS`, `SEND_SMS`, position (aussi en arrière-plan), et `READ_PHONE_STATE` sur Android 8.0 seulement, qui l'exige pour envoyer un SMS. Il ne déclare pas `INTERNET`. L'accessibilité et la lecture des notifications ne sont demandées par aucune des deux applications.

## 6. Refaire l'APK et les essais

```
cargo test -p nguba-mobile
ANDROID_NDK_HOME=… tools/mobile/build_native.sh
gradle -p android :app:assembleDebug :app:lintDebug
cargo run --release -p nguba-mobile --example analyser -- FICHIER.apk
tools/mobile/essai_emulateur.sh APP.apk LEURRE.apk captures SMS.apk BANQUE.apk
```

La clé de signature n'est pas publiée : une APK refaite a le même contenu, avec une autre signature. La construction à l'octet près n'a pas été vérifiée.

Chaque modification passe par GitHub Actions (`.github/workflows/android.yml`) : essais du noyau, contrôle du code par Lint, puis essai de bout en bout sur Android 8, 11, 15 et 16 : application factice inquiétante, fichier EICAR, faux certificats, blocage DNS, coupure d'urgence, SMS, appels, coffre, mots de passe, alerte de banque, et aucune fausse alerte sur les applications du système.

## 7. Dépendances

Kotlin : la bibliothèque standard seulement. Rust : environ 240 bibliothèques, fixées par `Cargo.lock`. Leurs licences sont MIT, Apache 2.0, BSD, ISC, Zlib, Unicode, Unlicense ou CC0 ; aucune licence GPL.

Liste et licences : `cargo tree -p nguba-mobile -e normal --prefix none --format "{p} {l}"`. Failles connues : `cargo audit`.

Contrôle du 25 décembre 2026 : `wasmtime` (moteur des règles YARA) et `serde_json` ont été mis à jour pour corriger 20 failles connues. Une alerte reste, RUSTSEC-2026-0620 (`curve25519-dalek`) : elle ne concerne que les processeurs x86 avec AVX-512 et un compilateur « nightly », que Nguba n'utilise pas. Une version retirée par ses auteurs reste aussi, `ecdsa` 0.17.0, apportée par `yara-x`.

## 8. Ce qui n'est pas prouvé

- Sur de vrais téléphones : photo du voleur, force de la sirène, filtrage d'un vrai appel, envoi du SOS par un vrai opérateur, ouverture par empreinte, remplissage dans un vrai navigateur, sauvegarde vers Google Drive, clé USB, alerte avec de vraies applications de banque, lecteur d'écran TalkBack de bout en bout.
- Le taux de détection sur un grand ensemble de virus Android récents n'a pas été mesuré.
- Aucun essai par données aléatoires (« fuzzing ») n'est automatisé sur les lecteurs de la partie 3. C'est la première chose que nous conseillons à un auditeur.
- Une application qui utilise directement une adresse chiffrée ou son propre DNS chiffré échappe à la protection réseau.

## 9. Signaler une faille

Suivez `SECURITY.md`, à la racine du dépôt. Merci de ne pas publier une faille avant qu'une correction soit disponible.
