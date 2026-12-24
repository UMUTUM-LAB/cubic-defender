// Application factice pour les essais : elle demande les mêmes droits qu'un
// cheval de Troie bancaire et allume caméra et micro en arrière-plan quelques
// secondes, sans rien enregistrer ni envoyer. Jamais distribuée.
plugins { id("com.android.application") }

android {
    namespace = "com.exemple.leurre"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.exemple.leurre"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1"
    }
}
