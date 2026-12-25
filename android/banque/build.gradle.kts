// Fausse banque pour les essais : un écran vide au nom reconnu par Nguba. Jamais distribuée.
plugins { id("com.android.application") }

android {
    namespace = "com.exemple.banque"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.exemple.banque"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1"
    }
}
