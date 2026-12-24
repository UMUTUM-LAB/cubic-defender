// « Nguba SMS » : module facultatif, installé à part. Play Protect peut refuser une
// application venue d'Internet qui lit les SMS : Nguba reste ainsi installable sans lui.
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val version = Regex("""(?m)^version = "(\d+)\.(\d+)\.(\d+)"""")
    .find(rootDir.resolve("../Cargo.toml").readText())!!.groupValues.drop(1).map { it.toInt() }

android {
    namespace = "com.umutumlab.nguba.sms"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.umutumlab.nguba.sms"
        minSdk = 26
        targetSdk = 35
        versionName = version.joinToString(".")
        versionCode = version[0] * 1_000_000 + version[1] * 1_000 + version[2]
    }
    // Même clé que Nguba : c'est elle qui autorise le lien entre les deux.
    val cle = System.getenv("NGUBA_KEYSTORE")
    if (cle != null) {
        signingConfigs.create("nguba") {
            storeFile = file(cle)
            storePassword = System.getenv("NGUBA_KEYSTORE_PASS")
            keyAlias = "nguba"
            keyPassword = System.getenv("NGUBA_KEYSTORE_PASS")
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.findByName("nguba")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    // Icône et couleurs de Nguba.
    sourceSets["main"].res.srcDir("../app/src/main/res")
    dependenciesInfo { includeInApk = false }
}
