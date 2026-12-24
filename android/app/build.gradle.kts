import org.gradle.api.file.DirectoryProperty
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.TaskAction

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Même numéro de version que le noyau Rust.
val version = Regex("""(?m)^version = "(\d+)\.(\d+)\.(\d+)"""")
    .find(rootDir.resolve("../Cargo.toml").readText())!!.groupValues.drop(1).map { it.toInt() }

android {
    namespace = "com.umutumlab.nguba"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.umutumlab.nguba"
        minSdk = 26
        targetSdk = 35
        versionName = version.joinToString(".")
        versionCode = version[0] * 1_000_000 + version[1] * 1_000 + version[2]
    }
    // Clé de signature hors du dépôt : sans elle, l'APK « release » n'est pas signée.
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
    // Le noyau est compilé par tools/mobile/build_native.sh.
    sourceSets["main"].jniLibs.srcDir(rootDir.resolve("../target/android-libs"))
    packaging { jniLibs { useLegacyPackaging = true } }
    // `-PparProcesseur` : une APK plus légère par type de processeur.
    splits.abi {
        isEnable = project.hasProperty("parProcesseur")
        reset()
        include("arm64-v8a", "armeabi-v7a")
        isUniversalApk = false
    }
    dependenciesInfo { includeInApk = false }
    lint { disable += listOf("QueryAllPackagesPermission", "ScopedStorage") }
}

/** Joint le module « Nguba SMS » à l'APK : Nguba l'installe à la demande, avec l'accord d'Android. */
abstract class JoindreModule : DefaultTask() {
    @get:InputDirectory abstract val source: DirectoryProperty
    @get:OutputDirectory abstract val cible: DirectoryProperty

    @TaskAction fun joindre() {
        val apk = source.get().asFile.listFiles()!!.single { it.extension == "apk" }
        apk.copyTo(cible.get().file("nguba-sms.apk").asFile, overwrite = true)
    }
}

androidComponents.onVariants { v ->
    val nom = v.name.replaceFirstChar(Char::uppercase)
    val t = tasks.register<JoindreModule>("joindreModule$nom") {
        dependsOn(":sms:assemble$nom")
        source.set(rootDir.resolve("sms/build/outputs/apk/${v.name}"))
    }
    v.sources.assets?.addGeneratedSourceDirectory(t, JoindreModule::cible)
}
