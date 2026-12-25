pluginManagement {
    repositories {
        google()
        // Miroir de Maven Central tenu par Google : Maven Central refuse parfois (erreur 429).
        maven("https://maven-central.storage-download.googleapis.com/maven2")
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories {
        google()
        // Miroir de Maven Central tenu par Google : Maven Central refuse parfois (erreur 429).
        maven("https://maven-central.storage-download.googleapis.com/maven2")
        mavenCentral()
    }
}
rootProject.name = "nguba"
include(":app", ":sms", ":leurre", ":banque")
