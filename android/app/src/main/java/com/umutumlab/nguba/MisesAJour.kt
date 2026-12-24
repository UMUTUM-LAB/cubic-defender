package com.umutumlab.nguba

import java.io.ByteArrayOutputStream
import java.io.FileNotFoundException
import java.io.IOException
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/** Télécharge les signatures ; le noyau refuse tout paquet non signé par Nguba. */
object MisesAJour {
    private const val BASE = "https://raw.githubusercontent.com/UMUTUM-LAB/cubic-defender-updates/main/"
    private const val MAX = 48 * 1024 * 1024

    private fun telecharger(nom: String): ByteArray {
        val c = URL(BASE + nom).openConnection() as HttpsURLConnection
        c.connectTimeout = 15_000
        c.readTimeout = 30_000
        c.setRequestProperty("User-Agent", "Nguba")
        try {
            if (c.responseCode == 404) throw FileNotFoundException(nom)
            if (c.responseCode != 200) throw IOException("réponse ${c.responseCode} du serveur")
            val out = ByteArrayOutputStream()
            val tampon = ByteArray(64 * 1024)
            c.inputStream.use {
                while (true) {
                    val n = it.read(tampon)
                    if (n < 0) break
                    out.write(tampon, 0, n)
                    if (out.size() > MAX) throw IOException("fichier trop gros")
                }
            }
            return out.toByteArray()
        } finally {
            c.disconnect()
        }
    }

    /** Télécharge `nom` seulement si sa signature a changé depuis la dernière fois. */
    private fun verifier(nom: String, installer: (ByteArray, String) -> String) {
        val sig = String(telecharger("$nom.sig")).trim()
        if (sig == Memoire.signature(nom)) return
        NgubaApp.noyauMisAJour(Noyau.objet(installer(telecharger(nom), sig)))
        Memoire.retenirSignature(nom, sig)
    }

    /** Renvoie une phrase à afficher. Ne pas appeler sur le fil d'affichage. */
    @Synchronized fun chercher(): String {
        val avant = NgubaApp.noyau().getString("fingerprint")
        verifier("rules-bundle.json", Noyau::installerRegles)
        try {
            verifier("mobile-indicators.json", Noyau::installerIndicateurs)
        } catch (e: FileNotFoundException) {
            // Pas encore de liste plus récente que celle de l'application.
        }
        Memoire.derniereMaj = System.currentTimeMillis()
        if (NgubaApp.noyau().getString("fingerprint") == avant) return "Signatures déjà à jour"
        Memoire.journal("ok", "Signatures mises à jour", "${NgubaApp.noyau().getInt("rules")} règles chargées")
        return "Nouvelles signatures installées"
    }
}
