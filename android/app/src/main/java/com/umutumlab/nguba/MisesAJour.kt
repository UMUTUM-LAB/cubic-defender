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

    /** Serveur débordé un instant (erreur 5xx) : un second essai suffit presque toujours. */
    private fun telecharger(nom: String): ByteArray = try {
        demander(nom)
    } catch (e: Occupe) {
        Thread.sleep(3000)
        demander(nom)
    }

    private class Occupe(m: String) : IOException(m)

    private fun demander(nom: String): ByteArray {
        val c = URL(BASE + nom).openConnection() as HttpsURLConnection
        c.connectTimeout = 15_000
        c.readTimeout = 30_000
        c.setRequestProperty("User-Agent", "Nguba")
        try {
            if (c.responseCode == 404) throw FileNotFoundException(nom)
            if (c.responseCode >= 500) throw Occupe("réponse ${c.responseCode} du serveur")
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

    /** Le serveur répond-il ? Ne demande qu'une signature de quelques octets. */
    fun joignable() = runCatching { demander("rules-bundle.json.sig") }.isSuccess

    /** Télécharge `nom` seulement si sa signature a changé depuis la dernière fois. */
    private fun verifier(nom: String, installer: (ByteArray, String) -> String) {
        val sig = String(telecharger("$nom.sig")).trim()
        if (sig == Memoire.signature(nom)) return
        NgubaApp.noyauMisAJour(Noyau.objet(installer(telecharger(nom), sig)))
        Memoire.retenirSignature(nom, sig)
    }

    /** Avis de nouvelle version de Nguba : l'utilisateur choisit de la télécharger ou non. */
    private fun chercherVersion() {
        val avis = try {
            Noyau.lire(Noyau.nouvelleVersion(telecharger("nguba-android.json"), String(telecharger("nguba-android.json.sig")).trim()))?.toString() ?: ""
        } catch (e: FileNotFoundException) {
            ""
        }
        if (avis.isNotEmpty() && avis != Memoire.nouvelleVersion) org.json.JSONObject(avis).let {
            Alertes.prevenir(NgubaApp.instance, "version", "Nguba ${it.getString("version")} est disponible", it.getString("notes").ifEmpty { "Touchez pour voir." }, "accueil", Alertes.INFOS)
        }
        Memoire.nouvelleVersion = avis
    }

    /** Renvoie une phrase à afficher. Ne pas appeler sur le fil d'affichage. */
    @Synchronized fun chercher(): String {
        fun etat() = NgubaApp.noyau().let { it.getString("fingerprint") + it.getLong("sites_version") }
        val avant = etat()
        verifier("rules-bundle.json", Noyau::installerRegles)
        for ((nom, installer) in listOf("mobile-indicators.json" to Noyau::installerIndicateurs, "sites-arnaque.bin" to Noyau::installerSites)) try {
            verifier(nom, installer)
        } catch (e: FileNotFoundException) {
            // Pas de liste plus récente que celle de l'application.
        }
        runCatching(::chercherVersion)
        Memoire.derniereMaj = System.currentTimeMillis()
        if (etat() == avant) return "Listes de menaces déjà à jour"
        Memoire.journal("ok", "Listes de menaces mises à jour", NgubaApp.noyau().let { "${it.getInt("rules")} règles, ${it.getInt("families")} familles et ${it.getInt("sites")} sites d'arnaque" })
        return "Nouvelles listes de menaces installées"
    }
}
