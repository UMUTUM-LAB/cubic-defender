package com.umutumlab.nguba

import android.net.Network
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.KeyStore
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Wi-Fi piégé : le réseau change-t-il ce qui passe par lui ? Nguba se relie à deux
 * sites connus et regarde si leur certificat, leur adresse et une page simple
 * arrivent intacts. Aucune donnée du téléphone n'est envoyée.
 */
object Piege {
    /** Le serveur de nos mises à jour, et celui qu'Android interroge déjà à chaque connexion. */
    private val SITES = listOf("raw.githubusercontent.com", "www.google.com")
    private const val TEMOIN = "connectivitycheck.gstatic.com"
    private const val DELAI = 6000

    /** Ne pas appeler sur le fil d'affichage. */
    fun tester(n: Network, sites: List<String> = SITES): JSONObject {
        val faux = JSONArray()
        val detournes = JSONArray()
        var bons = 0
        for (s in sites) {
            val adresses = try {
                n.getAllByName(s)
            } catch (e: IOException) {
                continue
            }
            if (adresses.any(::privee)) detournes.put(s)
            try {
                val emetteur = certificatRefuse(n, adresses, s)
                if (emetteur == null) bons++ else faux.put(emetteur)
            } catch (e: IOException) {
                // Site injoignable : cela ne dit rien d'un piège.
            }
        }
        return JSONObject().put("forged", faux).put("hijacked", detournes).put("good", bons)
            .put("altered", runCatching { modifiee(n) }.getOrDefault(false))
    }

    private fun privee(a: InetAddress) = a.isSiteLocalAddress || a.isLinkLocalAddress ||
        a is Inet6Address && a.address[0].toInt() and 0xfe == 0xfc

    /** Vérification d'Android, sans les certificats ajoutés par l'utilisateur ; la chaîne reçue est notée au passage. */
    private class Controle(private val android: X509TrustManager) : X509TrustManager by android {
        var chaine: Array<out X509Certificate> = emptyArray()
        override fun checkServerTrusted(c: Array<out X509Certificate>, type: String) {
            chaine = c
            android.checkServerTrusted(c, type)
        }
    }

    /** Émetteur du certificat refusé ; `null` si le site a présenté le bon. */
    private fun certificatRefuse(n: Network, adresses: Array<InetAddress>, site: String): String? {
        val f = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(null as KeyStore?) }
        val controle = Controle(f.trustManagers.filterIsInstance<X509TrustManager>().first())
        val ssl = SSLContext.getInstance("TLS").apply { init(null, arrayOf(controle), null) }
        val prise = n.socketFactory.createSocket()
        prise.use {
            prise.soTimeout = DELAI
            prise.connect(InetSocketAddress(adresses[0], 443), DELAI)
            val s = ssl.socketFactory.createSocket(prise, site, 443, true) as SSLSocket
            try {
                s.startHandshake()
            } catch (e: SSLException) {
                // Coupure ou horloge déréglée : pas une preuve.
                val chaine = controle.chaine
                if (chaine.isEmpty() || hors(chaine)) throw e
                return emetteur(chaine[0])
            }
            return if (HttpsURLConnection.getDefaultHostnameVerifier().verify(site, s.session)) null
            else emetteur(s.session.peerCertificates[0] as X509Certificate)
        }
    }

    private fun hors(chaine: Array<out X509Certificate>) = try {
        chaine.forEach { it.checkValidity() }
        false
    } catch (e: CertificateExpiredException) {
        true
    } catch (e: CertificateNotYetValidException) {
        true
    }

    private fun emetteur(c: X509Certificate): String {
        val nom = c.issuerX500Principal.name
        return Regex("(?:^|,)(?:CN|O)=((?:\\\\.|[^,\\\\])+)").find(nom)?.groupValues?.get(1) ?: nom
    }

    /** La page témoin est vide (code 204) : toute autre réponse vient du réseau. */
    private fun modifiee(n: Network): Boolean {
        n.socketFactory.createSocket().use { s ->
            s.soTimeout = DELAI
            s.connect(InetSocketAddress(n.getByName(TEMOIN), 80), DELAI)
            s.getOutputStream().write("GET /generate_204 HTTP/1.1\r\nHost: $TEMOIN\r\nConnection: close\r\n\r\n".toByteArray())
            val ligne = s.getInputStream().bufferedReader().readLine() ?: return false
            return ligne.startsWith("HTTP/") && ligne.split(' ').getOrNull(1) != "204"
        }
    }
}
