package com.umutumlab.nguba

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.VpnService
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore

/**
 * Le réseau vu par Nguba : quelle application contacte quel serveur (relevé par
 * [GardeReseau]) et si la connexion utilisée est sûre. Tout reste sur le téléphone.
 */
object Reseau {
    private const val JOUR = 86_400_000L
    private const val HEURE = 3_600_000L
    /** Serveurs gardés par application, et durée de conservation. */
    private const val SERVEURS_MAX = 200
    private const val GARDE_JOURS = 7

    private val ctx: Context get() = NgubaApp.instance
    private val cm: ConnectivityManager get() = ctx.getSystemService(ConnectivityManager::class.java)

    /* ---------- serveurs contactés ---------- */

    private class Serveur(var fois: Int, var date: Long, var bloque: Boolean, var famille: JSONObject?, var pub: Boolean) {
        /** Dernier ajout aux chiffres du jour. */
        var compte = 0L
    }

    /** Application (vide : inconnue) → serveur → relevé. */
    private val releves: MutableMap<String, MutableMap<String, Serveur>> by lazy(::charger)
    private var ecritLe = 0L
    private var modifie = false
    private val prevenus = mutableMapOf<String, Long>()

    private fun charger(): MutableMap<String, MutableMap<String, Serveur>> {
        val m = mutableMapOf<String, MutableMap<String, Serveur>>()
        val limite = System.currentTimeMillis() - GARDE_JOURS * JOUR
        val j = Memoire.reseauConnu() ?: return m
        for (p in j.keys()) {
            val l = j.getJSONObject(p)
            for (s in l.keys()) {
                val x = l.getJSONObject(s)
                if (x.getLong("date") < limite) continue
                m.getOrPut(p, ::mutableMapOf)[s] = Serveur(x.getInt("fois"), x.getLong("date"), x.optBoolean("bloque"), x.optJSONObject("famille"), x.optBoolean("pub"))
            }
        }
        return m
    }

    private fun json(): JSONObject {
        val j = JSONObject()
        for ((p, l) in releves) {
            val o = JSONObject()
            for ((s, x) in l) o.put(s, JSONObject().put("fois", x.fois).put("date", x.date).put("bloque", x.bloque).put("pub", x.pub).putOpt("famille", x.famille))
            j.put(p, o)
        }
        return j
    }

    /** Une question d'une application ([paquet] `null` si Android ne dit pas laquelle). */
    fun noter(paquet: String?, q: JSONObject) {
        val nom = q.getString("name")
        val famille = q.optJSONObject("known")
        val maintenant = System.currentTimeMillis()
        val motif = q.getString("motif")
        synchronized(this) {
            val l = releves.getOrPut(paquet ?: "", ::mutableMapOf)
            val s = l.getOrPut(nom) { Serveur(0, 0, false, famille, false) }
            // Le téléphone pose deux questions par visite (IPv4 et IPv6) : une seule est comptée.
            if (maintenant - s.date > 2000) s.fois++
            s.date = maintenant
            // Une application bloquée redemande sans cesse : ses essais rapprochés comptent pour un.
            if (maintenant - s.compte > 30_000) {
                s.compte = maintenant
                Compteurs.noter(paquet ?: "", motif)
            }
            s.bloque = motif.isNotEmpty()
            s.pub = q.getBoolean("ad")
            s.famille = famille
            if (l.size > SERVEURS_MAX) l.entries.filter { it.value.famille == null }.minByOrNull { it.value.date }?.let { l.remove(it.key) }
            modifie = true
            if (famille != null || maintenant - ecritLe > 60_000) enregistrer()
        }
        if (famille != null && !q.optBoolean("autorise")) signaler(paquet, nom, motif.isNotEmpty(), famille)
    }

    @Synchronized fun enregistrer() {
        if (!modifie) return
        modifie = false
        ecritLe = System.currentTimeMillis()
        val limite = ecritLe - GARDE_JOURS * JOUR
        releves.values.forEach { l -> l.values.removeAll { it.date < limite } }
        releves.values.removeAll { it.isEmpty() }
        runCatching { Memoire.retenirReseau(json()) }
        runCatching { Compteurs.enregistrer() }
    }

    /** Privée d'Internet par l'utilisateur, ou suspecte en sécurité maximale. */
    fun coupee(paquet: String): Boolean = paquet in Memoire.appsCoupees ||
        Memoire.maximale.isNotEmpty() && paquet !in Memoire.confiance && Memoire.rapport(paquet)?.optJSONObject("rapport")?.optString("level") in setOf("suspect", "malveillant")

    /** Réglage d'Internet d'une application : `libre`, `coupe`, `suspecte` ou `protege`. */
    fun acces(paquet: String) = when {
        paquet in Memoire.appsLibres -> "libre"
        paquet in Memoire.appsCoupees -> "coupe"
        coupee(paquet) -> "suspecte"
        else -> "protege"
    }

    @Synchronized fun effacer() {
        releves.clear()
        Compteurs.effacer()
        Memoire.retenirReseau(JSONObject())
    }

    private fun signaler(paquet: String?, serveur: String, bloque: Boolean, famille: JSONObject) {
        val maintenant = System.currentTimeMillis()
        // Un espion réessaie sans cesse : une seule ligne par application et par serveur toutes les six heures.
        synchronized(prevenus) {
            val cle = "$paquet $serveur"
            if (maintenant - (prevenus[cle] ?: 0) < 6 * HEURE) return
            prevenus[cle] = maintenant
        }
        val faits = JSONObject().put("app", paquet?.let(Comportements::acteur) ?: JSONObject.NULL)
            .put("browser", paquet != null && paquet in navigateurs()).put("domain", serveur).put("blocked", bloque).put("known", famille)
        val v = Noyau.lire(Noyau.comportement("contact", faits.toString())) as JSONObject? ?: return
        Comportements.noter(v.put("genre", "reseau"), 6 * HEURE, "reseau")
    }

    private fun navigateurs(): Set<String> = ctx.packageManager
        .queryIntentActivities(Intent(Intent.ACTION_VIEW, Uri.parse("https://exemple.org")).addCategory(Intent.CATEGORY_BROWSABLE), android.content.pm.PackageManager.MATCH_ALL)
        // Une application qui n'ouvre que ses propres liens ne répond pas pour une adresse quelconque.
        .map { it.activityInfo.packageName }.toSet()

    /** Contacts avec un serveur connu, pour « Suis-je sur écoute ? ». */
    @Synchronized fun contactsConnus(): JSONArray {
        val r = JSONArray()
        val limite = System.currentTimeMillis() - GARDE_JOURS * JOUR
        for ((p, l) in releves) for ((s, x) in l) {
            val f = x.famille ?: continue
            if (x.date < limite || p in Memoire.confiance) continue
            r.put(JSONObject().put("label", nom(p)).put("domain", s).put("known", f))
        }
        return r
    }

    private fun nom(paquet: String) = if (paquet.isEmpty()) "application inconnue" else Comportements.acteur(paquet).getString("label")

    /** Pour l'écran « Réseau ». */
    fun resume(): JSONObject {
        val applications = JSONArray()
        val autorises = Memoire.sitesAutorises
        synchronized(this) {
            for ((p, l) in releves.entries.sortedByDescending { e -> e.value.values.maxOf { it.date } }) {
                applications.put(JSONObject().put("package", p).put("label", if (p.isEmpty()) "" else nom(p))
                    .put("date", l.values.maxOf { it.date }).put("acces", acces(p))
                    .put("serveurs", JSONArray(l.entries.sortedByDescending { it.value.date }.map { (s, x) ->
                        JSONObject().put("nom", s).put("autorise", s in autorises).put("fois", x.fois).put("date", x.date).put("bloque", x.bloque).put("pub", x.pub).putOpt("famille", x.famille)
                    })))
            }
        }
        val reglees = (Memoire.appsLibres + Memoire.appsCoupees).filter { runCatching { ctx.packageManager.getApplicationInfo(it, 0) }.isSuccess }
        return JSONObject().put("active", GardeReseau.active).put("coupure", GardeReseau.coupure).put("jours", Compteurs.jours(::nom))
            .put("reglees", JSONArray(reglees.map { JSONObject().put("package", it).put("label", nom(it)).put("acces", acces(it)) })).put("obstacle", obstacle() ?: JSONObject.NULL)
            .put("teste", essai?.let { it.first == reseauReel() } == true)
            .put("identifiable", Build.VERSION.SDK_INT >= 29).put("autorisee", VpnService.prepare(ctx) == null)
            .put("liaison", Noyau.objet(Noyau.liaison(liaison().toString()))).put("applications", applications)
    }

    /* ---------- connexion utilisée ---------- */

    /**
     * Réseau réel, sous notre propre VPN. Nguba est hors de son tunnel : le réseau
     * actif est donc le vrai, sauf si une autre application a installé un VPN.
     */
    fun reseauReel(): Network? = cm.activeNetwork

    /** Raison qui empêche la protection réseau, en clair ; `null` si tout va bien. */
    fun obstacle(): String? {
        val lp = reseauReel()?.let(cm::getLinkProperties)
        if (Build.VERSION.SDK_INT >= 28 && lp?.privateDnsServerName != null) return "dns_prive"
        return null
    }

    fun autreVpn(): Boolean = reseauReel()?.let(cm::getNetworkCapabilities)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true

    fun certificatsAjoutes(): Int = KeyStore.getInstance("AndroidCAStore").apply { load(null) }.aliases().asSequence().count { it.startsWith("user:") }

    fun relais(): String? = reseauReel()?.let(cm::getLinkProperties)?.httpProxy?.let { p ->
        p.pacFileUrl?.takeIf { it != Uri.EMPTY }?.toString() ?: p.host?.takeIf { it.isNotEmpty() }?.let { "$it:${p.port}" }
    }

    private fun liaison(): JSONObject {
        val caps = reseauReel()?.let(cm::getNetworkCapabilities)
        val wifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        return JSONObject()
            .put("transport", when {
                caps == null -> ""
                wifi -> "wifi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile"
                else -> "autre"
            })
            .put("security", (if (wifi) securite(caps!!) else null) ?: JSONObject.NULL)
            .put("captive", caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true)
            .put("proxy", relais() ?: JSONObject.NULL)
            .put("user_cas", runCatching(::certificatsAjoutes).getOrNull() ?: JSONObject.NULL)
            .put("other_vpn", caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true)
            .put("probe", essai?.takeIf { it.first == reseauReel() }?.second ?: JSONObject.NULL)
    }

    /** Dernier test du réseau (voir [Piege]), valable tant que le téléphone y reste. */
    @Volatile private var essai: Pair<Network, JSONObject>? = null

    /** Cherche un piège sur le réseau utilisé. Quelques secondes ; pas sur le fil d'affichage. */
    fun tester(): JSONObject {
        val n = reseauReel() ?: throw java.io.IOException("Le téléphone n'est relié à aucun réseau")
        val r = Piege.tester(n)
        if (r.getInt("good") == 0 && r.getJSONArray("forged").length() == 0 && !r.getBoolean("altered")) throw java.io.IOException("Internet ne répond pas : test impossible")
        essai = n to r
        return Noyau.objet(Noyau.liaison(liaison().toString()))
    }

    /** Protection du Wi-Fi : Android ne la donne sans la position que depuis la version 12. */
    private fun securite(caps: NetworkCapabilities): String? {
        if (Build.VERSION.SDK_INT < 31) return null
        @Suppress("DEPRECATION")
        val i = caps.transportInfo as? WifiInfo ?: ctx.getSystemService(WifiManager::class.java).connectionInfo ?: return null
        return when (i.currentSecurityType) {
            WifiInfo.SECURITY_TYPE_UNKNOWN -> null
            // « OWE » : sans mot de passe mais chiffré.
            WifiInfo.SECURITY_TYPE_OPEN -> "ouvert"
            WifiInfo.SECURITY_TYPE_WEP -> "wep"
            else -> "protege"
        }
    }

    private var fil: HandlerThread? = null
    private var h: Handler? = null
    private var vu: Network? = null

    private val ecoute = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(n: Network, c: NetworkCapabilities) {
            if (n == vu) return
            vu = n
            // Le temps que le réseau soit vérifié par Android.
            h?.postDelayed(::verifierLiaison, 4000)
        }
        override fun onLinkPropertiesChanged(n: Network, l: LinkProperties) = GardeReseau.appliquer(ctx)
        override fun onLost(n: Network) { if (n == vu) vu = null }
    }

    /** Prévient quand le téléphone rejoint un réseau peu sûr. */
    private fun verifierLiaison() {
        try {
            NgubaApp.noyau()
            // Seuls les Wi-Fi sont testés d'office ; une panne d'Internet n'est pas une alerte.
            if (cm.getNetworkCapabilities(reseauReel())?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) runCatching { tester() }
            val v = Noyau.objet(Noyau.liaison(liaison().toString()))
            if (v.getString("level") !in setOf("attention", "danger")) return
            val titre = v.getString("title")
            // Un réseau piégé est signalé à chaque fois qu'on le rejoint.
            if (!Memoire.nouvelleAlerte("liaison $titre", if (v.getString("level") == "danger") HEURE / 6 else 12 * HEURE)) return
            Memoire.journal(v.getString("level"), titre, v.getString("detail"))
            Alertes.prevenir(ctx, "liaison", titre, v.getString("detail"), "reseau", Alertes.VERIFIER)
        } catch (e: Exception) {
            Memoire.journal("attention", "Connexion non vérifiée", e.message ?: "")
        }
    }

    @Synchronized fun surveiller() {
        if (fil != null) return
        val t = HandlerThread("nguba-reseau").apply { start() }
        fil = t
        val poste = Handler(t.looper)
        h = poste
        cm.registerDefaultNetworkCallback(ecoute, poste)
    }

    @Synchronized fun arreter() {
        val t = fil ?: return
        runCatching { cm.unregisterNetworkCallback(ecoute) }
        t.quitSafely()
        fil = null
        h = null
        vu = null
    }
}
