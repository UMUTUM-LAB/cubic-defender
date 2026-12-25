package com.umutumlab.nguba

import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Handler
import android.os.PowerManager
import org.json.JSONArray
import org.json.JSONObject

/**
 * Prévient quand une application de banque s'ouvre alors qu'une application douteuse
 * peut s'afficher par-dessus ou lire l'écran. Ne regarde l'application active que si
 * les deux sont présentes : sinon, rien ne tourne.
 */
object Banque {
    private const val TOUR = 2_000L
    private const val VEILLE = 10_000L

    private val ctx: Context get() = NgubaApp.instance
    private var banques = emptyMap<String, String>()
    private var vues = emptySet<String>()
    private var tour: Runnable? = null
    private var depuis = 0L
    private var devant = ""

    /** Après chaque relevé des droits, sur le fil [h] de [Comportements]. */
    fun revoir(h: Handler) {
        val utile = Memoire.alerteBanque && Comportements.accesUtilisation() && banques().isNotEmpty() && douteuses()
        if (!utile) return arreter(h)
        if (tour != null) return
        depuis = System.currentTimeMillis()
        val t = object : Runnable {
            override fun run() {
                val allume = ctx.getSystemService(PowerManager::class.java).isInteractive
                if (allume) runCatching(::regarder).onFailure { Memoire.journal("attention", "Ouverture des banques non surveillée", it.message ?: "") }
                h.postDelayed(this, if (allume) TOUR else VEILLE)
            }
        }
        tour = t
        h.post(t)
    }

    fun arreter(h: Handler) {
        tour?.let(h::removeCallbacks)
        tour = null
        devant = ""
    }

    /** Banques installées : paquet → nom. Les noms ne sont relus que si la liste des applications change. */
    private fun banques(): Map<String, String> {
        val pm = ctx.packageManager
        val l = pm.getInstalledApplications(0).filter { !Analyse.systeme(it) && !Analyse.nous(it.packageName) }
        val paquets = l.map { it.packageName }.toSet()
        if (paquets == vues) return banques
        val noms = l.associate { it.packageName to it.loadLabel(pm).toString() }
        val r = Noyau.liste(Noyau.banques(JSONArray(noms.map { (p, n) -> JSONObject().put("package", p).put("label", n) }).toString()))
        banques = (0 until r.length()).map(r::getString).associateWith { noms.getValue(it) }
        vues = paquets
        return banques
    }

    /** Une application douteuse demande-t-elle à s'afficher par-dessus les autres, ou à lire l'écran ? */
    private fun douteuses(): Boolean {
        val pm = ctx.packageManager
        val accessibles = Analyse.Droits().accessibilite
        return pm.getInstalledPackages(PackageManager.GET_PERMISSIONS).any { p ->
            val n = p.packageName
            !Analyse.systeme(p.applicationInfo) && !Analyse.nous(n) && n !in Memoire.confiance &&
                (n in accessibles || p.requestedPermissions?.contains(android.Manifest.permission.SYSTEM_ALERT_WINDOW) == true) &&
                Comportements.acteur(n).let { it.getBoolean("external") || it.getString("level") in setOf("suspect", "malveillant") }
        }
    }

    private fun regarder() {
        val fin = System.currentTimeMillis()
        // Android note parfois une ouverture avec un léger retard.
        val l = ctx.getSystemService(UsageStatsManager::class.java).queryEvents(depuis - TOUR, fin + 1000) ?: return
        depuis = fin
        val e = UsageEvents.Event()
        while (l.getNextEvent(e)) {
            if (e.eventType != UsageEvents.Event.ACTIVITY_RESUMED) continue
            val p = e.packageName ?: continue
            if (p == devant) continue
            devant = p
            ouverte(banques[p] ?: continue)
        }
    }

    private fun ouverte(nom: String) {
        // Relu à l'instant : le droit a pu être donné ou retiré depuis le dernier relevé.
        val guetteurs = Noyau.liste(Noyau.guetteurs(Comportements.titulaires().toString()))
        val v = Noyau.lire(Noyau.banqueOuverte(nom, guetteurs.toString())) as JSONObject? ?: return
        Comportements.noter(v.put("genre", "droits"), 600_000L, "comptes")
    }

    /** Pour l'écran « Mes comptes ». */
    fun etat(): JSONObject = JSONObject().put("active", Memoire.alerteBanque).put("acces", Comportements.accesUtilisation())
        .put("surveillance", Memoire.garde && Memoire.comportements).put("banques", JSONArray(banques().values.sorted()))
}
