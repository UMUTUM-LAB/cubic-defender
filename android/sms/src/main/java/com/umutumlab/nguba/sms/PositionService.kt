package com.umutumlab.nguba.sms

import android.Manifest
import android.annotation.SuppressLint
import android.app.Service
import android.content.Intent
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.os.BatteryManager
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import java.util.Locale

/** Service qui cherche la position une seule fois, puis la remet à [trouvee]. */
abstract class Recherche : Service(), LocationListener {
    protected val h by lazy { Handler(mainLooper) }
    private val lm by lazy { getSystemService(LocationManager::class.java) }
    private var meilleure: Location? = null
    private var fini = false

    /** `null` : introuvable. */
    protected abstract fun trouvee(l: Location?)

    // Vérifié par [permise].
    @SuppressLint("MissingPermission")
    protected fun chercher() {
        if (!permise()) return rendre()
        val sources = listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER).filter { runCatching { lm.isProviderEnabled(it) }.getOrDefault(false) }
        if (sources.isEmpty()) return rendre()
        for (s in sources) runCatching { lm.requestLocationUpdates(s, 1000, 0f, this, mainLooper) }
        h.postDelayed(::rendre, ATTENTE)
    }

    override fun onLocationChanged(l: Location) {
        if (fini) return
        if (meilleure.let { it == null || l.accuracy <= it.accuracy }) meilleure = l
        // Assez précis pour retrouver un téléphone : inutile d'attendre plus.
        if (l.accuracy <= PRECISE) rendre()
    }

    @Deprecated("appelée par Android 9 et moins")
    override fun onStatusChanged(p: String?, s: Int, e: Bundle?) {}
    override fun onProviderEnabled(p: String) {}
    override fun onProviderDisabled(p: String) {}

    protected fun permise() = checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED

    @SuppressLint("MissingPermission")
    protected fun derniere() = if (!permise()) null else lm.allProviders.mapNotNull { runCatching { lm.getLastKnownLocation(it) }.getOrNull() }.maxByOrNull { it.time }

    private fun rendre() {
        if (fini) return
        fini = true
        h.removeCallbacksAndMessages(null)
        arreter()
        trouvee(meilleure ?: derniere())
    }

    private fun arreter() { runCatching { lm.removeUpdates(this) } }

    override fun onDestroy() {
        arreter()
        super.onDestroy()
    }

    protected fun batterie() = getSystemService(BatteryManager::class.java).getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)

    companion object {
        private const val ATTENTE = 40_000L
        /** Mètres. */
        const val PRECISE = 30f

        fun message(l: Location?, batterie: Int, anglais: Boolean): String {
            if (l == null) return if (anglais) "Nguba: location not found (location turned off or no signal). Battery $batterie%." else "Nguba : position introuvable (localisation coupée ou pas de signal). Batterie $batterie %."
            val age = (System.currentTimeMillis() - l.time) / 60_000
            if (anglais) {
                val ago = if (age < 2) "now" else if (age < 120) "$age min ago" else "${age / 60} h ago"
                return String.format(Locale.US, "Nguba: https://maps.google.com/?q=%.5f,%.5f within %.0f m, %s. Battery %d%%.", l.latitude, l.longitude, l.accuracy, ago, batterie)
            }
            val quand = if (age < 2) "maintenant" else if (age < 120) "il y a $age min" else "il y a ${age / 60} h"
            return String.format(Locale.US, "Nguba : https://maps.google.com/?q=%.5f,%.5f à %.0f m près, %s. Batterie %d %%.", l.latitude, l.longitude, l.accuracy, quand, batterie)
        }
    }
}

/** Répond au numéro qui a envoyé le mot secret. Seul Nguba peut le demander. */
class PositionService : Recherche() {
    private var de = ""

    override fun onBind(i: Intent): IBinder? {
        if (de.isEmpty()) {
            Langue.retenir(this, i)
            de = i.getStringExtra("de").orEmpty()
            h.post(::chercher)
        }
        return null
    }

    override fun trouvee(l: Location?) {
        val texte = message(l, batterie(), Langue.anglais(this))
        Envoi.sms(this, de, texte) { envoye, detail ->
            Nguba.dire(this, "position", if (envoye) "Au $de. $texte" else detail, Bundle().apply { putBoolean("envoyee", envoye) })
        }
    }
}

/**
 * Message de détresse aux proches choisis : tout de suite avec la dernière position connue,
 * puis un second SMS quand la position précise est trouvée. Seul Nguba peut le demander.
 */
class SosService : Recherche() {
    private var numeros = emptyArray<String>()

    override fun onBind(i: Intent): IBinder? {
        if (numeros.isNotEmpty()) return null
        numeros = i.getStringArrayExtra("numeros") ?: return null
        Langue.retenir(this, i)
        val avec = i.getBooleanExtra("position", false) && permise()
        val connue = if (avec) derniere() else null
        val texte = i.getStringExtra("message").orEmpty() + (connue?.let { "\n" + message(it, batterie(), Langue.anglais(this)) } ?: "")
        val fraiche = connue != null && connue.accuracy <= PRECISE && System.currentTimeMillis() - connue.time < 120_000
        h.post {
            envoyer(texte, dernier = !avec || fraiche)
            if (avec && !fraiche) chercher()
        }
        return null
    }

    override fun trouvee(l: Location?) = envoyer(message(l, batterie(), Langue.anglais(this)), dernier = true)

    private fun envoyer(texte: String, dernier: Boolean) {
        var reste = numeros.size
        for (n in numeros) Envoi.sms(this, n, texte) { envoye, detail ->
            val fin = synchronized(this) { --reste == 0 } && dernier
            Nguba.dire(this, "sos", "", Bundle().apply { putString("numero", n); putBoolean("envoye", envoye); putString("detail", detail); putBoolean("fin", fin) })
        }
    }
}
