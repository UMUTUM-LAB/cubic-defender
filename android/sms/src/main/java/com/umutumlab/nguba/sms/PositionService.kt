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
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.telephony.SmsManager
import java.util.Locale

/** Cherche la position et répond au numéro qui a envoyé le mot secret. Seul Nguba peut le demander. */
class PositionService : Service(), LocationListener {
    private val h by lazy { Handler(mainLooper) }
    private val lm by lazy { getSystemService(LocationManager::class.java) }
    private var de = ""
    private var meilleure: Location? = null
    private var envoye = false

    override fun onBind(i: Intent): IBinder? {
        if (de.isEmpty()) {
            de = i.getStringExtra("de").orEmpty()
            h.post(::chercher)
        }
        return null
    }

    // Vérifié par [permise].
    @SuppressLint("MissingPermission")
    private fun chercher() {
        if (!permise()) return repondre()
        val sources = listOf(LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER).filter { runCatching { lm.isProviderEnabled(it) }.getOrDefault(false) }
        if (sources.isEmpty()) return repondre()
        for (s in sources) runCatching { lm.requestLocationUpdates(s, 1000, 0f, this, mainLooper) }
        h.postDelayed(::repondre, ATTENTE)
    }

    override fun onLocationChanged(l: Location) {
        if (envoye) return
        if (meilleure.let { it == null || l.accuracy <= it.accuracy }) meilleure = l
        // Assez précis pour retrouver un téléphone : inutile d'attendre plus.
        if (l.accuracy <= 30) repondre()
    }

    @Deprecated("appelée par Android 9 et moins")
    override fun onStatusChanged(p: String?, s: Int, e: Bundle?) {}
    override fun onProviderEnabled(p: String) {}
    override fun onProviderDisabled(p: String) {}

    private fun permise() = checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED

    @SuppressLint("MissingPermission")
    private fun derniere() = if (!permise()) null else lm.allProviders.mapNotNull { runCatching { lm.getLastKnownLocation(it) }.getOrNull() }.maxByOrNull { it.time }

    private fun repondre() {
        if (envoye) return
        envoye = true
        h.removeCallbacksAndMessages(null)
        runCatching { lm.removeUpdates(this) }
        val l = meilleure ?: derniere()
        val batterie = getSystemService(BatteryManager::class.java).getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
        val texte = message(l, batterie)
        val r = runCatching {
            check(checkSelfPermission(Manifest.permission.SEND_SMS) == PackageManager.PERMISSION_GRANTED) { "Le droit d'envoyer un SMS manque" }
            @Suppress("DEPRECATION")
            val sms = if (Build.VERSION.SDK_INT >= 31) getSystemService(SmsManager::class.java) else SmsManager.getDefault()
            sms.sendMultipartTextMessage(de, null, sms.divideMessage(texte), null, null)
        }
        Thread {
            Nguba.dire(this, "position", if (r.isSuccess) "Au $de. $texte" else r.exceptionOrNull()?.message.orEmpty(), Bundle().apply { putBoolean("envoyee", r.isSuccess) })
        }.start()
    }

    companion object {
        private const val ATTENTE = 40_000L

        fun message(l: Location?, batterie: Int): String {
            if (l == null) return "Nguba : position introuvable (localisation coupée ou pas de signal). Batterie $batterie %."
            val age = (System.currentTimeMillis() - l.time) / 60_000
            val quand = if (age < 2) "maintenant" else if (age < 120) "il y a $age min" else "il y a ${age / 60} h"
            return String.format(Locale.US, "Nguba : https://maps.google.com/?q=%.5f,%.5f à %.0f m près, %s. Batterie %d %%.", l.latitude, l.longitude, l.accuracy, quand, batterie)
        }
    }
}
