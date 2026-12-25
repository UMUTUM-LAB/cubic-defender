package com.umutumlab.nguba.sms

import android.Manifest
import android.app.Activity
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.telephony.SmsManager
import java.util.concurrent.atomic.AtomicInteger

/** Envoi d'un SMS, avec la réponse du réseau : « parti » et « demandé » ne sont pas la même chose. */
object Envoi {
    private const val ATTENTE = 45_000L
    private val numero = AtomicInteger()

    /** [suite] reçoit le résultat une seule fois, hors du fil principal. */
    fun sms(c: Context, a: String, texte: String, suite: (Boolean, String) -> Unit) {
        val ctx = c.applicationContext
        val action = "${ctx.packageName}.ENVOI.${numero.incrementAndGet()}"
        val h = Handler(Looper.getMainLooper())
        var attendus = 0
        var fini = false
        lateinit var ecoute: BroadcastReceiver
        fun finir(envoye: Boolean, detail: String) {
            if (fini) return
            fini = true
            h.removeCallbacksAndMessages(null)
            runCatching { ctx.unregisterReceiver(ecoute) }
            Thread { suite(envoye, detail) }.start()
        }
        ecoute = object : BroadcastReceiver() {
            override fun onReceive(x: Context, i: Intent) {
                if (resultCode != Activity.RESULT_OK) finir(false, raison(resultCode)) else if (--attendus == 0) finir(true, "")
            }
        }
        try {
            check(ctx.checkSelfPermission(Manifest.permission.SEND_SMS) == PackageManager.PERMISSION_GRANTED) { "Le droit d'envoyer un SMS manque" }
            @Suppress("DEPRECATION")
            val sms = if (Build.VERSION.SDK_INT >= 31) ctx.getSystemService(SmsManager::class.java) else SmsManager.getDefault()
            val parties = sms.divideMessage(texte)
            attendus = parties.size
            if (Build.VERSION.SDK_INT >= 33) ctx.registerReceiver(ecoute, IntentFilter(action), Context.RECEIVER_NOT_EXPORTED)
            else @Suppress("UnspecifiedRegisterReceiverFlag") ctx.registerReceiver(ecoute, IntentFilter(action))
            val retours = parties.indices.map { PendingIntent.getBroadcast(ctx, it, Intent(action).setPackage(ctx.packageName), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT) }
            sms.sendMultipartTextMessage(a, null, parties, ArrayList(retours), null)
            h.postDelayed({ finir(false, "Le réseau n'a pas confirmé l'envoi") }, ATTENTE)
        } catch (e: Exception) {
            finir(false, e.message ?: "Envoi refusé par Android")
        }
    }

    private fun raison(code: Int) = when (code) {
        SmsManager.RESULT_ERROR_RADIO_OFF -> "Le mode avion est activé"
        SmsManager.RESULT_ERROR_NO_SERVICE -> "Pas de réseau mobile"
        else -> "Le réseau a refusé le SMS (crédit, carte SIM ou numéro à vérifier)"
    }
}
