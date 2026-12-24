package com.umutumlab.nguba.sms

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Telephony
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Remet chaque SMS reçu à Nguba, sur le téléphone, puis l'oublie. */
class ReceveurSms : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        if (i.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val parties = Telephony.Sms.Intents.getMessagesFromIntent(i) ?: return
        val texte = parties.joinToString("") { it?.messageBody.orEmpty() }
        val de = parties.firstOrNull()?.originatingAddress.orEmpty()
        val suite = goAsync()
        val fini = CountDownLatch(1)
        Thread {
            Nguba.dire(c, "sms", texte, Bundle().apply { putString("de", de) })
            fini.countDown()
        }.start()
        // Les autres applications attendent peut-être ce SMS : ne pas les retenir plus longtemps.
        Thread {
            fini.await(8, TimeUnit.SECONDS)
            suite.finish()
        }.start()
    }
}

object Nguba {
    const val PAQUET = "com.umutumlab.nguba"
    private val RELAIS = Uri.parse("content://$PAQUET.relais")

    /** Vrai si l'application Nguba, signée par la même clé, est là. */
    fun present(c: Context) = c.packageManager.checkSignatures(c.packageName, PAQUET) == android.content.pm.PackageManager.SIGNATURE_MATCH

    fun dire(c: Context, quoi: String, texte: String, extra: Bundle) {
        if (present(c)) runCatching { c.contentResolver.call(RELAIS, quoi, texte, extra) }
    }
}
