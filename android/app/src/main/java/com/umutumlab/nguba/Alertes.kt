package com.umutumlab.nguba

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent

object Alertes {
    const val GARDE = 1
    const val ALARME = 3
    private const val CANAL_GARDE = "garde"
    private const val CANAL_ALERTES = "alertes"
    private const val CANAL_APPELS = "appels"

    fun creerCanaux(c: Context) {
        val nm = c.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CANAL_GARDE, "Protection active", NotificationManager.IMPORTANCE_MIN))
        nm.createNotificationChannel(NotificationChannel(CANAL_ALERTES, "Alertes de sécurité", NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(CANAL_APPELS, "Appels refusés", NotificationManager.IMPORTANCE_LOW))
    }

    private fun base(c: Context, canal: String, vue: String) = Notification.Builder(c, canal)
        .setSmallIcon(R.drawable.ic_notif)
        .setColor(0xFF4F7CFF.toInt())
        .setContentIntent(
            PendingIntent.getActivity(
                c, vue.hashCode(),
                Intent(c, MainActivity::class.java).putExtra("vue", vue).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        )

    fun permanente(c: Context): Notification = base(c, CANAL_GARDE, "accueil")
        .setContentTitle("Nguba vous protège")
        .setContentText("Applications, téléchargements, caméra et micro surveillés")
        .setOngoing(true).build()

    /** Sans bouton « Arrêter » : il serait utilisable par le voleur sur l'écran verrouillé. */
    fun alarme(c: Context, titre: String, texte: String): Notification = base(c, CANAL_GARDE, "alarme")
        .setContentTitle(titre).setContentText(texte).setOngoing(true).build()

    /** Discrète : ni son, ni vibration. */
    fun appelRefuse(c: Context, numero: String, raison: String) = c.getSystemService(NotificationManager::class.java)
        .notify("appel $numero", 2, base(c, CANAL_APPELS, "appels").setContentTitle("Appel refusé : $numero").setContentText(raison).setAutoCancel(true).build())

    /** Une alerte par sujet : la suivante sur le même sujet la remplace. */
    fun prevenir(c: Context, sujet: String, titre: String, texte: String, vue: String = "applications") {
        c.getSystemService(NotificationManager::class.java).notify(
            sujet, 2,
            base(c, CANAL_ALERTES, vue).setContentTitle(titre).setContentText(texte)
                .setStyle(Notification.BigTextStyle().bigText(texte)).setAutoCancel(true).build(),
        )
    }
}
