package com.umutumlab.nguba

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build
import java.io.File

object Alertes {
    const val GARDE = 1
    const val ALARME = 3
    const val URGENCE = 4
    private const val CANAL_GARDE = "garde"
    private const val CANAL_APPELS = "appels"
    /** Trois niveaux, que l'utilisateur peut régler séparément dans Android. */
    const val DANGER = "alertes"
    const val VERIFIER = "verifier"
    const val INFOS = "infos"

    fun creerCanaux(c: Context) {
        val nm = c.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CANAL_GARDE, Langue.dire("Protection active"), NotificationManager.IMPORTANCE_MIN))
        nm.createNotificationChannel(NotificationChannel(DANGER, Langue.dire("Dangers"), NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(VERIFIER, Langue.dire("À vérifier"), NotificationManager.IMPORTANCE_DEFAULT))
        nm.createNotificationChannel(NotificationChannel(INFOS, Langue.dire("Informations"), NotificationManager.IMPORTANCE_LOW))
        nm.createNotificationChannel(NotificationChannel(CANAL_APPELS, Langue.dire("Appels refusés"), NotificationManager.IMPORTANCE_LOW))
    }

    /** Importance qui correspond à un niveau du noyau. */
    fun niveau(level: String) = when (level) { "danger", "malveillant" -> DANGER; "info", "ok", "sain" -> INFOS; else -> VERIFIER }

    /** Ouvre [vue] dans Nguba, au besoin sur un élément précis. */
    private fun ouvrir(c: Context, vue: String, param: String? = null): PendingIntent = PendingIntent.getActivity(
        c, "$vue|$param".hashCode(),
        Intent(c, MainActivity::class.java).putExtra("vue", vue).putExtra("param", param).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private fun base(c: Context, canal: String, vue: String, param: String? = null) = Notification.Builder(c, canal)
        .setSmallIcon(R.drawable.ic_notif)
        .setColor(0xFF4F7CFF.toInt())
        .setContentIntent(ouvrir(c, vue, param))

    fun permanente(c: Context): Notification = base(c, CANAL_GARDE, "accueil")
        .setContentTitle(Langue.dire("Nguba vous protège"))
        .setContentText(Langue.dire("Applications, téléchargements, caméra et micro surveillés"))
        .setOngoing(true).build()

    /** Sans bouton : rétablir Internet se fait dans Nguba, téléphone déverrouillé. */
    fun urgence(c: Context): Notification = base(c, INFOS, "urgence")
        .setContentTitle(Langue.dire("Internet est coupé par Nguba")).setContentText(Langue.dire("Touchez pour suivre les étapes ou rétablir Internet.")).setOngoing(true).build()

    /** Sans bouton « Arrêter » : il serait utilisable par le voleur sur l'écran verrouillé. */
    fun alarme(c: Context, titre: String, texte: String): Notification = base(c, CANAL_GARDE, "alarme")
        .setContentTitle(Langue.dire(titre)).setContentText(Langue.dire(texte)).setOngoing(true).build()

    /** Discrète : ni son, ni vibration. */
    fun appelRefuse(c: Context, numero: String, raison: String) = c.getSystemService(NotificationManager::class.java)
        .notify("appel $numero", 2, base(c, CANAL_APPELS, "appels").setContentTitle(Langue.dire("Appel refusé : $numero")).setContentText(Langue.dire(raison)).setAutoCancel(true).build())

    /** Une alerte par sujet : la suivante sur le même sujet la remplace. */
    fun prevenir(
        c: Context, sujet: String, titre: String, texte: String, vue: String = "applications", canal: String = DANGER,
        param: String? = null, vararg boutons: Notification.Action,
    ) {
        c.getSystemService(NotificationManager::class.java).notify(
            sujet, 2,
            base(c, canal, vue, param).setContentTitle(Langue.dire(titre)).setContentText(Langue.dire(texte))
                .setStyle(Notification.BigTextStyle().bigText(Langue.dire(texte))).setAutoCancel(true).apply { boutons.forEach(::addAction) }.build(),
        )
    }

    fun retirer(c: Context, sujet: String) = c.getSystemService(NotificationManager::class.java).cancel(sujet, 2)

    private fun bouton(c: Context, nom: String, action: PendingIntent) = Notification.Action.Builder(Icon.createWithResource(c, R.drawable.ic_notif), Langue.dire(nom), action).apply {
        // Écran verrouillé : seul le propriétaire du téléphone peut agir.
        if (Build.VERSION.SDK_INT >= 31) setAuthenticationRequired(true)
    }.build()

    /** Android demande toujours confirmation. */
    fun desinstaller(c: Context, paquet: String) = bouton(
        c, "Désinstaller",
        PendingIntent.getActivity(c, paquet.hashCode(), Analyse.intentionDesinstaller(paquet).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), PendingIntent.FLAG_IMMUTABLE),
    )

    fun faireConfiance(c: Context, paquet: String) = bouton(c, "Je la connais", geste(c, Geste.CONFIANCE, paquet))
    fun isoler(c: Context, chemin: String) = bouton(c, "Mettre en quarantaine", geste(c, Geste.ISOLER, chemin))

    private fun geste(c: Context, action: String, objet: String) = PendingIntent.getBroadcast(
        c, 0,
        // L'objet est aussi dans l'adresse : deux alertes ne partagent jamais le même bouton.
        Intent(c, Geste::class.java).setAction(action).setData(Uri.fromParts("nguba", objet, null)),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )
}

/** Boutons des notifications. */
class Geste : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        val objet = i.data?.schemeSpecificPart ?: return
        val fin = goAsync()
        // Hors de la file d'analyse, qui peut être longue.
        Thread {
            try {
                when (i.action) {
                    CONFIANCE -> {
                        Memoire.faireConfiance(objet, true)
                        Memoire.journal("ok", "Vous faites confiance à ${Comportements.acteur(objet).getString("label")}")
                        Alertes.retirer(c, objet)
                    }
                    ISOLER -> isoler(c, objet)
                }
            } finally {
                fin.finish()
            }
        }.start()
    }

    private fun isoler(c: Context, chemin: String) {
        val nom = File(chemin).name
        try {
            NgubaApp.noyau()
            Analyse.isoler(chemin, "Isolé depuis une alerte")
            Alertes.prevenir(c, chemin, "$nom est en quarantaine", "Il ne peut plus s'ouvrir. Touchez pour le supprimer ou le restaurer.", "quarantaine", Alertes.INFOS)
        } catch (e: Exception) {
            Alertes.prevenir(c, chemin, "$nom n'a pas pu être isolé", e.message ?: "Ouvrez Nguba pour réessayer.", "fichiers", Alertes.VERIFIER)
        }
    }

    companion object {
        const val CONFIANCE = "confiance"
        const val ISOLER = "isoler"
    }
}
