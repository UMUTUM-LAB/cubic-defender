package com.umutumlab.nguba

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask

class NgubaApp : Application() {
    /** Chargement des règles (quelques secondes la première fois), hors du fil d'affichage. */
    private val chargement = object : FutureTask<JSONObject>({
        Noyau.objet(Noyau.demarrer(filesDir.path)).also {
            // Version d'essai : le noyau doit connaître sa signature avant toute analyse.
            if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) runCatching { Controle.faire(this) }
        }
    }) {
        // La protection réseau attendait le noyau.
        override fun done() = GardeReseau.appliquer(this@NgubaApp)
    }

    override fun onCreate() {
        super.onCreate()
        instance = this
        Alertes.creerCanaux(this)
        Thread(chargement, "nguba-noyau").start()
        Coffre.vider()
        ModuleJoint.verifiee(this).delete()
        Analyse.revoir()
        TacheQuotidienne.planifier(this)
        TacheNuit.planifier(this)
        // Écran éteint : les mots de passe se referment tout de suite.
        registerReceiver(object : BroadcastReceiver() {
            override fun onReceive(c: Context, i: Intent) { Thread(Mots::fermer).start() }
        }, IntentFilter(Intent.ACTION_SCREEN_OFF))
    }

    companion object {
        lateinit var instance: NgubaApp
            private set

        /** Travaux de fond, un à la fois. */
        val fond = Executors.newSingleThreadExecutor()

        @Volatile private var statut: JSONObject? = null

        /** État du noyau ; attend la fin du chargement. Ne pas appeler sur le fil d'affichage. */
        fun noyau(): JSONObject = statut ?: instance.chargement.get().also { statut = it }

        fun noyauMisAJour(s: JSONObject) {
            statut = s
            Analyse.revoir()
        }

        val noyauPret get() = instance.chargement.isDone && runCatching { noyau() }.isSuccess
    }
}
