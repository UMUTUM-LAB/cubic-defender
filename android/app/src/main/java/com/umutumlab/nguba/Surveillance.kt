package com.umutumlab.nguba

import android.app.Service
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.FileObserver
import android.os.IBinder
import java.io.File
import java.util.concurrent.TimeUnit

/** Surveillance permanente : applications installées, fichiers téléchargés et comportements. */
class GardeService : Service() {
    private var dossier: FileObserver? = null

    private val paquets = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) {
            val p = i.data?.schemeSpecificPart ?: return
            val remplacement = i.getBooleanExtra(Intent.EXTRA_REPLACING, false)
            when (i.action) {
                Intent.ACTION_PACKAGE_ADDED -> Analyse.nouvelleApplication(p, remplacement)
                Intent.ACTION_PACKAGE_REMOVED -> if (!remplacement) Memoire.oublier(p)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        val f = IntentFilter(Intent.ACTION_PACKAGE_ADDED).apply {
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addDataScheme("package")
        }
        // Diffusions réservées au système : aucune application ne peut les imiter.
        registerReceiver(paquets, f)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val n = Alertes.permanente(this)
        if (Build.VERSION.SDK_INT >= 34) startForeground(Alertes.GARDE, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(Alertes.GARDE, n)
        active = true
        surveillerTelechargements()
        if (Memoire.comportements) Comportements.demarrer(this) else Comportements.arreter()
        return START_STICKY
    }

    private fun surveillerTelechargements() {
        dossier?.stopWatching()
        dossier = null
        if (!Memoire.telechargements || !Analyse.accesFichiers()) return
        val d = Analyse.dossierTelechargements()
        @Suppress("DEPRECATION")
        dossier = object : FileObserver(d.path, CLOSE_WRITE or MOVED_TO) {
            override fun onEvent(event: Int, path: String?) {
                // Fichiers en cours de téléchargement : ils seront renommés à la fin.
                if (path == null || path.startsWith(".pending-") || path.endsWith(".crdownload") || path.endsWith(".part")) return
                Analyse.nouveauFichier(File(d, path))
            }
        }.apply { startWatching() }
    }

    override fun onDestroy() {
        active = false
        dossier?.stopWatching()
        Comportements.arreter()
        unregisterReceiver(paquets)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        @Volatile var active = false
            private set

        /** Applique le réglage : démarre, met à jour ou arrête la surveillance. */
        fun appliquer(c: Context) {
            val i = Intent(c, GardeService::class.java)
            // Android peut refuser un démarrage depuis l'arrière-plan : la tâche quotidienne prend le relais.
            if (Memoire.garde) runCatching { c.startForegroundService(i) } else c.stopService(i)
        }
    }
}

class Demarrage : BroadcastReceiver() {
    override fun onReceive(c: Context, i: Intent) {
        if (i.action == Intent.ACTION_BOOT_COMPLETED || i.action == Intent.ACTION_MY_PACKAGE_REPLACED) GardeService.appliquer(c)
    }
}

/** Une fois par jour : signatures à jour, puis analyse rapide. */
class TacheQuotidienne : JobService() {
    override fun onStartJob(p: JobParameters): Boolean {
        NgubaApp.fond.execute {
            if (Memoire.majAuto) {
                try {
                    MisesAJour.chercher()
                } catch (e: Exception) {
                    Memoire.journal("info", "Mise à jour des signatures reportée", e.message ?: "")
                }
            }
            if (Memoire.garde) Analyse.lancer(complete = false, automatique = true)
            // L'analyse est la tâche suivante de la même file : la fin est annoncée après elle.
            NgubaApp.fond.execute { jobFinished(p, false) }
        }
        return true
    }

    override fun onStopJob(p: JobParameters) = true

    companion object {
        fun planifier(c: Context) {
            val js = c.getSystemService(JobScheduler::class.java)
            if (js.getPendingJob(1) != null) return
            js.schedule(
                JobInfo.Builder(1, ComponentName(c, TacheQuotidienne::class.java))
                    .setPeriodic(TimeUnit.DAYS.toMillis(1))
                    .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                    .setRequiresBatteryNotLow(true)
                    .setPersisted(true).build()
            )
        }
    }
}
