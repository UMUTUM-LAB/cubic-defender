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
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/** Surveillance permanente : applications installées, fichiers téléchargés, comportements et réseau. */
class GardeService : Service() {
    private var dossier: FileObserver? = null
    private val releves = Executors.newSingleThreadScheduledExecutor()
    private var ronde: ScheduledFuture<*>? = null
    /** Fichiers de Téléchargements déjà vus : date et taille. */
    private val vus = ConcurrentHashMap<String, Pair<Long, Long>>()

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
        Reseau.surveiller()
        GardeReseau.appliquer(this)
        if (Memoire.comportements) Comportements.demarrer(this) else Comportements.arreter()
        return START_STICKY
    }

    private fun surveillerTelechargements() {
        val voulu = Memoire.telechargements && Analyse.accesFichiers()
        // Déjà en place : ne pas oublier un fichier arrivé depuis la dernière relecture.
        if (voulu && dossier != null) return
        dossier?.stopWatching()
        dossier = null
        ronde?.cancel(false)
        if (!voulu) return
        val d = Analyse.dossierTelechargements()
        @Suppress("DEPRECATION")
        dossier = object : FileObserver(d.path, CLOSE_WRITE or MOVED_TO) {
            override fun onEvent(event: Int, path: String?) {
                if (path != null) arrivee(File(d, path))
            }
        }.apply { startWatching() }
        // Les Android récents écrivent parfois sans prévenir l'observateur : le dossier est aussi relu.
        vus.clear()
        d.listFiles()?.forEach { vus[it.name] = marque(it) }
        ronde = releves.scheduleWithFixedDelay({ runCatching { relire(d) } }, RONDE, RONDE, TimeUnit.SECONDS)
    }

    private fun marque(f: File) = f.lastModified() to f.length()

    private fun relire(d: File) {
        val presents = d.listFiles() ?: return
        vus.keys.retainAll(presents.map { it.name }.toSet())
        // Un fichier modifié à l'instant est peut-être encore en cours d'écriture : au prochain tour.
        val limite = System.currentTimeMillis() - 3000
        presents.filter { it.isFile && it.lastModified() < limite }.forEach(::arrivee)
    }

    /** Analyse un fichier une seule fois, tant qu'il ne change pas. */
    private fun arrivee(f: File) {
        val n = f.name
        // Fichiers en cours de téléchargement : ils seront renommés à la fin.
        if (n.startsWith(".pending-") || n.endsWith(".crdownload") || n.endsWith(".part")) return
        val m = marque(f)
        if (vus.put(n, m) != m) Analyse.nouveauFichier(f)
    }

    override fun onDestroy() {
        active = false
        dossier?.stopWatching()
        releves.shutdownNow()
        Comportements.arreter()
        Reseau.arreter()
        GardeReseau.appliquer(this)
        unregisterReceiver(paquets)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        /** Secondes entre deux relectures du dossier Téléchargements. */
        private const val RONDE = 20L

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
