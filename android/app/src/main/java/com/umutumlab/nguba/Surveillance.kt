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
import android.os.Environment
import android.os.IBinder
import android.os.SystemClock
import android.os.storage.StorageManager
import java.io.File
import java.time.Duration
import java.time.LocalDateTime
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/** Surveillance permanente : applications installées, fichiers téléchargés, comportements et réseau. */
class GardeService : Service() {
    private val observateurs = ConcurrentHashMap<String, FileObserver>()
    private val releves = Executors.newSingleThreadScheduledExecutor()
    private var ronde: ScheduledFuture<*>? = null
    /** Fichiers reçus déjà vus : date et taille. */
    private val vus = ConcurrentHashMap<String, Pair<Long, Long>>()

    private val paquets = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) {
            val p = i.data?.schemeSpecificPart ?: return
            val remplacement = i.getBooleanExtra(Intent.EXTRA_REPLACING, false)
            when (i.action) {
                Intent.ACTION_PACKAGE_ADDED -> Analyse.nouvelleApplication(p, remplacement)
                Intent.ACTION_PACKAGE_REMOVED -> if (!remplacement) { Memoire.oublier(p); Alertes.retirer(c, p) }
            }
            Comportements.revoir()
            if (!remplacement || i.action == Intent.ACTION_PACKAGE_ADDED) releves.execute { runCatching { Historique.relever() } }
        }
    }

    private val supports = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) {
            val d = File(i.data?.path ?: return)
            // Le stockage interne est annoncé de la même façon.
            if (d.startsWith(Environment.getExternalStorageDirectory())) return
            if (i.action != Intent.ACTION_MEDIA_MOUNTED) return Analyse.supportRetire(d)
            // Au démarrage du téléphone, la carte mémoire est montée aussi : l'analyse de nuit s'en charge.
            if (Memoire.telechargements && Analyse.accesFichiers() && SystemClock.elapsedRealtime() > 180_000) Analyse.support(d)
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
        registerReceiver(supports, IntentFilter(Intent.ACTION_MEDIA_MOUNTED).apply {
            addAction(Intent.ACTION_MEDIA_EJECT)
            addAction(Intent.ACTION_MEDIA_REMOVED)
            addAction(Intent.ACTION_MEDIA_BAD_REMOVAL)
            addDataScheme("file")
        })
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val n = Alertes.permanente(this)
        if (Build.VERSION.SDK_INT >= 34) startForeground(Alertes.GARDE, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(Alertes.GARDE, n)
        active = true
        surveillerTelechargements()
        Reseau.surveiller()
        GardeReseau.appliquer(this)
        Urgence.rappeler(this)
        if (Memoire.comportements) Comportements.demarrer(this) else Comportements.arreter()
        return START_STICKY
    }

    private fun surveillerTelechargements() {
        val voulu = Memoire.telechargements && Analyse.accesFichiers()
        // Déjà en place : ne pas oublier un fichier arrivé depuis la dernière relecture.
        if (voulu && ronde != null) return
        arreterTelechargements()
        if (!voulu) return
        vus.clear()
        Supports.arrivees().forEach { suivre(it, neuf = false) }
        var tour = 0
        ronde = releves.scheduleWithFixedDelay({
            tour++
            // Batterie faible : l'observateur continue, la relecture s'espace.
            if (!Batterie.menager() || tour % 6 == 0) runCatching {
                if (tour % 3 == 0) Supports.arrivees().filterNot { observateurs.containsKey(it.path) }.forEach { suivre(it, neuf = true) }
                observateurs.keys.forEach { if (tour % 3 == 0 || it == Analyse.dossierTelechargements().path) relire(File(it)) }
            }
        }, RONDE, RONDE, TimeUnit.SECONDS)
    }

    private fun arreterTelechargements() {
        ronde?.cancel(false)
        ronde = null
        observateurs.values.forEach { it.stopWatching() }
        observateurs.clear()
    }

    /** Observe un dossier ; [neuf] : il vient d'apparaître, donc tout son contenu est nouveau. */
    private fun suivre(d: File, neuf: Boolean) {
        @Suppress("DEPRECATION")
        observateurs[d.path] = object : FileObserver(d.path, CLOSE_WRITE or MOVED_TO) {
            override fun onEvent(event: Int, path: String?) {
                if (path != null) arrivee(File(d, path))
            }
        }.apply { startWatching() }
        // Les Android récents écrivent parfois sans prévenir l'observateur : le dossier est aussi relu.
        if (!neuf) d.listFiles()?.forEach { if (it.isFile) vus[it.path] = marque(it) }
    }

    private fun marque(f: File) = f.lastModified() to f.length()

    private fun relire(d: File) {
        val presents = d.listFiles() ?: return
        val chemins = presents.map { it.path }.toSet()
        vus.keys.removeAll { File(it).parent == d.path && it !in chemins }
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
        if (vus.put(f.path, m) != m) Analyse.nouveauFichier(f)
    }

    override fun onDestroy() {
        active = false
        arreterTelechargements()
        releves.shutdownNow()
        Comportements.arreter()
        Reseau.arreter()
        GardeReseau.appliquer(this)
        unregisterReceiver(paquets)
        unregisterReceiver(supports)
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
                    Memoire.journal("info", "Mise à jour des listes de menaces reportée", e.message ?: "")
                }
            }
            runCatching { Telephone.bilan() }
            runCatching { NgubaApp.noyau(); Controle.verifier(this) }
            // Inutile juste après une analyse complète, comme celle de la nuit.
            if (Memoire.garde && !Analyse.completeRecente()) Analyse.lancer(complete = false, automatique = true)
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

/** Analyse complète la nuit, seulement en charge. Les fichiers inchangés ne sont pas relus. */
class TacheNuit : JobService() {
    override fun onStartJob(p: JobParameters): Boolean {
        val heure = LocalDateTime.now().hour
        val bonne = Memoire.nuit && Memoire.garde && (heure >= DEBUT || heure < FIN)
        NgubaApp.fond.execute {
            if (bonne) Analyse.lancer(complete = true, automatique = true)
            NgubaApp.fond.execute {
                jobFinished(p, false)
                planifier(this, true)
            }
        }
        return true
    }

    /** Débranché : la batterie passe avant. Autre limite d'Android : l'analyse se termine d'elle-même. */
    override fun onStopJob(p: JobParameters): Boolean {
        if (!Batterie.enCharge()) Analyse.arreter()
        planifier(this, true)
        return false
    }

    companion object {
        private const val DEBUT = 23
        private const val FIN = 6

        /** Prochaine nuit ; Android attend que le téléphone soit branché. */
        fun planifier(c: Context, refaire: Boolean = false) {
            val js = c.getSystemService(JobScheduler::class.java)
            if (!refaire && js.getPendingJob(2) != null) return
            val maintenant = LocalDateTime.now()
            val debut = maintenant.toLocalDate().atTime(DEBUT, 0).let { if (it.isAfter(maintenant)) it else it.plusDays(1) }
            js.schedule(
                JobInfo.Builder(2, ComponentName(c, TacheNuit::class.java))
                    .setMinimumLatency(Duration.between(maintenant, debut).toMillis())
                    .setRequiresCharging(true)
                    .setPersisted(true).build()
            )
        }
    }
}

/** Dossiers où arrivent des fichiers venus d'ailleurs, et supports amovibles. */
object Supports {
    /** Navigateurs, messageries, Bluetooth et applications de partage. */
    private val DOSSIERS = listOf(
        "Download", "Download/Telegram", "Download/Bluetooth", "Download/Quick Share", "Download/Nearby Share",
        "Bluetooth", "bluetooth", "Documents", "Telegram/Telegram Documents",
        "WhatsApp/Media/WhatsApp Documents", "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents",
        "Android/media/com.whatsapp.w4b/WhatsApp Business/Media/WhatsApp Business Documents",
        "Xender/app", "Xender/other", "SHAREit/apps", "SHAREit/files",
    )

    fun arrivees(): List<File> {
        val racine = Environment.getExternalStorageDirectory()
        // Le stockage ignore la casse : « Bluetooth » et « bluetooth » sont le même dossier.
        return (listOf(Analyse.dossierTelechargements()) + DOSSIERS.map { File(racine, it) }).filter { it.isDirectory }.distinctBy { it.path.lowercase() }
    }

    /** Cartes mémoire et clés USB que Nguba peut lire. */
    fun branches(): List<File> = NgubaApp.instance.getSystemService(StorageManager::class.java).storageVolumes
        .filter { it.isRemovable && it.state == Environment.MEDIA_MOUNTED }
        .mapNotNull { v -> if (Build.VERSION.SDK_INT >= 30) v.directory else v.uuid?.let { File("/storage", it) } }
        .filter { it.canRead() }
}
