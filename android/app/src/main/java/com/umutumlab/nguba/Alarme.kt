package com.umutumlab.nguba

import android.app.KeyguardManager
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.Vibrator
import kotlin.math.PI
import kotlin.math.acos
import kotlin.math.sqrt

/**
 * Alarme antivol : le téléphone est posé, écran éteint. S'il est déplacé ou
 * débranché, il sonne jusqu'à ce que son propriétaire le déverrouille.
 */
class AlarmeService : Service(), SensorEventListener {
    private val h = Handler(Looper.getMainLooper())
    private var veille: PowerManager.WakeLock? = null
    /** Même déroulement, avec un son court à la place de la sirène. */
    private var simulation = false
    /** Position de repos, puis nombre de mesures récentes qui s'en écartent. */
    private var repos: FloatArray? = null
    private var ecarts = 0

    private val evenements = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) {
            when (i.action) {
                // Le propriétaire a déverrouillé son téléphone.
                Intent.ACTION_USER_PRESENT -> if (phase != "attente") arreter(c)
                Intent.ACTION_POWER_DISCONNECTED -> if (phase == "armee") alerter("Le chargeur a été débranché")
            }
        }
    }

    override fun onStartCommand(i: Intent?, flags: Int, id: Int): Int {
        val n = Alertes.alarme(this, "Alarme antivol", "Déverrouillez le téléphone pour l'arrêter")
        // La caméra n'est annoncée à Android que si l'utilisateur a accepté la photo.
        val photo = Memoire.photoVoleur && Photo.permise(this)
        val camera = if (photo && Build.VERSION.SDK_INT >= 30) ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA else 0
        if (Build.VERSION.SDK_INT >= 34) startForeground(Alertes.ALARME, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE or camera)
        else if (Build.VERSION.SDK_INT >= 30 && camera != 0) startForeground(Alertes.ALARME, n, camera)
        else startForeground(Alertes.ALARME, n)
        if (phase != "") return START_NOT_STICKY
        phase = "attente"
        simulation = i?.getBooleanExtra(SIMULATION, false) == true
        registerReceiver(evenements, IntentFilter(Intent.ACTION_USER_PRESENT).apply { addAction(Intent.ACTION_POWER_DISCONNECTED) })
        // Sans cela, le capteur s'arrête avec l'écran.
        veille = getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "nguba:alarme").apply { acquire(DUREE_MAX) }
        h.postDelayed(::armer, if (simulation) DELAI_SIMULATION else DELAI)
        h.postDelayed({ if (phase == "armee") { Memoire.journal("info", "Alarme antivol arrêtée après 12 heures"); stopSelf() } }, DUREE_MAX)
        return START_NOT_STICKY
    }

    private fun armer() {
        val sm = getSystemService(SensorManager::class.java)
        val capteur = sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
        if (capteur == null || !sm.registerListener(this, capteur, SensorManager.SENSOR_DELAY_NORMAL, 0)) {
            Memoire.journal("attention", "Alarme antivol impossible", "Ce téléphone n'a pas de capteur de mouvement.")
            return stopSelf()
        }
        phase = "armee"
        Sirene.vibrer(longArrayOf(0, 120))
        Memoire.journal("ok", if (simulation) "Simulation de l'alarme antivol" else "Alarme antivol armée")
    }

    override fun onAccuracyChanged(s: Sensor, precision: Int) {}

    override fun onSensorChanged(e: SensorEvent) {
        if (phase != "armee") return
        val r = repos ?: return e.values.copyOf(3).let { repos = it }
        if (bouge(r, e.values)) {
            // Un choc sur la table dure une ou deux mesures ; un téléphone pris en main, davantage.
            if (++ecarts >= 4) alerter("Le téléphone a été déplacé")
        } else {
            if (ecarts > 0) ecarts--
            // Le repos suit la dérive lente du capteur.
            for (i in 0..2) r[i] += (e.values[i] - r[i]) * 0.02f
        }
    }

    /** Quelques secondes de vibration pour que le propriétaire déverrouille, puis la sirène. */
    private fun alerter(motif: String) {
        phase = "alerte"
        Sirene.vibrer(longArrayOf(0, 300, 200), 0)
        h.postDelayed({
            if (phase != "alerte") return@postDelayed
            if (simulation) return@postDelayed simuler(motif)
            phase = "sirene"
            Memoire.journal("danger", "Alarme antivol déclenchée", motif)
            if (Memoire.photoVoleur) Photo.prendre(this)
            Sirene.sonner()
        }, GRACE)
    }

    private fun simuler(motif: String) {
        getSystemService(Vibrator::class.java).cancel()
        Sirene.essai()
        if (Memoire.photoVoleur) Photo.prendre(this)
        Memoire.journal("ok", "Simulation réussie", "$motif : la sirène aurait sonné.")
        Alertes.prevenir(this, "simulation", "Simulation réussie", "$motif : la vraie alarme aurait fait sonner la sirène.", "alarme", Alertes.INFOS)
        // La photo d'essai a besoin de quelques secondes.
        h.postDelayed(::stopSelf, if (Memoire.photoVoleur) 9000 else 1000)
    }

    override fun onDestroy() {
        if (!simulation && (phase == "sirene" || phase == "alerte")) Memoire.journal("ok", "Alarme antivol arrêtée")
        phase = ""
        h.removeCallbacksAndMessages(null)
        getSystemService(SensorManager::class.java).unregisterListener(this)
        getSystemService(Vibrator::class.java).cancel()
        Sirene.taire()
        runCatching { unregisterReceiver(evenements) }
        veille?.let { if (it.isHeld) it.release() }
        super.onDestroy()
    }

    override fun onBind(i: Intent?): IBinder? = null

    companion object {
        /** Le temps de poser le téléphone. */
        private const val DELAI = 10_000L
        private const val GRACE = 5_000L
        private const val DUREE_MAX = 12 * 3_600_000L
        private const val DELAI_SIMULATION = 4_000L
        private const val SIMULATION = "simulation"

        /** Vide, `attente`, `armee`, `alerte` ou `sirene`. */
        @Volatile var phase = ""
            private set

        /** Penché de plus de 12 degrés, ou secoué. */
        fun bouge(repos: FloatArray, v: FloatArray): Boolean {
            fun norme(a: FloatArray) = sqrt(a[0] * a[0] + a[1] * a[1] + a[2] * a[2])
            val (r, n) = norme(repos) to norme(v)
            if (r < 1 || n < 1) return true
            val cos = (repos[0] * v[0] + repos[1] * v[1] + repos[2] * v[2]) / (r * n)
            return acos(cos.coerceIn(-1f, 1f)) > 12 * PI / 180 || kotlin.math.abs(n - r) > 2
        }

        fun verrouillage(c: Context) = c.getSystemService(KeyguardManager::class.java).isDeviceSecure

        fun demarrer(c: Context, simulation: Boolean = false) = c.startForegroundService(Intent(c, AlarmeService::class.java).putExtra(SIMULATION, simulation))
        fun arreter(c: Context) {
            Sirene.arreterDistance()
            c.stopService(Intent(c, AlarmeService::class.java))
        }

        /** Phase à montrer, sirène commandée par SMS comprise. */
        val etat get() = phase.ifEmpty { if (Sirene.active) "sirene" else "" }
    }
}
