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
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioTrack
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.VibrationEffect
import android.os.Vibrator
import kotlin.math.PI
import kotlin.math.acos
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Alarme antivol : le téléphone est posé, écran éteint. S'il est déplacé ou
 * débranché, il sonne jusqu'à ce que son propriétaire le déverrouille.
 */
class AlarmeService : Service(), SensorEventListener {
    private val h = Handler(Looper.getMainLooper())
    private var veille: PowerManager.WakeLock? = null
    private var son: AudioTrack? = null
    private var volumeAvant = -1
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
        if (Build.VERSION.SDK_INT >= 34) startForeground(Alertes.ALARME, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(Alertes.ALARME, n)
        if (phase != "") return START_NOT_STICKY
        phase = "attente"
        registerReceiver(evenements, IntentFilter(Intent.ACTION_USER_PRESENT).apply { addAction(Intent.ACTION_POWER_DISCONNECTED) })
        // Sans cela, le capteur s'arrête avec l'écran.
        veille = getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "nguba:alarme").apply { acquire(DUREE_MAX) }
        h.postDelayed(::armer, DELAI)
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
        vibrer(longArrayOf(0, 120))
        Memoire.journal("ok", "Alarme antivol armée")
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
        vibrer(longArrayOf(0, 300, 200), 0)
        h.postDelayed({
            if (phase != "alerte") return@postDelayed
            phase = "sirene"
            Memoire.journal("danger", "Alarme antivol déclenchée", motif)
            hurler()
        }, GRACE)
    }

    private fun hurler() {
        val am = getSystemService(AudioManager::class.java)
        if (volumeAvant < 0) volumeAvant = am.getStreamVolume(AudioManager.STREAM_ALARM)
        son = AudioTrack.Builder()
            .setAudioAttributes(AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM).setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build())
            .setAudioFormat(AudioFormat.Builder().setSampleRate(FREQUENCE).setEncoding(AudioFormat.ENCODING_PCM_16BIT).setChannelMask(AudioFormat.CHANNEL_OUT_MONO).build())
            .setTransferMode(AudioTrack.MODE_STATIC).setBufferSizeInBytes(2 * FREQUENCE).build().apply {
                write(sirene(), 0, FREQUENCE)
                setLoopPoints(0, FREQUENCE, -1)
                play()
            }
        val fort = object : Runnable {
            override fun run() {
                if (phase != "sirene") return
                // Le voleur peut baisser le son : il remonte aussitôt.
                runCatching { am.setStreamVolume(AudioManager.STREAM_ALARM, am.getStreamMaxVolume(AudioManager.STREAM_ALARM), 0) }
                h.postDelayed(this, 700)
            }
        }
        fort.run()
    }

    @Suppress("DEPRECATION")
    private fun vibrer(rythme: LongArray, reprise: Int = -1) =
        getSystemService(Vibrator::class.java).vibrate(VibrationEffect.createWaveform(rythme, reprise),
            AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM).build())

    override fun onDestroy() {
        if (phase == "sirene" || phase == "alerte") Memoire.journal("ok", "Alarme antivol arrêtée")
        phase = ""
        h.removeCallbacksAndMessages(null)
        getSystemService(SensorManager::class.java).unregisterListener(this)
        getSystemService(Vibrator::class.java).cancel()
        son?.release()
        if (volumeAvant >= 0) runCatching { getSystemService(AudioManager::class.java).setStreamVolume(AudioManager.STREAM_ALARM, volumeAvant, 0) }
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
        private const val FREQUENCE = 22_050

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

        /** Une seconde de sirène qui monte et descend, sans raccord audible. */
        private fun sirene(): ShortArray {
            var angle = 0.0
            return ShortArray(FREQUENCE) { i ->
                angle += 2 * PI * (1500 + 700 * sin(2 * PI * 2 * i / FREQUENCE)) / FREQUENCE
                (if (sin(angle) >= 0) 30000 else -30000).toShort()
            }
        }

        fun verrouillage(c: Context) = c.getSystemService(KeyguardManager::class.java).isDeviceSecure

        fun demarrer(c: Context) = c.startForegroundService(Intent(c, AlarmeService::class.java))
        fun arreter(c: Context) = c.stopService(Intent(c, AlarmeService::class.java))
    }
}
