package com.umutumlab.nguba

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioTrack
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.VibrationEffect
import android.os.Vibrator
import kotlin.math.PI
import kotlin.math.sin

/** La sirène, partagée par l'alarme antivol et l'ordre reçu par SMS. À appeler sur le fil d'affichage. */
object Sirene {
    private const val FREQUENCE = 22_050
    private const val DUREE_MAX = 10 * 60_000L
    private val h = Handler(Looper.getMainLooper())
    private val ctx: Context get() = NgubaApp.instance
    private val am get() = ctx.getSystemService(AudioManager::class.java)
    private var son: AudioTrack? = null
    private var volumeAvant = -1
    private var veille: PowerManager.WakeLock? = null

    @Volatile var active = false
        private set

    /** Au volume maximal, jusqu'à [taire]. */
    fun sonner() {
        if (active) return
        active = true
        volumeAvant = am.getStreamVolume(AudioManager.STREAM_ALARM)
        son = piste().apply {
            setLoopPoints(0, FREQUENCE, -1)
            play()
        }
        vibrer(longArrayOf(0, 300, 200), 0)
        object : Runnable {
            override fun run() {
                if (!active) return
                // Le voleur peut baisser le son : il remonte aussitôt.
                runCatching { am.setStreamVolume(AudioManager.STREAM_ALARM, am.getStreamMaxVolume(AudioManager.STREAM_ALARM), 0) }
                h.postDelayed(this, 700)
            }
        }.run()
    }

    fun taire() {
        if (!active) return
        active = false
        son?.release()
        son = null
        ctx.getSystemService(Vibrator::class.java).cancel()
        runCatching { am.setStreamVolume(AudioManager.STREAM_ALARM, volumeAvant, 0) }
    }

    /** Un son court au volume actuel, pour la simulation. */
    fun essai() {
        val p = piste()
        p.play()
        h.postDelayed({ p.release() }, 700)
    }

    /* ---------- ordre reçu par SMS ---------- */

    private var aDistance = false
    private val fin = Runnable { arreterDistance() }
    private val deverrouillage = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) = arreterDistance()
    }

    fun sonnerDistance() {
        if (aDistance) return
        aDistance = true
        ctx.registerReceiver(deverrouillage, IntentFilter(Intent.ACTION_USER_PRESENT))
        veille = ctx.getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "nguba:sirene").apply { acquire(DUREE_MAX + 5000) }
        h.postDelayed(fin, DUREE_MAX)
        sonner()
    }

    fun arreterDistance() {
        if (!aDistance) return
        aDistance = false
        h.removeCallbacks(fin)
        ctx.unregisterReceiver(deverrouillage)
        veille?.let { if (it.isHeld) it.release() }
        taire()
        Memoire.journal("ok", "Sirène à distance arrêtée")
    }

    @Suppress("DEPRECATION")
    fun vibrer(rythme: LongArray, reprise: Int = -1) =
        ctx.getSystemService(Vibrator::class.java).vibrate(VibrationEffect.createWaveform(rythme, reprise),
            AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM).build())

    private fun piste() = AudioTrack.Builder()
        .setAudioAttributes(AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM).setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build())
        .setAudioFormat(AudioFormat.Builder().setSampleRate(FREQUENCE).setEncoding(AudioFormat.ENCODING_PCM_16BIT).setChannelMask(AudioFormat.CHANNEL_OUT_MONO).build())
        .setTransferMode(AudioTrack.MODE_STATIC).setBufferSizeInBytes(2 * FREQUENCE).build().apply { write(onde(), 0, FREQUENCE) }

    /** Une seconde qui monte et descend, sans raccord audible. */
    private fun onde(): ShortArray {
        var angle = 0.0
        return ShortArray(FREQUENCE) { i ->
            angle += 2 * PI * (1500 + 700 * sin(2 * PI * 2 * i / FREQUENCE)) / FREQUENCE
            (if (sin(angle) >= 0) 30000 else -30000).toShort()
        }
    }
}
