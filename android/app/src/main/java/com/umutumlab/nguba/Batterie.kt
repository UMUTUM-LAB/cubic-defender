package com.umutumlab.nguba

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.PowerManager

/** Ce que le téléphone peut supporter en ce moment. */
object Batterie {
    private val ctx: Context get() = NgubaApp.instance

    private fun etat(): Intent? = ctx.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))

    fun enCharge() = (etat()?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0) != 0

    /** Vrai si Nguba doit espacer ses relevés : batterie faible ou économiseur d'Android, hors charge. */
    fun menager(): Boolean {
        if (!Memoire.economie) return false
        val b = etat() ?: return false
        if (b.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) != 0) return false
        val plein = b.getIntExtra(BatteryManager.EXTRA_SCALE, 100).coerceAtLeast(1)
        return b.getIntExtra(BatteryManager.EXTRA_LEVEL, plein) * 100 / plein <= 20 ||
            ctx.getSystemService(PowerManager::class.java).isPowerSaveMode
    }

    /** Analyses menées de front : la moitié des cœurs, une seule sur un petit téléphone. */
    fun fils(): Int {
        if (menager() || ctx.getSystemService(ActivityManager::class.java).isLowRamDevice) return 1
        return (Runtime.getRuntime().availableProcessors() / 2).coerceIn(1, 4)
    }
}
