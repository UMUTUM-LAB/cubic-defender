package com.umutumlab.nguba

import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/** Relève les réglages de sécurité du téléphone ; la note est calculée par le noyau. */
object Telephone {
    private val ctx: Context get() = NgubaApp.instance

    fun bilan(): JSONObject = Noyau.objet(Noyau.bilan(etat().toString()))

    private fun <T> essai(f: () -> T): Any = runCatching(f).getOrNull() ?: JSONObject.NULL

    private fun global(nom: String) = Settings.Global.getInt(ctx.contentResolver, nom)

    private fun etat(): JSONObject {
        val droits = Analyse.Droits()
        return JSONObject()
            .put("screen_lock", essai { ctx.getSystemService(KeyguardManager::class.java).isDeviceSecure })
            .put("encrypted", essai {
                ctx.getSystemService(DevicePolicyManager::class.java).storageEncryptionStatus >= DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE
            })
            .put("adb", essai { global(Settings.Global.ADB_ENABLED) == 1 })
            .put("adb_wifi", essai { global("adb_wifi_enabled") == 1 })
            .put("developer", essai { global(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED) == 1 })
            .put("rooted", essai { debride() })
            .put("patch_days", essai { ChronoUnit.DAYS.between(LocalDate.parse(Build.VERSION.SECURITY_PATCH), LocalDate.now()) })
            .put("user_cas", essai {
                KeyStore.getInstance("AndroidCAStore").apply { load(null) }.aliases().asSequence().count { it.startsWith("user:") }
            })
            .put("play_protect", essai { when (global("package_verifier_user_consent")) { 1 -> true; -1 -> false; else -> null } })
            .put("accessibility", noms(droits.accessibilite))
            .put("admins", noms(droits.administrateurs))
            .put("installers", noms(installateurs()))
    }

    private fun debride() = Build.TAGS?.contains("test-keys") == true ||
        listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/app/Superuser.apk").any { File(it).exists() } ||
        runCatching { ctx.packageManager.getPackageInfo("com.topjohnwu.magisk", 0) }.isSuccess

    /** Noms affichés, sans les applications du système ni Nguba. */
    private fun noms(paquets: Collection<String>) = JSONArray(paquets.filter { it != ctx.packageName }.mapNotNull { p ->
        runCatching { ctx.packageManager.getApplicationInfo(p, 0) }.getOrNull()?.takeUnless { Analyse.systeme(it) }
            ?.loadLabel(ctx.packageManager)?.toString()
    })

    private fun installateurs(): List<String> {
        val ops = ctx.getSystemService(AppOpsManager::class.java)
        return ctx.packageManager.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            .filter { it.requestedPermissions?.contains(android.Manifest.permission.REQUEST_INSTALL_PACKAGES) == true }
            .filter { p ->
                val uid = p.applicationInfo?.uid ?: return@filter false
                runCatching {
                    @Suppress("DEPRECATION")
                    ops.checkOpNoThrow("android:request_install_packages", uid, p.packageName) == AppOpsManager.MODE_ALLOWED
                }.getOrDefault(false)
            }.map { it.packageName }
    }
}
