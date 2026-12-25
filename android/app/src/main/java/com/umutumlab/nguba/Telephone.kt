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
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/** Relève les réglages de sécurité du téléphone ; la note est calculée par le noyau. */
object Telephone {
    private val ctx: Context get() = NgubaApp.instance

    /** Note, conseils, et courbe des notes précédentes. */
    fun bilan(): JSONObject = Noyau.objet(Noyau.bilan(etat().toString())).let { it.put("courbe", Memoire.noterNote(it.getInt("score"))) }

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
            .put("user_cas", essai(Reseau::certificatsAjoutes))
            .put("play_protect", essai { when (global("package_verifier_user_consent")) { 1 -> true; -1 -> false; else -> null } })
            .put("accessibility", noms(droits.accessibilite))
            .put("admins", noms(droits.administrateurs))
            .put("installers", noms(installateurs()))
    }

    /** Réunit tout ce que Nguba sait déjà pour « Suis-je sur écoute ? ». */
    fun ecoute(): JSONObject {
        val droits = Analyse.Droits()
        val pm = ctx.packageManager
        val maintenant = System.currentTimeMillis()
        val derniere = Memoire.derniereAnalyse.ifEmpty { null }?.let { JSONObject(it).getLong("date") }
        val suspectes = Memoire.rapports().filter { it.getString("level") != "sain" && it.getString("package") !in Memoire.confiance }
        fun genre(r: JSONObject): String {
            val t = r.getJSONArray("threats")
            // « signature » : code d'un virus reconnu par une règle.
            val genres = (0 until t.length()).map { t.getJSONObject(it).getString("kind") }.map { if (it == "signature") "maliciel" else it }
            return listOf("espion", "maliciel", "suivi").firstOrNull { it in genres }
                ?: if ("peut suivre ce téléphone" in r.getJSONArray("reasons").toString()) "suivi" else ""
        }
        val releves = Memoire.comportementsReleves()
        val utilisations = (0 until releves.length()).map(releves::getJSONObject)
            .filter { it.getString("genre") in setOf("camera", "micro") && maintenant - it.getLong("date") < 7 * 86_400_000L }
            .filter { c -> c.getJSONArray("packages").let { l -> l.length() == 0 || (0 until l.length()).any { l.getString(it) !in Memoire.confiance } } }
        val ajoutees = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS).filter { !Analyse.nous(it.packageName) && !Analyse.systeme(it.applicationInfo) }
        val lecteurs = Comportements.composants("enabled_notification_listeners") + droits.accessibilite + droits.administrateurs
        fun acteurs(l: List<String>) = JSONArray(l.map(Comportements::acteur))
        val faits = JSONObject()
            .put("scan_hours", derniere?.let { (maintenant - it) / 3_600_000 } ?: JSONObject.NULL)
            .put("apps", JSONArray(suspectes.map { JSONObject().put("label", it.getString("label")).put("level", it.getString("level")).put("kind", genre(it)) }))
            .put("watch", GardeService.active && Memoire.comportements)
            .put("names", Build.VERSION.SDK_INT >= 29 && Comportements.accesUtilisation())
            .put("uses", JSONArray(utilisations.map { JSONObject().put("level", it.getString("level")).put("title", it.getString("title")) }))
            .put("controls", acteurs(ajoutees.map { it.packageName }.filter { it in lecteurs }))
            .put("hidden_mic", acteurs(ajoutees.filter { pm.checkPermission(android.Manifest.permission.RECORD_AUDIO, it.packageName) == PackageManager.PERMISSION_GRANTED }
                .map { it.packageName }.filterNot(Analyse::icone)))
            .put("network", GardeReseau.active)
            .put("contacts", Reseau.contactsConnus())
            .put("rooted", essai { debride() })
            .put("adb_wifi", essai { global("adb_wifi_enabled") == 1 })
            .put("user_cas", essai(Reseau::certificatsAjoutes))
            .put("proxy", essai(Reseau::relais))
        return Noyau.objet(Noyau.ecoute(faits.toString())).put("date", derniere ?: 0)
    }

    private fun debride() = Build.TAGS?.contains("test-keys") == true ||
        listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/app/Superuser.apk").any { File(it).exists() } ||
        runCatching { ctx.packageManager.getPackageInfo("com.topjohnwu.magisk", 0) }.isSuccess

    /** Noms affichés, sans les applications du système ni Nguba. */
    private fun noms(paquets: Collection<String>) = JSONArray(paquets.filterNot(Analyse::nous).mapNotNull { p ->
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
