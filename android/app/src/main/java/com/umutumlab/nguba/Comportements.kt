package com.umutumlab.nguba

import android.Manifest
import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.database.ContentObserver
import android.hardware.camera2.CameraManager
import android.media.AudioManager
import android.media.AudioRecordingConfiguration
import android.media.MediaRecorder
import android.net.ConnectivityManager
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.PowerManager
import android.os.Process
import android.provider.Settings
import android.provider.Telephony
import org.json.JSONArray
import org.json.JSONObject

/**
 * Ce que font les applications : caméra, micro, nouveaux droits, envois de données.
 *
 * Android annonce à toute application que la caméra ou le micro s'allume, sans dire
 * pour qui. Avec l'accès aux données d'utilisation, on cherche alors qui est à l'écran
 * et qui tourne en arrière-plan avec l'autorisation. Le noyau juge (behavior.rs).
 */
object Comportements {
    private const val JOUR = 86_400_000L
    private const val RELEVE = 15 * 60_000L
    /** AudioSource.HOTWORD : réservé au système, absent du SDK public. */
    private const val SOURCE_MOT_CLE = 1999

    private val ctx: Context get() = NgubaApp.instance
    private val pm: PackageManager get() = ctx.packageManager
    private var fil: HandlerThread? = null
    private var h: Handler? = null

    /** Utilisation en cours : début et titre (connu une fois jugée). */
    private class Usage(val debut: Long) { var titre: String? = null }

    private val cameras = mutableSetOf<String>()
    private var camera: Usage? = null
    private val micros = mutableMapOf<Int, Usage>()
    /** Dernière alerte par sujet, pour ne pas répéter. */
    private val prevenus = java.util.concurrent.ConcurrentHashMap<String, Long>()

    private val ecouteCamera = object : CameraManager.AvailabilityCallback() {
        override fun onCameraUnavailable(id: String) {
            cameras.add(id)
            if (camera == null && !QrActivity.active && !Photo.active) camera = Usage(System.currentTimeMillis()).also { plusTard(it, true, false) }
        }

        override fun onCameraAvailable(id: String) {
            cameras.remove(id)
            if (cameras.isEmpty()) camera = camera?.let(::fin)
        }
    }

    private val ecouteMicro = object : AudioManager.AudioRecordingCallback() {
        override fun onRecordingConfigChanged(configs: List<AudioRecordingConfiguration>) = micro(configs)
    }

    private fun micro(configs: List<AudioRecordingConfiguration>) {
        // Android rend déjà sourde une application qui n'a pas le droit d'écouter.
        val actifs = configs.filter { Build.VERSION.SDK_INT < 29 || !it.isClientSilenced }.associateBy { it.clientAudioSessionId }
        (micros.keys - actifs.keys).forEach { micros.remove(it)?.let(::fin) }
        for ((session, c) in actifs) {
            if (session in micros) continue
            val assistant = c.clientAudioSource == SOURCE_MOT_CLE || c.clientAudioSource == MediaRecorder.AudioSource.VOICE_RECOGNITION
            micros[session] = Usage(System.currentTimeMillis()).also { plusTard(it, false, assistant) }
        }
    }

    private val ecouteReglages = object : ContentObserver(null) {
        override fun onChange(soi: Boolean, uri: Uri?) { h?.post(::releverSansRisque) }
    }

    @Synchronized fun demarrer(c: Context) {
        if (fil != null) return
        val t = HandlerThread("nguba-comportements").apply { start() }
        val poste = Handler(t.looper)
        fil = t
        h = poste
        poste.post {
            runCatching { c.getSystemService(CameraManager::class.java).registerAvailabilityCallback(ecouteCamera, poste) }
            val audio = c.getSystemService(AudioManager::class.java)
            audio.registerAudioRecordingCallback(ecouteMicro, poste)
            micro(audio.activeRecordingConfigurations)
        }
        for (r in listOf(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES, "enabled_notification_listeners", Settings.Secure.DEFAULT_INPUT_METHOD)) {
            c.contentResolver.registerContentObserver(Settings.Secure.getUriFor(r), false, ecouteReglages)
        }
        poste.post(object : Runnable {
            override fun run() {
                releverSansRisque()
                poste.postDelayed(this, if (Batterie.menager()) RELEVE * 4 else RELEVE)
            }
        })
    }

    @Synchronized fun arreter() {
        val t = fil ?: return
        val poste = h!!
        ctx.contentResolver.unregisterContentObserver(ecouteReglages)
        ctx.getSystemService(CameraManager::class.java).unregisterAvailabilityCallback(ecouteCamera)
        ctx.getSystemService(AudioManager::class.java).unregisterAudioRecordingCallback(ecouteMicro)
        poste.removeCallbacksAndMessages(null)
        poste.post {
            Banque.arreter(poste)
            cameras.clear()
            camera = null
            micros.clear()
        }
        t.quitSafely()
        fil = null
        h = null
    }

    fun accesUtilisation() = accorde("android:get_usage_stats", Process.myUid(), ctx.packageName)

    @Suppress("DEPRECATION")
    private fun accorde(operation: String, uid: Int, paquet: String) = reglage(operation, uid, paquet) == true

    /** `null` si Android refuse de répondre : jusqu'à Android 9, une application ne lit que ses propres réglages. */
    private fun reglage(operation: String, uid: Int, paquet: String): Boolean? = runCatching {
        ctx.getSystemService(AppOpsManager::class.java).checkOpNoThrow(operation, uid, paquet) == AppOpsManager.MODE_ALLOWED
    }.getOrNull()

    /* ---------- caméra et micro ---------- */

    /** Un instant après, pour que l'écran et l'application active soient à jour. */
    private fun plusTard(u: Usage, camera: Boolean, assistant: Boolean) {
        h?.postDelayed({
            try {
                juger(u, camera, assistant)
            } catch (e: Exception) {
                Memoire.journal("attention", "Utilisation ${if (camera) "de la caméra" else "du micro"} non vérifiée", e.message ?: "")
            }
        }, 1200)
    }

    private fun fin(u: Usage): Usage? {
        val duree = System.currentTimeMillis() - u.debut
        // Après l'avis du noyau, qui peut encore attendre dans la file.
        h?.postDelayed({ u.titre?.let { Memoire.noterDuree(it, duree) } }, 1500)
        return null
    }

    private fun juger(u: Usage, camera: Boolean, assistant: Boolean) {
        val droit = if (camera) Manifest.permission.CAMERA else Manifest.permission.RECORD_AUDIO
        val (devant, derriere) = actives()
        fun autorisee(p: String) = !Analyse.nous(p) && pm.checkPermission(droit, p) == PackageManager.PERMISSION_GRANTED
        val mode = ctx.getSystemService(AudioManager::class.java).mode
        val faits = JSONObject()
            .put("camera", camera)
            .put("screen_on", ctx.getSystemService(PowerManager::class.java).isInteractive)
            .put("locked", ctx.getSystemService(KeyguardManager::class.java).isKeyguardLocked)
            .put("call", mode == AudioManager.MODE_IN_CALL || mode == AudioManager.MODE_IN_COMMUNICATION)
            .put("assistant", assistant)
            .put("foreground", devant?.takeIf(::autorisee)?.let(::acteur) ?: JSONObject.NULL)
            .put("background", JSONArray(derriere.filter { it != devant && autorisee(it) }.map(::acteur)))
        NgubaApp.noyau()
        val v = Noyau.objet(Noyau.comportement("acces", faits.toString()))
        u.titre = v.getString("title")
        noter(v.put("genre", if (camera) "camera" else "micro"), 6 * 3_600_000L)
    }

    /** Application à l'écran, et applications avec un service actif visible (Android 10 et plus). */
    private fun actives(): Pair<String?, Set<String>> {
        if (!accesUtilisation()) return null to emptySet()
        val fin = System.currentTimeMillis()
        val l = ctx.getSystemService(UsageStatsManager::class.java).queryEvents(fin - 2 * JOUR, fin + 1000) ?: return null to emptySet()
        val e = UsageEvents.Event()
        var devant: Pair<String, String?>? = null
        val services = mutableSetOf<Pair<String, String?>>()
        while (l.getNextEvent(e)) {
            val qui = (e.packageName ?: continue) to e.className
            when (e.eventType) {
                UsageEvents.Event.ACTIVITY_RESUMED -> devant = qui
                UsageEvents.Event.ACTIVITY_PAUSED, UsageEvents.Event.ACTIVITY_STOPPED -> if (devant == qui) devant = null
                UsageEvents.Event.FOREGROUND_SERVICE_START -> services.add(qui)
                UsageEvents.Event.FOREGROUND_SERVICE_STOP -> services.remove(qui)
                UsageEvents.Event.DEVICE_SHUTDOWN, UsageEvents.Event.DEVICE_STARTUP -> { devant = null; services.clear() }
            }
        }
        return devant?.first to services.map { it.first }.toSet()
    }

    fun acteur(paquet: String): JSONObject {
        val a = runCatching { pm.getApplicationInfo(paquet, 0) }.getOrNull()
        val r = Memoire.rapport(paquet)?.optJSONObject("rapport")
        return JSONObject().put("package", paquet)
            .put("label", a?.loadLabel(pm)?.toString() ?: paquet)
            .put("system", Analyse.systeme(a))
            .put("external", r?.optString("origin") == "externe")
            .put("level", r?.optString("level") ?: "")
            .put("trusted", paquet in Memoire.confiance)
    }

    /** Garde le comportement et prévient si besoin, au plus une fois par `repos` et par sujet. */
    fun noter(v: JSONObject, repos: Long, vue: String = "comportements") {
        val maintenant = System.currentTimeMillis()
        v.put("date", maintenant)
        Memoire.noterComportement(v)
        val titre = v.getString("title")
        if (!v.getBoolean("notify") || maintenant - (prevenus[titre] ?: 0) < repos) return
        prevenus[titre] = maintenant
        Memoire.journal(v.getString("level"), titre, v.getString("detail"))
        Alertes.prevenir(ctx, titre, titre, v.getString("detail"), vue, Alertes.niveau(v.getString("level")))
    }

    /* ---------- droits et envois, relevés régulièrement ---------- */

    private fun releverSansRisque() {
        try {
            NgubaApp.noyau()
            droits()
            h?.let(Banque::revoir)
            for ((paquet, octets) in envois()) {
                val v = Noyau.lire(Noyau.comportement("envoi", JSONObject().put("app", acteur(paquet)).put("bytes", octets).toString())) as JSONObject? ?: continue
                // Le total bouge à chaque relevé : une seule ligne par application et par jour.
                if (System.currentTimeMillis() - (prevenus["envoi $paquet"] ?: 0) < JOUR) continue
                prevenus["envoi $paquet"] = System.currentTimeMillis()
                noter(v.put("genre", "envoi"), JOUR)
            }
        } catch (e: Exception) {
            Memoire.journal("attention", "Relevé des comportements reporté", e.message ?: "")
        }
    }

    /** Droits sensibles accordés à chaque application ajoutée : { paquet: [droit] }. */
    private fun releverDroits(): JSONObject {
        val r = JSONObject()
        val speciaux = Analyse.Droits()
        val notifications = composants("enabled_notification_listeners")
        val clavier = composants(Settings.Secure.DEFAULT_INPUT_METHOD)
        val sms = runCatching { Telephony.Sms.getDefaultSmsPackage(ctx) }.getOrNull()
        for (p in pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)) {
            val a = p.applicationInfo ?: continue
            if (Analyse.systeme(a) || Analyse.nous(p.packageName)) continue
            val n = p.packageName
            r.put(n, JSONArray(buildList {
                if (n in speciaux.accessibilite) add("accessibilite")
                if (n in speciaux.administrateurs) add("admin")
                if (n in notifications) add("notifications")
                if (n in clavier) add("clavier")
                if (n == sms) add("sms_defaut")
                if (demande(p, Manifest.permission.SYSTEM_ALERT_WINDOW)) when (reglage("android:system_alert_window", a.uid, n)) {
                    true -> add("superposition")
                    null -> add("superposition_demandee")
                    false -> {}
                }
                for ((droit, cle) in DROITS) if (cle !in this && donne(p, droit)) add(cle)
            }))
        }
        return r
    }

    private fun droits() {
        val avant = Memoire.droitsConnus()
        val apres = releverDroits()
        // Premier relevé : point de départ, rien à annoncer.
        if (avant != null) for (n in apres.keys()) {
            val faits = JSONObject().put("app", acteur(n)).put("before", avant.optJSONArray(n) ?: JSONArray()).put("now", apres.getJSONArray(n))
            (Noyau.lire(Noyau.comportement("droits", faits.toString())) as JSONObject?)?.let { noter(it.put("genre", "droits"), 0, "comptes") }
        }
        if (avant?.toString() != apres.toString()) Memoire.retenirDroits(apres)
    }

    /** Pour l'écran « Mes comptes » : qui peut lire les codes ou l'écran. */
    fun comptes(): JSONArray = Noyau.liste(Noyau.comptes(titulaires().toString()))

    /** Chaque application ajoutée avec ses droits sensibles. */
    fun titulaires(): JSONArray {
        val d = releverDroits()
        return JSONArray(d.keys().asSequence().map { JSONObject().put("app", acteur(it)).put("rights", d.getJSONArray(it)) }.toList())
    }

    /** Relève les droits sans attendre le prochain tour : nouvelle application, réglage changé. */
    fun revoir() { h?.post(::releverSansRisque) }

    /** Applications inscrites dans un réglage du système (« paquet/service:paquet/service »). */
    fun composants(reglage: String): Set<String> = runCatching { Settings.Secure.getString(ctx.contentResolver, reglage) }.getOrNull()
        .orEmpty().split(':').map { it.substringBefore('/') }.toSet()

    private fun demande(p: PackageInfo, droit: String) = p.requestedPermissions?.contains(droit) == true

    private fun donne(p: PackageInfo, droit: String): Boolean {
        val i = p.requestedPermissions?.indexOf(droit) ?: -1
        return i >= 0 && p.requestedPermissionsFlags!![i] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
    }

    /** Octets envoyés hors de l'écran depuis 24 heures, par application. */
    private fun envois(): Map<String, Long> {
        if (!accesUtilisation()) return emptyMap()
        val nsm = ctx.getSystemService(NetworkStatsManager::class.java)
        val fin = System.currentTimeMillis()
        val parUid = mutableMapOf<Int, Long>()
        @Suppress("DEPRECATION")
        for (reseau in listOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)) runCatching {
            nsm.querySummary(reseau, null, fin - JOUR, fin).use { s ->
                val b = NetworkStats.Bucket()
                while (s.hasNextBucket()) {
                    s.getNextBucket(b)
                    if (b.uid >= Process.FIRST_APPLICATION_UID && b.state != NetworkStats.Bucket.STATE_FOREGROUND) parUid.merge(b.uid, b.txBytes, Long::plus)
                }
            }
        }
        return parUid.mapNotNull { (uid, o) -> pm.getPackagesForUid(uid)?.firstOrNull()?.let { it to o } }.toMap()
    }

    /** Pour l'écran « Comportements ». */
    fun resume(): JSONObject = JSONObject()
        .put("releves", Memoire.comportementsReleves())
        .put("identifiable", Build.VERSION.SDK_INT >= 29)
        .put("envois", JSONArray(envois().filter { it.value >= 1_000_000 && it.key != ctx.packageName }.entries.sortedByDescending { it.value }.take(5)
            .map { acteur(it.key).put("bytes", it.value) }))

    private val DROITS = listOf(
        Manifest.permission.CAMERA to "camera",
        Manifest.permission.RECORD_AUDIO to "micro",
        Manifest.permission.ACCESS_FINE_LOCATION to "position",
        Manifest.permission.ACCESS_COARSE_LOCATION to "position",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "position_fond",
        Manifest.permission.READ_SMS to "sms",
        Manifest.permission.RECEIVE_SMS to "sms",
        Manifest.permission.READ_CALL_LOG to "appels",
        Manifest.permission.READ_CONTACTS to "contacts",
    )
}
