package com.umutumlab.nguba

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.app.NotificationManager
import android.content.Context
import android.content.res.Configuration
import android.os.Build
import android.os.PowerManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.DateFormat
import java.util.Date
import java.util.Locale

/** Nguba marche-t-elle bien sur ce téléphone ? Chaque point vient avec le geste qui le répare. */
object Diagnostic {
    private val ctx: Context get() = NgubaApp.instance
    private const val JOUR = 86_400_000L

    /** `etat` : ok, info ou attention, ou danger. `geste` : ce que l'interface doit ouvrir. */
    private fun point(id: String, etat: String, titre: String, detail: String = "", geste: String = "") =
        JSONObject().put("id", id).put("state", etat).put("title", titre).put("detail", detail).put("geste", geste)

    fun faire(): JSONObject {
        val l = listOfNotNull(noyau(), reconnaissance(), signatures(), serveur(), analyse(), surveillance(), alertes(), batterie(), fichiers(), utilisation(), reseau(), module(), place(), arrets(), originale())
        val pire = listOf("danger", "attention").firstOrNull { e -> l.any { it.getString("state") == e } } ?: "ok"
        val n = l.count { it.getString("state") in setOf("danger", "attention") }
        return JSONObject().put("level", pire).put("points", n).put("checks", JSONArray(l))
    }

    private fun noyau() = runCatching { NgubaApp.noyau() }.fold(
        { point("noyau", "ok", "Le moteur d'analyse marche", "${it.getInt("rules")} règles chargées.") },
        { point("noyau", "danger", "Le moteur d'analyse ne démarre pas", "Redémarrez le téléphone. Si rien ne change, réinstallez Nguba par-dessus : vos réglages sont gardés.") },
    )

    /** Fichier d'essai reconnu par tous les antivirus, écrit dans nos données privées puis effacé. */
    private fun reconnaissance(): JSONObject {
        val f = File(ctx.cacheDir, "diagnostic.com")
        return try {
            // Assemblé au moment de l'essai : entier dans l'APK, il ferait passer Nguba pour un virus.
            f.writeText(listOf("X5O!P%@AP[4\\PZX54(P^)7CC)7}\$", "EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!\$", "H+H*").joinToString(""))
            if (Noyau.lire(Noyau.analyserFichier(f.path)) != null) point("essai", "ok", "Un faux virus d'essai est bien reconnu")
            else point("essai", "danger", "Le faux virus d'essai n'est pas reconnu", "Mettez à jour les listes de menaces, puis refaites ce diagnostic.", "maj")
        } catch (e: Exception) {
            point("essai", "attention", "L'essai de reconnaissance n'a pas pu être fait", "Il manque peut-être de la place sur le téléphone.")
        } finally {
            f.delete()
        }
    }

    private fun signatures(): JSONObject {
        val age = System.currentTimeMillis() - Memoire.derniereMaj
        return if (age < 4 * JOUR) point("signatures", "ok", "Listes de menaces vérifiées récemment")
        else point("signatures", "attention", "Listes de menaces non vérifiées depuis plus de 4 jours", if (Memoire.majAuto) "Il suffit d'une connexion à Internet." else "La mise à jour automatique est arrêtée.", "maj")
    }

    private fun serveur() = when {
        Memoire.urgence != 0L -> point("serveur", "info", "Internet est coupé par le bouton « Urgence »", "", "urgence")
        MisesAJour.joignable() -> point("serveur", "ok", "Le serveur des mises à jour répond")
        else -> point("serveur", "attention", "Le serveur des mises à jour ne répond pas", "Vérifiez votre connexion. Certains réseaux bloquent GitHub : essayez avec un autre.")
    }

    private fun analyse(): JSONObject {
        val d = Memoire.derniereAnalyse.ifEmpty { return point("analyse", "attention", "Aucune analyse faite", "Lancez une analyse complète depuis l'accueil.", "accueil") }.let(::JSONObject)
        return if (System.currentTimeMillis() - d.getLong("date") < 14 * JOUR) point("analyse", "ok", "Téléphone analysé récemment")
        else point("analyse", "attention", "Aucune analyse depuis plus de deux semaines", "Lancez une analyse complète depuis l'accueil.", "accueil")
    }

    private fun surveillance() = when {
        !Memoire.garde -> point("garde", "attention", "La surveillance est arrêtée", "Les nouvelles applications ne sont pas vérifiées à leur arrivée.", "reglages")
        GardeService.active -> point("garde", "ok", "La surveillance est en marche")
        else -> point("garde", "danger", "La surveillance a été coupée par le téléphone", "Autorisez Nguba à fonctionner sans restriction de batterie, puis rouvrez-la.", "batterie")
    }

    private fun alertes(): JSONObject {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        return when {
            !nm.areNotificationsEnabled() -> point("alertes", "danger", "Nguba ne peut pas vous prévenir", "Les notifications sont coupées.", "notifications")
            nm.getNotificationChannel(Alertes.DANGER)?.importance == NotificationManager.IMPORTANCE_NONE -> point("alertes", "danger", "Les alertes de danger sont coupées", "Rallumez « Dangers » dans les notifications de Nguba.", "notifications")
            else -> point("alertes", "ok", "Les alertes peuvent s'afficher")
        }
    }

    private fun batterie() = if (ctx.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(ctx.packageName)) point("batterie", "ok", "Pas de restriction de batterie")
    else point("batterie", "info", "Le téléphone peut couper Nguba pour économiser la batterie", "Autorisez Nguba à fonctionner sans restriction si la surveillance s'arrête toute seule.", "batterie")

    private fun fichiers() = if (Analyse.accesFichiers()) point("fichiers", "ok", "Accès aux fichiers accordé")
    else point("fichiers", "attention", "Accès aux fichiers non accordé", "Vos téléchargements et vos documents ne sont pas vérifiés.", "fichiers")

    private fun utilisation() = if (Comportements.accesUtilisation()) point("utilisation", "ok", "Accès aux données d'utilisation accordé")
    else point("utilisation", "info", "Accès aux données d'utilisation non accordé", "Nguba ne peut pas nommer l'application qui utilise la caméra ou le micro.", "utilisation")

    private fun reseau(): JSONObject {
        val obstacle = Reseau.obstacle()
        return when {
            !Memoire.reseau -> point("reseau", "info", "La protection réseau est arrêtée", "Elle bloque les espions et les sites d'arnaque connus.", "reseau")
            GardeReseau.active -> point("reseau", "ok", "La protection réseau est en marche")
            else -> point("reseau", "attention", "La protection réseau n'a pas pu démarrer", obstacle ?: "Un autre VPN est peut-être en marche.", "reseau")
        }
    }

    private fun module(): JSONObject? {
        val m = Distance.etat()
        if (!m.getBoolean("installe")) return null
        return when {
            !m.getBoolean("aJour") -> point("module", "attention", "Nguba SMS n'a pas la même version que Nguba", "Installez-le de nouveau : vos réglages sont gardés.", "sms")
            !m.getBoolean("recevoir") -> point("module", "attention", "Nguba SMS n'a pas le droit de lire les SMS", "", "sms")
            else -> point("module", "ok", "Nguba SMS est prêt")
        }
    }

    private fun place(): JSONObject {
        val libre = ctx.filesDir.usableSpace / 1_000_000
        return if (libre > 300) point("place", "ok", "Assez de place libre") else point("place", "attention", "Presque plus de place libre", "Il reste $libre Mo. Les analyses et les mises à jour peuvent échouer.")
    }

    /** Arrêts de Nguba depuis une semaine, dit par Android 11 et plus. */
    private fun arrets(): JSONObject? {
        if (Build.VERSION.SDK_INT < 30) return null
        val l = ctx.getSystemService(ActivityManager::class.java).getHistoricalProcessExitReasons(ctx.packageName, 0, 20).filter { System.currentTimeMillis() - it.timestamp < 7 * JOUR }
        val pannes = l.count { it.reason in setOf(ApplicationExitInfo.REASON_CRASH, ApplicationExitInfo.REASON_CRASH_NATIVE, ApplicationExitInfo.REASON_ANR) }
        val memoire = l.count { it.reason == ApplicationExitInfo.REASON_LOW_MEMORY }
        return when {
            pannes > 0 -> point("arrets", "attention", "Nguba s'est arrêtée $pannes fois sur une erreur en 7 jours", "Envoyez-nous le rapport ci-dessous : il aide à trouver la cause.")
            memoire > 2 -> point("arrets", "info", "Nguba a été fermée $memoire fois par manque de mémoire en 7 jours", "Fermez les applications que vous n'utilisez pas.")
            else -> point("arrets", "ok", "Aucune erreur de Nguba en 7 jours")
        }
    }

    private fun originale() = Controle.faire(ctx).let { point("originale", it.getString("level"), it.getString("title"), "", if (it.getString("level") == "ok") "" else "controle") }

    /**
     * Rapport à partager pour demander de l'aide : ni nom d'application, de fichier, de site ou de
     * personne, ni numéro, ni position. Les titres du journal sont reconstruits par le noyau (journal.rs).
     */
    fun rapport(): String = buildString {
        val date = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT, Langue.locale)
        fun ligne(t: String) = appendLine(Langue.dire(t))
        val am = ctx.getSystemService(ActivityManager::class.java)
        val ram = ActivityManager.MemoryInfo().also(am::getMemoryInfo).totalMem / 1_000_000
        val e = ctx.resources.configuration
        ligne("Rapport de Nguba, sans données personnelles")
        ligne("Fait le ${date.format(Date())}")
        appendLine()
        appendLine("Nguba ${ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName}")
        appendLine("Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}), ${Build.VERSION.SECURITY_PATCH}")
        appendLine("${Build.MANUFACTURER} ${Build.MODEL}, ${Build.SUPPORTED_ABIS.firstOrNull()}, RAM $ram Mo${if (am.isLowRamDevice) ", Android Go" else ""}")
        appendLine("${e.screenWidthDp} x ${e.screenHeightDp} dp, x${e.fontScale}, ${if (e.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES) "nuit" else "jour"}, ${Locale.getDefault().language}")
        appendLine()
        ligne("Diagnostic")
        val points = faire().getJSONArray("checks")
        for (i in 0 until points.length()) points.getJSONObject(i).let { appendLine("  [${it.getString("state")}] ${Langue.dire(it.getString("title"))}") }
        appendLine()
        ligne("Applications analysées")
        val niveaux = Memoire.rapports().groupingBy { it.getString("level") }.eachCount()
        appendLine("  " + listOf("sain", "attention", "suspect", "malveillant").joinToString { "$it ${niveaux[it] ?: 0}" })
        appendLine()
        ligne("Journal")
        val j = Memoire.lignesJournal()
        val lignes = (0 until j.length()).map(j::getJSONObject).takeLast(150)
        val titres = Noyau.liste(Noyau.journalAnonyme(JSONArray(lignes.map { it.getString("titre") }).toString()))
        lignes.forEachIndexed { i, l -> appendLine("  ${date.format(Date(l.getLong("date")))} [${l.getString("gravite")}] ${Langue.dire(titres.getString(i))}") }
    }
}
