package com.umutumlab.nguba

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.OpenableColumns
import android.view.accessibility.AccessibilityManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException

/** Analyse des applications installées et des fichiers du téléphone. */
object Analyse {
    @Volatile var enCours = false
        private set
    @Volatile private var arret = false
    @Volatile private var etape = ""
    @Volatile private var fait = 0
    @Volatile private var total = 0
    @Volatile private var fichiersEnCours = false

    private val ctx: Context get() = NgubaApp.instance
    private val pm: PackageManager get() = ctx.packageManager

    fun avancement(): JSONObject = JSONObject()
        .put("enCours", enCours).put("etape", etape)
        .put("fait", if (fichiersEnCours) Noyau.avancement() else fait)
        .put("total", if (fichiersEnCours) 0 else total)

    fun arreter() {
        arret = true
        if (fichiersEnCours) Noyau.annuler()
    }

    /** Lance une analyse en arrière-plan ; sans effet s'il y en a déjà une. */
    @Synchronized fun lancer(complete: Boolean, automatique: Boolean = false) {
        if (enCours) return
        enCours = true
        arret = false
        etape = "Préparation du noyau"
        fait = 0
        total = 0
        NgubaApp.fond.execute {
            try {
                tout(complete, automatique)
            } catch (e: Exception) {
                Memoire.journal("attention", "Analyse interrompue", e.message ?: "")
            } finally {
                fichiersEnCours = false
                enCours = false
            }
        }
    }

    private fun tout(complete: Boolean, automatique: Boolean) {
        val debut = System.currentTimeMillis()
        val empreinte = NgubaApp.noyau().getString("fingerprint")
        val installees = pm.getInstalledPackages(0).filterNot { nous(it.packageName) }
        Memoire.garderSeulement(installees.map { it.packageName }.toSet())
        val aFaire = installees.filter { complete || !systeme(it.applicationInfo) }
        total = aFaire.size
        val droits = Droits()
        for (p in aFaire) {
            if (arret) break
            etape = nom(p)
            runCatching { application(p, empreinte, droits) }
            fait++
        }
        Memoire.enregistrerRapports()

        var fichiers = 0
        if (!arret && accesFichiers()) {
            etape = "Fichiers"
            fichiersEnCours = true
            val racines = if (complete) listOf(Environment.getExternalStorageDirectory()) else listOf(dossierTelechargements())
            val r = Noyau.objet(Noyau.analyserDossiers(JSONArray(racines.map { it.path }).toString()))
            fichiersEnCours = false
            fichiers = r.getInt("files")
            arret = arret || r.getBoolean("cancelled")
            // Une analyse complète et terminée remplace les anciens résultats.
            Memoire.noterFichiers(r.getJSONArray("findings"), complete && !arret)
        }
        val alertes = alertes()
        Memoire.derniereAnalyse = JSONObject()
            .put("date", System.currentTimeMillis()).put("complete", complete).put("arretee", arret)
            .put("applications", fait).put("fichiers", fichiers).put("alertes", alertes)
            .put("duree", System.currentTimeMillis() - debut).toString()
        val genre = if (complete) "complète" else "rapide"
        Memoire.journal(
            if (alertes > 0) "attention" else "ok",
            if (arret) "Analyse $genre arrêtée" else "Analyse $genre terminée",
            "$fait applications et $fichiers fichiers analysés, $alertes à vérifier",
        )
        if (automatique && alertes > 0) Alertes.prevenir(ctx, "analyse", "$alertes élément(s) à vérifier", "L'analyse quotidienne a trouvé quelque chose. Touchez pour voir.")
    }

    /** Nombre d'éléments qui demandent l'attention de l'utilisateur. */
    fun alertes(): Int {
        val confiance = Memoire.confiance
        return Memoire.rapports().count { it.getString("level") in GRAVES && it.getString("package") !in confiance } +
            Memoire.fichiersSignales().length()
    }

    /** Droits spéciaux actuellement accordés. */
    class Droits {
        private val c = NgubaApp.instance
        val accessibilite: Set<String> = c.getSystemService(AccessibilityManager::class.java)
            .getEnabledAccessibilityServiceList(-1).mapNotNull { it.resolveInfo?.serviceInfo?.packageName }.toSet()
        val administrateurs: Set<String> = c.getSystemService(DevicePolicyManager::class.java)
            .activeAdmins.orEmpty().map { it.packageName }.toSet()
    }

    /** Nguba et son module SMS : même identifiant et même signature, qu'une autre application ne peut pas avoir. */
    fun nous(paquet: String) = paquet == ctx.packageName || paquet == Distance.MODULE && pm.checkSignatures(ctx.packageName, paquet) == PackageManager.SIGNATURE_MATCH

    fun systeme(a: ApplicationInfo?) = a != null && a.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0

    fun nom(p: PackageInfo) = p.applicationInfo?.loadLabel(pm)?.toString() ?: p.packageName

    fun installateur(paquet: String): String = try {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(paquet).installingPackageName
        else @Suppress("DEPRECATION") pm.getInstallerPackageName(paquet)
    } catch (e: Exception) {
        null
    } ?: ""

    fun icone(paquet: String) = pm.getLaunchIntentForPackage(paquet) != null || pm.getLeanbackLaunchIntentForPackage(paquet) != null

    /** Analyse une application, ou reprend le résultat si rien n'a changé. */
    private fun application(p: PackageInfo, empreinte: String, droits: Droits): JSONObject? {
        val a = p.applicationInfo ?: return null
        val contexte = JSONObject()
            .put("label", nom(p)).put("installer", installateur(p.packageName))
            .put("system", systeme(a)).put("installed", true).put("launcher", icone(p.packageName))
            .put("accessibility_on", p.packageName in droits.accessibilite)
            .put("admin_on", p.packageName in droits.administrateurs).toString()
        val cle = "$empreinte|${p.lastUpdateTime}|$contexte"
        Memoire.rapport(p.packageName)?.let { if (it.optString("cle") == cle) return it.getJSONObject("rapport") }
        val chemins = listOfNotNull(a.sourceDir) + a.splitSourceDirs.orEmpty()
        val r = Noyau.objet(Noyau.analyserApplication(JSONArray(chemins).toString(), contexte))
        // Le nom de paquet donné par Android fait foi, pas celui lu dans le fichier.
        r.put("package", p.packageName)
        Memoire.noterRapport(p.packageName, cle, r)
        return r
    }

    /** Application installée ou mise à jour à l'instant. */
    fun nouvelleApplication(paquet: String, miseAJour: Boolean) {
        if (nous(paquet)) return
        NgubaApp.fond.execute {
            try {
                val empreinte = NgubaApp.noyau().getString("fingerprint")
                val p = pm.getPackageInfo(paquet, 0)
                val r = application(p, empreinte, Droits()) ?: return@execute
                Memoire.enregistrerRapports()
                val niveau = r.getString("level")
                val nom = nom(p)
                val verbe = if (miseAJour) "mise à jour" else "installée"
                if (niveau in GRAVES && paquet !in Memoire.confiance) {
                    val malveillant = niveau == "malveillant"
                    Memoire.journal(if (malveillant) "danger" else "attention", "$nom : application ${mot(niveau)}", resume(r))
                    Alertes.prevenir(ctx, paquet, if (malveillant) "Application dangereuse : $nom" else "Application à vérifier : $nom", resume(r))
                } else {
                    Memoire.journal("ok", "$nom $verbe", "Application analysée, rien à signaler")
                }
            } catch (e: PackageManager.NameNotFoundException) {
                // Désinstallée entre-temps.
            } catch (e: Exception) {
                Memoire.journal("attention", "$paquet n'a pas pu être analysée", e.message ?: "")
            }
        }
    }

    fun mot(niveau: String) = if (niveau == "malveillant") "malveillante" else if (niveau == "suspect") "suspecte" else "à surveiller"

    private fun resume(r: JSONObject): String {
        val menaces = r.getJSONArray("threats")
        if (menaces.length() > 0) return menaces.getJSONObject(0).getString("detail")
        val raisons = r.getJSONArray("reasons")
        return if (raisons.length() > 0) raisons.getJSONObject(0).getString("text") else ""
    }

    /** Après une mise à jour de Nguba ou des signatures : les anciennes alertes sont revues. */
    fun revoir() = NgubaApp.fond.execute {
        val empreinte = runCatching { NgubaApp.noyau().getString("fingerprint") }.getOrNull() ?: return@execute
        if (empreinte == Memoire.signature("noyau")) return@execute
        val anciens = Memoire.fichiersSignales()
        val gardes = JSONArray()
        for (i in 0 until anciens.length()) {
            val r = try {
                Noyau.lire(Noyau.analyserFichier(anciens.getJSONObject(i).getString("path"))) as JSONObject?
            } catch (e: Exception) {
                anciens.getJSONObject(i)
            }
            if (r != null && r.getString("level") != "attention") gardes.put(r)
        }
        Memoire.noterFichiers(gardes, true)
        if (Memoire.derniereAnalyse.isNotEmpty()) lancer(complete = false)
        Memoire.retenirSignature("noyau", empreinte)
    }

    /** Fichier qui vient d'arriver dans Téléchargements. */
    fun nouveauFichier(f: File) {
        NgubaApp.fond.execute {
            try {
                NgubaApp.noyau()
                if (!f.isFile) return@execute
                val r = Noyau.lire(Noyau.analyserFichier(f.path)) as JSONObject? ?: return@execute
                // « À surveiller » : l'application sera jugée en entier si elle est installée.
                if (r.getString("level") == "attention") return@execute
                Memoire.noterFichiers(JSONArray().put(r), false)
                val danger = r.getString("level") == "malveillant"
                val detail = r.getJSONArray("details").optString(0)
                Memoire.journal(if (danger) "danger" else "attention", "Fichier téléchargé : ${f.name}", detail)
                Alertes.prevenir(ctx, f.path, if (danger) "Fichier dangereux : ${f.name}" else "Fichier à vérifier : ${f.name}", detail)
            } catch (e: Exception) {
                Memoire.journal("attention", "${f.name} n'a pas pu être analysé", e.message ?: "")
            }
        }
    }

    /** Fichier choisi ou partagé par l'utilisateur : copié, analysé, copie effacée. */
    fun fichierPartage(uri: Uri): JSONObject {
        val cr = ctx.contentResolver
        val nom = runCatching {
            cr.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { if (it.moveToFirst()) it.getString(0) else null }
        }.getOrNull() ?: "fichier"
        val copie = File.createTempFile("partage", null, ctx.cacheDir)
        try {
            (cr.openInputStream(uri) ?: throw IOException("fichier illisible")).use { e -> copie.outputStream().use { e.copyTo(it) } }
            NgubaApp.noyau()
            val taille = copie.length()
            val r = Noyau.lire(Noyau.analyserFichier(copie.path)) as JSONObject?
            Memoire.journal(if (r == null) "ok" else "attention", "Fichier vérifié : $nom", r?.getJSONArray("details")?.optString(0) ?: "Rien à signaler")
            return (r ?: JSONObject().put("level", "sain").put("title", "").put("details", JSONArray())).put("name", nom).put("size", taille).put("path", "")
        } finally {
            copie.delete()
        }
    }

    fun accesFichiers() = if (Build.VERSION.SDK_INT >= 30) Environment.isExternalStorageManager()
    else ctx.checkSelfPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED

    fun dossierTelechargements(): File = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)

    fun intentionDesinstaller(paquet: String) = Intent(Intent.ACTION_DELETE, Uri.fromParts("package", paquet, null))

    val GRAVES = setOf("attention", "suspect", "malveillant")
}
