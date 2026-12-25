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
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

/** Analyse des applications installées et des fichiers du téléphone. */
object Analyse {
    @Volatile var enCours = false
        private set
    @Volatile private var arret = false
    /** Complète demandée pendant une analyse rapide : automatique ou non, `null` si aucune. */
    private var ensuite: Boolean? = null
    private var completeEnCours = false
    @Volatile private var etape = ""
    private val fait = AtomicInteger()
    @Volatile private var total = 0
    @Volatile private var fichiersEnCours = false

    private val ctx: Context get() = NgubaApp.instance
    private val pm: PackageManager get() = ctx.packageManager

    fun avancement(): JSONObject = JSONObject()
        .put("enCours", enCours).put("etape", etape)
        .put("fait", if (fichiersEnCours) Noyau.avancement() else fait.get())
        .put("total", if (fichiersEnCours) 0 else total)

    /** Clé USB ou carte en cours d'analyse. */
    @Volatile private var supportEnCours: File? = null

    @Synchronized fun arreter() {
        ensuite = null
        arret = true
        if (fichiersEnCours) Noyau.annuler()
    }

    /** Lance une analyse en arrière-plan. Une complète demandée pendant une rapide part juste après elle. */
    @Synchronized fun lancer(complete: Boolean, automatique: Boolean = false) {
        if (enCours) {
            if (complete && !completeEnCours) ensuite = automatique
            return
        }
        enCours = true
        completeEnCours = complete
        arret = false
        etape = "Préparation de l'analyse"
        fait.set(0)
        total = 0
        NgubaApp.fond.execute {
            try {
                tout(complete, automatique)
            } catch (e: Exception) {
                Memoire.journal("attention", "Analyse interrompue", e.message ?: "")
            } finally {
                finir()
            }
        }
    }

    @Synchronized private fun finir() {
        fichiersEnCours = false
        enCours = false
        ensuite?.let { ensuite = null; lancer(true, it) }
    }

    private fun tout(complete: Boolean, automatique: Boolean) {
        val debut = System.currentTimeMillis()
        val empreinte = NgubaApp.noyau().getString("fingerprint")
        val installees = pm.getInstalledPackages(0).filterNot { nous(it.packageName) }
        Memoire.garderSeulement(installees.map { it.packageName }.toSet())
        val aFaire = installees.filter { complete || !systeme(it.applicationInfo) }
        total = aFaire.size
        val droits = Droits()
        val suivante = AtomicInteger()
        // Deux applications à la fois au plus : chacune peut occuper beaucoup de mémoire.
        List(Batterie.fils().coerceAtMost(2)) {
            thread(name = "nguba-analyse-$it") {
                while (!arret) {
                    val p = aFaire.getOrNull(suivante.getAndIncrement()) ?: break
                    etape = nom(p)
                    runCatching { application(p, empreinte, droits) }
                    fait.incrementAndGet()
                }
            }
        }.forEach { it.join() }
        Memoire.enregistrerRapports()
        runCatching { Historique.relever() }

        var fichiers = 0
        var inchanges = 0
        if (!arret && accesFichiers()) {
            etape = "Fichiers"
            fichiersEnCours = true
            val racines = if (complete) listOf(Environment.getExternalStorageDirectory()) + Supports.branches() else sansDoublon(Supports.arrivees())
            val r = dossiers(racines)
            fichiersEnCours = false
            fichiers = r.getInt("files")
            inchanges = r.getInt("unchanged")
            arret = arret || r.getBoolean("cancelled")
            // Une analyse complète et terminée remplace les anciens résultats.
            Memoire.noterFichiers(r.getJSONArray("findings"), complete && !arret)
        }
        val alertes = alertes()
        Memoire.derniereAnalyse = JSONObject()
            .put("date", System.currentTimeMillis()).put("complete", complete).put("arretee", arret)
            .put("applications", fait.get()).put("inchanges", inchanges).put("fichiers", fichiers).put("alertes", alertes)
            .put("duree", System.currentTimeMillis() - debut).toString()
        val genre = if (complete) "complète" else "rapide"
        Memoire.journal(
            if (alertes > 0) "attention" else "ok",
            if (arret) "Analyse $genre arrêtée" else "Analyse $genre terminée",
            "${fait.get()} applications et $fichiers fichiers analysés, $alertes à vérifier",
        )
        if (automatique && alertes > 0) Alertes.prevenir(ctx, "analyse", "$alertes élément(s) à vérifier", "L'analyse automatique a trouvé quelque chose. Touchez pour voir.", canal = Alertes.VERIFIER)
    }

    private fun dossiers(racines: List<File>) = Noyau.objet(Noyau.analyserDossiers(JSONArray(racines.map { it.path }).toString(), Batterie.fils()))

    /** Retire les dossiers déjà contenus dans un autre de la liste. */
    private fun sansDoublon(l: List<File>) = l.filter { d -> l.none { it != d && d.startsWith(it) } }

    /** Clé USB ou carte mémoire branchée à l'instant. */
    fun support(racine: File) = NgubaApp.fond.execute {
        try {
            NgubaApp.noyau()
            if (racine.listFiles() == null) return@execute Memoire.journal("info", "Clé USB ou carte branchée", "Android ne permet pas à Nguba de lire ce support.")
            supportEnCours = racine
            val r = dossiers(listOf(racine))
            supportEnCours = null
            val trouves = r.getJSONArray("findings")
            Memoire.noterFichiers(trouves, false)
            val n = trouves.length()
            val detail = "${r.getInt("files")} fichiers analysés" + if (r.getBoolean("cancelled")) ", support retiré avant la fin" else ""
            val dangereux = (0 until n).any { trouves.getJSONObject(it).getString("level") == "malveillant" }
            Memoire.journal(if (dangereux) "danger" else if (n > 0) "attention" else "ok", if (n > 0) "Clé USB ou carte : $n fichier(s) à vérifier" else "Clé USB ou carte vérifiée", detail)
            Alertes.prevenir(ctx, "support", if (n > 0) "Clé USB ou carte : $n fichier(s) à vérifier" else "Clé USB ou carte : rien de suspect trouvé", detail, "fichiers",
                if (dangereux) Alertes.DANGER else if (n > 0) Alertes.VERIFIER else Alertes.INFOS)
        } catch (e: Exception) {
            Memoire.journal("attention", "Clé USB ou carte non analysée", e.message ?: "")
        } finally {
            supportEnCours = null
        }
    }

    /** Support retiré : l'analyse s'arrête pour le laisser partir. */
    fun supportRetire(racine: File) {
        if (supportEnCours == racine) Noyau.annuler()
    }

    fun completeRecente(): Boolean {
        val d = JSONObject(Memoire.derniereAnalyse.ifEmpty { return false })
        return d.getBoolean("complete") && !d.getBoolean("arretee") && System.currentTimeMillis() - d.getLong("date") in 0 until 12 * 3_600_000L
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
                    val boutons = listOfNotNull(Alertes.desinstaller(ctx, paquet), if (malveillant) null else Alertes.faireConfiance(ctx, paquet))
                    Alertes.prevenir(ctx, paquet, if (malveillant) "Application dangereuse : $nom" else "Application à vérifier : $nom", resume(r),
                        "application", if (niveau == "attention") Alertes.VERIFIER else Alertes.DANGER, paquet, *boutons.toTypedArray())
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
                if (f.name.endsWith(".apk", true) && apkArrivee(f)) return@execute
                val r = Noyau.lire(Noyau.analyserFichier(f.path)) as JSONObject? ?: return@execute
                // « À surveiller » : l'application sera jugée en entier si elle est installée.
                if (r.getString("level") == "attention") return@execute
                Memoire.noterFichiers(JSONArray().put(r), false)
                val danger = r.getString("level") == "malveillant"
                val detail = r.getJSONArray("details").optString(0)
                Memoire.journal(if (danger) "danger" else "attention", "Fichier téléchargé : ${f.name}", detail)
                Alertes.prevenir(ctx, f.path, if (danger) "Fichier dangereux : ${f.name}" else "Fichier à vérifier : ${f.name}", detail, "fichiers",
                    if (danger) Alertes.DANGER else Alertes.VERIFIER, null, Alertes.isoler(ctx, f.path))
            } catch (e: Exception) {
                Memoire.journal("attention", "${f.name} n'a pas pu être analysé", e.message ?: "")
            }
        }
    }

    /** APK téléchargée : avis avant l'installation. Faux si ce n'est pas une application. */
    private fun apkArrivee(f: File): Boolean {
        val r = runCatching { Noyau.objet(Noyau.analyserApk(f.path, nomApk(f))) }.getOrElse { return false }
        val niveau = r.getString("level")
        val nom = r.getString("label").ifEmpty { f.name }
        val grave = niveau == "suspect" || niveau == "malveillant"
        val detail = if (niveau == "sain") "Rien de suspect trouvé. Touchez pour voir ce qu'elle peut demander avant de l'installer." else resume(r)
        if (grave) {
            val textes = listOf("threats" to "detail", "reasons" to "text").flatMap { (l, c) -> r.getJSONArray(l).let { a -> (0 until a.length()).map { a.getJSONObject(it) } }.filter { it.optInt("points", 1) > 0 }.map { it.getString(c) } }
            Memoire.noterFichiers(JSONArray().put(JSONObject().put("path", f.path).put("name", f.name).put("size", f.length()).put("level", niveau)
                .put("title", r.getJSONArray("threats").optJSONObject(0)?.getString("name") ?: "Application $nom").put("details", JSONArray(textes))), false)
        }
        Memoire.journal(if (niveau == "malveillant") "danger" else if (niveau == "sain") "ok" else "attention", if (grave) "Fichier téléchargé : ${f.name}" else "APK vérifiée : $nom", detail)
        Alertes.prevenir(ctx, f.path, when { niveau == "malveillant" -> "N'installez pas $nom"; niveau == "sain" -> "APK vérifiée : $nom"; else -> "Avant d'installer $nom" }, detail, "apk",
            if (grave) Alertes.DANGER else if (niveau == "sain") Alertes.INFOS else Alertes.VERIFIER, f.path, *(if (grave) arrayOf(Alertes.isoler(ctx, f.path)) else emptyArray()))
        return true
    }

    private fun nomApk(f: File): String = pm.getPackageArchiveInfo(f.path, 0)?.applicationInfo?.let {
        it.sourceDir = f.path
        it.publicSourceDir = f.path
        runCatching { it.loadLabel(pm).toString() }.getOrNull()
    } ?: ""

    /**
     * Rapport avant installation. L'APK est d'abord copiée : c'est cette copie, et pas un fichier
     * modifié entre-temps, que le bouton « Installer » remettra à Android.
     */
    @Synchronized fun rapportApk(source: java.io.InputStream): JSONObject {
        val copie = ModuleJoint.verifiee(ctx)
        source.use { e -> copie.outputStream().use { e.copyTo(it) } }
        NgubaApp.noyau()
        val r = Noyau.objet(Noyau.analyserApk(copie.path, nomApk(copie))).put("path", "")
        val paquet = r.getString("package")
        runCatching { pm.getPackageInfo(paquet, 0) }.getOrNull()?.let { p ->
            val signataires = Memoire.rapport(paquet)?.getJSONObject("rapport")?.getJSONArray("signers")
            val nouveaux = r.getJSONArray("signers").toString()
            r.put("installee", JSONObject().put("version", p.versionName ?: "").put("nom", nom(p))
                .put("autreSignature", signataires != null && signataires.length() > 0 && (0 until signataires.length()).none { signataires.getString(it) in nouveaux }))
        }
        return r
    }

    fun isoler(chemin: String, motif: String): JSONObject {
        val r = Noyau.objet(Noyau.quarantaineAjouter(chemin, motif))
        Memoire.journal("ok", "Mis en quarantaine : ${File(chemin).name}", motif)
        return r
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
            val apk = runCatching { rapportApk(copie.inputStream()) }.getOrNull()
            if (apk != null) {
                Memoire.journal(if (apk.getString("level") == "sain") "ok" else "attention", "Fichier vérifié : $nom", if (apk.getString("level") == "sain") "Rien à signaler" else resume(apk))
                return apk
            }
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
