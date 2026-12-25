package com.umutumlab.nguba

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.ContactsContract
import android.provider.Settings
import android.util.Base64
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.WindowManager
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.Executors

/** L'écran de Nguba : une interface locale (assets/ui) reliée au noyau. */
class MainActivity : Activity() {
    private lateinit var web: WebView
    private lateinit var cadre: FrameLayout
    private val appels = Executors.newFixedThreadPool(3)
    private var prete = false
    private var zoom = 100
    /** Taille du texte à l'écran, en %. */
    @Volatile private var echelle = 100
    private val enAttente = mutableListOf<JSONObject>()

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(etat: Bundle?) {
        super.onCreate(etat)
        web = WebView(this)
        web.settings.apply {
            javaScriptEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            blockNetworkLoads = true
        }
        // Taille du texte du téléphone (déjà comptée par Android), agrandie si l'utilisateur le veut dans Nguba.
        zoom = web.settings.textZoom
        agrandir()
        web.setBackgroundColor(Color.TRANSPARENT)
        web.isVerticalScrollBarEnabled = false
        // Le mot de passe d'un coffre ne doit pas être proposé à un autre gestionnaire.
        web.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        web.webViewClient = object : WebViewClient() {
            // L'interface ne navigue jamais ailleurs que dans l'application.
            override fun shouldOverrideUrlLoading(v: WebView, r: WebResourceRequest) = true
        }
        web.addJavascriptInterface(Pont(), "Pont")
        cadre = FrameLayout(this)
        cadre.addView(web)
        cadre.setOnApplyWindowInsetsListener { v, i ->
            if (Build.VERSION.SDK_INT >= 30) {
                val b = i.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                v.setPadding(b.left, b.top, b.right, b.bottom)
            } else {
                @Suppress("DEPRECATION")
                v.setPadding(i.systemWindowInsetLeft, i.systemWindowInsetTop, i.systemWindowInsetRight, i.systemWindowInsetBottom)
            }
            i
        }
        setContentView(cadre)
        couleurs()
        web.loadUrl("file:///android_asset/ui/index.html")
        GardeService.appliquer(this)
        if (etat == null) traiter(intent)
    }

    private fun agrandir() {
        echelle = zoom * Memoire.taille / 100
        web.settings.textZoom = echelle
    }

    /** Le mode sombre du téléphone a changé, ou l'écran a tourné. */
    override fun onConfigurationChanged(c: Configuration) {
        super.onConfigurationChanged(c)
        couleurs()
        envoyer("retour")
    }

    /** « auto » : clair le jour, Cobalt la nuit, comme le téléphone. */
    private fun theme() = Memoire.theme.let { if (it != "auto") it else if (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES) "cobalt" else "clair" }

    override fun onNewIntent(i: Intent) {
        super.onNewIntent(i)
        traiter(i)
    }

    override fun onResume() {
        super.onResume()
        // Retour des réglages d'Android : les autorisations ont pu changer.
        GardeService.appliquer(this)
        envoyer("retour")
    }

    override fun onStart() {
        super.onStart()
        Mots.ecran(true)
        Coffre.revenir()
    }

    override fun onStop() {
        super.onStop()
        Mots.ecran(false, choix)
        Coffre.quitter(choix)
    }

    override fun onDestroy() {
        appels.shutdown()
        web.destroy()
        super.onDestroy()
    }

    @Deprecated("remplacé par le retour prédictif, inutile ici")
    override fun onBackPressed() {
        web.evaluateJavascript("nguba.reculer()") { if (it != "true") finish() }
    }

    private fun traiter(i: Intent) {
        i.getStringExtra("vue")?.let { v ->
            // « Analyser », depuis le widget ou un raccourci.
            if (v == "analyser") { Analyse.lancer(false); envoyer("vue", JSONObject().put("vue", "accueil").put("param", JSONObject.NULL)) } else envoyer("vue", JSONObject().put("vue", v).put("param", i.getStringExtra("param") ?: JSONObject.NULL))
        }
        // Version d'essai seulement : actions lancées par adb.
        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
            if (i.getBooleanExtra("essai_analyse", false)) Analyse.lancer(true)
            if (i.getBooleanExtra("essai_reseau", false)) activerReseau()
            if (i.getBooleanExtra("essai_urgence", false)) demanderVpn("refus") { Urgence.commencer(this) }
            if (i.getBooleanExtra("essai_urgence_fin", false)) Urgence.finir(this)
            if (i.getBooleanExtra("essai_maximale", false)) demanderVpn("refus") { Maximale.activer(this) }
            if (i.getBooleanExtra("essai_maximale_fin", false)) Maximale.arreter(this)
            i.getStringExtra("essai_acces")?.let { l -> l.split('=').let { Memoire.reglerAcces(it[0], it[1]) }; GardeReseau.appliquer(this) }
            i.getStringExtra("essai_sos")?.let { n -> runCatching { Sos.ajouter("Essai", n) }; Sos.lancer() }
            if (i.getBooleanExtra("essai_controle", false)) appels.execute { NgubaApp.noyau(); File(filesDir, "controle.txt").writeText(runCatching { "${Controle.faire(this)}\n${Sos.etat()}\n${Banque.etat()}\n${Reseau.resume()}" }.getOrElse { "erreur $it" }) }
            i.getStringExtra("essai_langue")?.let { regler("langue", it); envoyer("retour") }
            if (i.getBooleanExtra("essai_visite", false)) { Memoire.visite = true; envoyer("vue", JSONObject().put("vue", "accueil").put("param", JSONObject.NULL)) }
            if (i.getBooleanExtra("essai_widget", false)) runOnUiThread { File(filesDir, "widget.txt").writeText(runCatching { Widget.textes(this) }.getOrElse { "erreur $it" }) }
            if (i.getBooleanExtra("essai_diagnostic", false)) appels.execute { File(filesDir, "diagnostic.txt").writeText(runCatching { NgubaApp.noyau(); "${Diagnostic.faire()}\n${Diagnostic.rapport()}\nfin" }.getOrElse { "erreur $it" }) }
            if (i.getBooleanExtra("essai_alarme", false)) AlarmeService.demarrer(this)
            if (i.getBooleanExtra("essai_simulation", false)) { Memoire.photoVoleur = true; AlarmeService.demarrer(this, simulation = true) }
            if (i.getBooleanExtra("essai_photo", false)) Memoire.photoVoleur = true
            i.getStringExtra("essai_secret")?.let { Memoire.secret = it }
            if (i.getBooleanExtra("essai_nuit", false)) { Analyse.lancer(false); Analyse.lancer(complete = true, automatique = true) }
            if (i.getBooleanExtra("essai_rapport", false)) appels.execute {
                val r = runCatching { File(filesDir, "rapport.pdf").outputStream().use { Rapport().ecrire(it) } }
                File(filesDir, "rapport.txt").writeText(r.fold({ "rapport écrit" }, { "erreur $it" }))
            }
            if (i.getBooleanExtra("essai_module", false)) startActivity(ModuleJoint.installer(this))
            if (i.getBooleanExtra("essai_mots", false)) appels.execute { File(filesDir, "mots.txt").writeText(runCatching { essaiMots() }.getOrElse { "erreur $it" }) }
            if (i.getBooleanExtra("essai_mots_liste", false)) appels.execute { File(filesDir, "mots-liste.txt").writeText(runCatching { Noyau.motsListe() }.getOrElse { "erreur $it" }) }
            i.getStringExtra("essai_refus")?.let { FiltreAppels.lister("blocked", it, true) }
            if (i.getBooleanExtra("essai_ecoute", false)) appels.execute {
                NgubaApp.noyau()
                val r = runCatching { "ecoute ${Telephone.ecoute()}\nreseau ${Reseau.resume().getJSONObject("liaison")}\ncomptes ${Comportements.comptes()}\nmaj ${MisesAJour.chercher()}\npiege ${Piege.tester(Reseau.reseauReel()!!)} ${Piege.tester(Reseau.reseauReel()!!, listOf("self-signed.badssl.com"))} ${Piege.tester(Reseau.reseauReel()!!, listOf("expired.badssl.com"))}\ncoffre ${essaiCoffre()}\nmessage ${Noyau.message(i.getStringExtra(Intent.EXTRA_TEXT) ?: "")}" }
                File(filesDir, "essai.txt").writeText(r.getOrElse { "erreur $it" })
            }
        }
        // Lien ou message partagé, ou texte sélectionné dans une autre application.
        val texte = when (i.action) {
            Intent.ACTION_SEND -> i.getCharSequenceExtra(Intent.EXTRA_TEXT)
            Intent.ACTION_PROCESS_TEXT -> i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)
            else -> null
        }?.toString()
        @Suppress("DEPRECATION")
        val fichier = when (i.action) {
            Intent.ACTION_SEND -> i.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)
            // APK ouverte avec Nguba plutôt qu'avec l'installateur.
            Intent.ACTION_VIEW -> i.data
            else -> null
        }
        if (fichier != null) verifier(fichier) else if (!texte.isNullOrBlank()) envoyer("message", texte.take(20_000))
    }

    /** Aller-retour dans un coffre provisoire (version d'essai seulement). */
    private fun essaiCoffre(): String {
        val d = File(cacheDir, "essai-coffre").apply { deleteRecursively() }
        val (a, b) = File(cacheDir, "essai.a") to File(cacheDir, "essai.b")
        a.writeBytes(ByteArray(300_000) { (it * 7).toByte() })
        Noyau.lire(Noyau.coffreOuvrir(d.path, "essai de coffre", true))
        val id = Noyau.objet(Noyau.coffreAjouter(a.path, "a.jpg", "image/jpeg", 1, "")).getString("id")
        Noyau.lire(Noyau.coffreFermer())
        val refuse = runCatching { Noyau.lire(Noyau.coffreOuvrir(d.path, "mauvais mot", false)) }.isFailure
        Noyau.lire(Noyau.coffreOuvrir(d.path, "essai de coffre", false))
        Noyau.lire(Noyau.coffreExtraire(id, b.path))
        Noyau.lire(Noyau.coffreFermer())
        return if (refuse && a.readBytes().contentEquals(b.readBytes())) "intact" else "abîmé"
    }

    /** Mots de passe, plusieurs coffres, puis archive reprise comme sur un téléphone neuf (version d'essai seulement). */
    private fun essaiMots(): String {
        val f = File(cacheDir, "essai.c").apply { writeText("page 1") }
        val seconde = "essai de coffre 2"
        Coffre.fermer()
        Coffre.ouvrir("essai de coffre 1", true)
        val id = Noyau.objet(Noyau.coffreAjouter(f.path, "bail.pdf", "application/pdf", 1, "")).getString("id")
        Noyau.objet(Noyau.coffreAjouter(f.path, "bail.pdf", "application/pdf", 2, id))
        Coffre.ouvrir(seconde, true)
        val separes = Coffre.etat().getJSONArray("elements").length() == 0 && Coffre.dossiers().size == 2
        Coffre.fermer()
        Mots.ouvrir("essai de mots 42", true)
        val leurre = Mots.application("com.exemple.leurre")
        Mots.ecrire(JSONObject().put("title", "Banque").put("user", "eric").put("password", "Essai-Rempli-9").put("apps", JSONArray().put(leurre)))
        val archive = File(cacheDir, "essai.zip")
        val n = archive.outputStream().use(Sauvegarde::ecrire)
        val relu = archive.inputStream().use(Sauvegarde::compter)
        Mots.ecrire(JSONObject().put("title", "Forum").put("user", "eric").put("password", "azerty"))
        val fusion = archive.inputStream().use(Sauvegarde::reprendre)
        val gardes = Noyau.liste(Noyau.motsListe()).length()
        // Téléphone neuf : tout disparaît, l'archive le rend.
        Mots.fermer()
        Mots.fichier.delete()
        Coffre.dossiers().forEach { it.deleteRecursively() }
        val reprise = archive.inputStream().use(Sauvegarde::reprendre)
        Coffre.ouvrir("essai de coffre 1", false)
        val versions = Coffre.etat().getJSONArray("elements").length()
        Coffre.fermer()
        Mots.ouvrir("essai de mots 42", false)
        val rendus = Noyau.liste(Noyau.motsListe()).length()
        Mots.fermer()
        archive.delete()
        return "separes=$separes archive=$n/$relu gardes=$gardes versions=$versions rendus=$rendus signature=${leurre.getString("cert").length}\n$fusion\n$reprise"
    }

    private fun verifier(uri: Uri) {
        // Seulement les fichiers partagés : jamais un chemin direct, qui pourrait viser nos propres données.
        if (uri.scheme != "content") return
        envoyer("verification")
        appels.execute {
            val r = runCatching { Analyse.fichierPartage(uri) }.getOrElse { JSONObject().put("erreur", it.message ?: "fichier illisible") }
            envoyer(if (r.has("permissions")) "apk" else "fichier", r)
        }
    }

    @Deprecated("API simple, sans dépendance AndroidX")
    override fun onActivityResult(code: Int, resultat: Int, data: Intent?) {
        super.onActivityResult(code, resultat, data)
        choix = false
        if (code == LIRE_QR) data?.getStringExtra(QrActivity.TEXTE)?.let { t ->
            if (resultat == RESULT_OK) montrerQr(t) else envoyer("bulle", t)
        }
        if (code == IMAGE_QR && resultat == RESULT_OK) data?.data?.let { u ->
            appels.execute { runCatching { lireImage(u) }.getOrNull()?.let(::montrerQr) ?: envoyer("bulle", "Aucun QR code lisible dans cette image") }
        }
        if (code == AJOUTER && resultat == RESULT_OK && data != null) {
            val l = data.clipData?.let { c -> (0 until c.itemCount).mapNotNull { c.getItemAt(it).uri } } ?: listOfNotNull(data.data)
            appels.execute {
                val r = runCatching { Coffre.ajouter(l, groupe) { envoyer("bulle", "Chiffrement ${it + 1} sur ${l.size}") } }
                envoyer("bulle", r.getOrElse { it.message ?: "Ajout impossible" })
                envoyer("retour")
            }
        }
        if (code == ARCHIVER && resultat == RESULT_OK) data?.data?.let { u ->
            appels.execute { envoyer("bulle", runCatching { archiver(u) }.getOrElse { "Sauvegarde non faite : ${it.message}" }); envoyer("retour") }
        }
        if (code == REPRENDRE && resultat == RESULT_OK) data?.data?.let { u ->
            appels.execute {
                val r = runCatching { Sauvegarde.reprendre(contentResolver.openInputStream(u) ?: error("fichier non accessible")) }
                envoyer("reprise", r.getOrElse { it.message ?: "Reprise impossible" })
            }
        }
        if (code == RAPPORT && resultat == RESULT_OK) data?.data?.let { u ->
            appels.execute {
                val r = runCatching { (contentResolver.openOutputStream(u) ?: error("fichier non accessible")).use { Rapport().ecrire(it) } }
                envoyer("bulle", r.fold({ "Rapport enregistré" }, { "Rapport non enregistré : ${it.message}" }))
            }
        }
        if (code == TEXTE && resultat == RESULT_OK) data?.data?.let { u ->
            appels.execute {
                val r = runCatching { (contentResolver.openOutputStream(u) ?: error("fichier non accessible")).use { it.write(aEnregistrer.toByteArray()) } }
                envoyer("bulle", r.fold({ "Rapport enregistré" }, { "Rapport non enregistré : ${it.message}" }))
            }
        }
        if (code == DESINSTALLER) desinstallerSuivante()
        if (code == CHOISIR && resultat == RESULT_OK) data?.data?.let(::verifier)
        if (code == ACCORD_VPN) {
            if (resultat == RESULT_OK) vpnAccorde() else { envoyer("bulle", apresVpn?.first); apresVpn = null }
        }
        if (code == PROCHE && resultat == RESULT_OK) data?.data?.let { u -> appels.execute { ajouterProche(u) } }
    }

    private fun montrerQr(texte: String) = appels.execute {
        NgubaApp.noyau()
        runCatching { Noyau.objet(Noyau.qrVerifier(texte)) }.onSuccess { envoyer("qr", it) }.onFailure { envoyer("bulle", "QR code illisible") }
    }

    private fun lireImage(u: Uri): String? {
        if (u.scheme != "content") return null
        val o = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        contentResolver.openInputStream(u)?.use { BitmapFactory.decodeStream(it, null, o) }
        o.inSampleSize = generateSequence(1) { it * 2 }.first { maxOf(o.outWidth, o.outHeight) / it <= 2000 }
        o.inJustDecodeBounds = false
        val b = contentResolver.openInputStream(u)?.use { BitmapFactory.decodeStream(it, null, o) } ?: return null
        val p = IntArray(b.width * b.height).also { b.getPixels(it, 0, b.width, 0, 0, b.width, b.height) }
        // Un fond transparent compte comme blanc.
        val gris = ByteArray(p.size) { i -> p[i].let { c -> if (Color.alpha(c) < 128) 255 else (Color.red(c) * 3 + Color.green(c) * 6 + Color.blue(c)) / 10 }.toByte() }
        return Noyau.lire(Noyau.qrLire(gris, b.width, b.height, b.width)) as String?
    }

    private fun scanner() {
        if (checkSelfPermission(android.Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED)
            return requestPermissions(arrayOf(android.Manifest.permission.CAMERA), CAMERA)
        @Suppress("DEPRECATION")
        startActivityForResult(Intent(this, QrActivity::class.java), LIRE_QR)
    }

    override fun onRequestPermissionsResult(code: Int, droits: Array<out String>, r: IntArray) {
        super.onRequestPermissionsResult(code, droits, r)
        if (code == CAMERA_AVANT && r.isNotEmpty()) {
            if (r[0] == PackageManager.PERMISSION_GRANTED) reglerPhoto(true) else envoyer("bulle", "Sans l'appareil photo, l'alarme sonnera sans prendre de photo")
        }
        if (code != CAMERA || r.isEmpty()) return
        if (r[0] == PackageManager.PERMISSION_GRANTED) scanner() else envoyer("bulle", "Sans l'appareil photo, choisissez une image du QR code")
    }

    private fun reglerPhoto(oui: Boolean) {
        if (oui && !Photo.permise(this)) return requestPermissions(arrayOf(android.Manifest.permission.CAMERA), CAMERA_AVANT)
        Memoire.photoVoleur = oui
        envoyer("retour")
    }

    private fun activerAppels() {
        val i = FiltreAppels.demande(this) ?: return envoyer("bulle", "Le filtrage des appels demande Android 10")
        @Suppress("DEPRECATION")
        runCatching { startActivityForResult(i, ROLE_APPELS) }.onFailure { ouvrir(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS) }
    }

    /** Applications choisies, proposées l'une après l'autre : Android demande confirmation pour chacune. */
    private val aDesinstaller = ArrayDeque<String>()

    private fun desinstallerSuivante() {
        val p = aDesinstaller.removeFirstOrNull() ?: return envoyer("retour")
        @Suppress("DEPRECATION")
        runCatching { startActivityForResult(Analyse.intentionDesinstaller(p).putExtra(Intent.EXTRA_RETURN_RESULT, true), DESINSTALLER) }.onFailure { desinstallerSuivante() }
    }

    private fun enregistrerRapport() {
        creerFichier("application/pdf", "Rapport-Nguba-${java.time.LocalDate.now()}.pdf", RAPPORT)
    }

    private fun creerFichier(type: String, nom: String, code: Int) {
        val i = Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(type).putExtra(Intent.EXTRA_TITLE, nom)
        @Suppress("DEPRECATION")
        runCatching { startActivityForResult(i, code) }.onFailure { envoyer("bulle", "Aucun gestionnaire de fichiers") }
    }

    /** Texte montré à l'utilisateur, en attente de l'endroit où l'écrire. */
    private var aEnregistrer = ""

    private fun creerArchive() {
        choix = true
        val i = Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("application/zip").putExtra(Intent.EXTRA_TITLE, "Nguba-sauvegarde-${java.time.LocalDate.now()}.zip")
        @Suppress("DEPRECATION")
        runCatching { startActivityForResult(i, ARCHIVER) }.onFailure { choix = false; envoyer("bulle", "Aucun gestionnaire de fichiers") }
    }

    /** Écrit l'archive à l'endroit choisi, puis la relit quand c'est possible. */
    private fun archiver(u: Uri): String {
        val n = (contentResolver.openOutputStream(u) ?: error("fichier non accessible")).use { Sauvegarde.ecrire(it) }
        val relus = runCatching { contentResolver.openInputStream(u)?.let(Sauvegarde::compter) }.getOrNull()
        if (relus != null && relus != n) error("la relecture ne trouve que $relus fichiers sur $n, recommencez")
        Memoire.derniereSauvegarde = System.currentTimeMillis()
        Memoire.journal("ok", "Sauvegarde chiffrée faite")
        return if (relus == n) "Sauvegarde faite et relue" else "Sauvegarde envoyée, mais Nguba n'a pas pu la relire"
    }

    /** Document dont on ajoute une version ; vide : de nouveaux documents. */
    private var groupe = ""

    private fun choisir(type: String, code: Int, plusieurs: Boolean = false) {
        choix = true
        @Suppress("DEPRECATION")
        runCatching { startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType(type).putExtra(Intent.EXTRA_ALLOW_MULTIPLE, plusieurs), code) }
            .onFailure { choix = false; envoyer("bulle", "Aucun gestionnaire de fichiers") }
    }

    /** Vrai pendant qu'une autre application sert à choisir un fichier. */
    private var choix = false

    /** Les écrans du coffre n'apparaissent ni dans les captures ni dans les applications récentes. */
    private fun discret(oui: Boolean) = if (oui) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE) else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)

    /** Envoie un évènement à l'interface (gardé jusqu'à ce qu'elle soit prête). */
    private fun envoyer(nom: String, valeur: Any? = null) = runOnUiThread {
        val e = JSONObject().put("nom", nom).put("valeur", valeur ?: JSONObject.NULL)
        if (prete) js("nguba.evenement", e.toString()) else enAttente.add(e)
    }

    private fun js(fonction: String, vararg args: String) {
        if (!isDestroyed) web.evaluateJavascript("$fonction(${args.joinToString(",") { JSONObject.quote(it) }})", null)
    }

    private fun couleurs() {
        val theme = theme()
        val fond = Color.parseColor(when (theme) { "violet" -> "#111114"; "clair" -> "#F3F5F9"; "contraste" -> "#000000"; else -> "#0A0F1E" })
        cadre.setBackgroundColor(fond)
        @Suppress("DEPRECATION")
        if (Build.VERSION.SDK_INT < 35) {
            window.statusBarColor = fond
            window.navigationBarColor = fond
        }
        if (Build.VERSION.SDK_INT >= 30) {
            val m = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
            window.insetsController?.setSystemBarsAppearance(if (theme == "clair") m else 0, m)
        }
    }

    private fun ouvrir(action: String, paquet: String? = null) {
        val i = Intent(action)
        if (paquet != null) i.data = Uri.fromParts("package", paquet, null)
        runCatching { startActivity(i) }.onFailure { startActivity(Intent(Settings.ACTION_SETTINGS)) }
    }

    /** Point d'entrée unique de l'interface : `Pont.appeler(id, nom, arguments JSON)`. */
    inner class Pont {
        @JavascriptInterface
        fun appeler(id: String, nom: String, args: String) {
            appels.execute {
                val r = try {
                    JSONObject().put("ok", executer(nom, JSONObject(args)) ?: JSONObject.NULL)
                } catch (e: Exception) {
                    JSONObject().put("erreur", e.message ?: e.javaClass.simpleName)
                }
                runOnUiThread { js("nguba.retour", id, r.toString()) }
            }
        }
    }

    private fun executer(nom: String, a: JSONObject): Any? {
        fun paquet() = a.getString("paquet")
        when (nom) {
            "pret" -> runOnUiThread {
                prete = true
                enAttente.forEach { js("nguba.evenement", it.toString()) }
                enAttente.clear()
            }
            "etat" -> return etat()
            "visiteFaite" -> Memoire.visite = true
            "accueil" -> Memoire.accueil = a
            "diagnostic" -> return Diagnostic.faire()
            "rapportAnonyme" -> { NgubaApp.noyau(); return Diagnostic.rapport() }
            "partager" -> {
                val i = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, a.getString("texte")).putExtra(Intent.EXTRA_SUBJECT, "Nguba")
                runOnUiThread { startActivity(Intent.createChooser(i, null)) }
            }
            "enregistrerTexte" -> { aEnregistrer = a.getString("texte"); runOnUiThread { creerFichier("text/plain", "Nguba-diagnostic-${java.time.LocalDate.now()}.txt", TEXTE) } }
            "analyser" -> Analyse.lancer(a.getBoolean("complete"))
            "arreter" -> Analyse.arreter()
            "applications" -> return applications()
            "icone" -> return icone(paquet())
            "fichiers" -> return Memoire.fichiersSignales()
            "bilan" -> { NgubaApp.noyau(); return Telephone.bilan() }
            "comportements" -> return Comportements.resume()
            "reseau" -> { NgubaApp.noyau(); return Reseau.resume() }
            "effacerReseau" -> Reseau.effacer()
            "message" -> { NgubaApp.noyau(); return Noyau.objet(Noyau.message(a.getString("texte"))) }
            "comptes" -> { NgubaApp.noyau(); return Comportements.comptes() }
            "retirerDroit" -> runOnUiThread { retirerDroit(a.getString("droit"), paquet()) }
            "autoriserSite" -> {
                Memoire.autoriserSite(a.getString("nom"), a.getBoolean("oui"))
                Memoire.journal(if (a.getBoolean("oui")) "attention" else "ok", "${a.getString("nom")} ${if (a.getBoolean("oui")) "autorisé par vous" else "bloqué de nouveau"}")
                runOnUiThread { GardeReseau.appliquer(this) }
            }
            "reglerAcces" -> {
                val acces = a.getString("acces")
                require(acces in setOf("libre", "coupe", "protege"))
                Memoire.reglerAcces(paquet(), acces)
                val app = Comportements.acteur(paquet()).getString("label")
                Memoire.journal(if (acces == "protege") "ok" else "attention", when (acces) { "libre" -> "$app laissée hors de la protection réseau"; "coupe" -> "Internet coupé pour $app"; else -> "Réseau de $app remis à la normale" })
                runOnUiThread { if (acces == "coupe" && !Memoire.reseau) activerReseau() else GardeReseau.appliquer(this) }
            }
            "acces" -> return JSONObject().put("acces", Reseau.acces(paquet())).put("active", GardeReseau.active).put("possible", Build.VERSION.SDK_INT >= 29)
            "urgence" -> return JSONObject().put("depuis", Memoire.urgence).put("coupure", GardeReseau.coupure).put("etapes", JSONArray(Memoire.etapes))
            "urgenceCommencer" -> runOnUiThread { demanderVpn("Sans votre accord, Nguba ne peut pas couper Internet : mettez le téléphone en mode avion") { Urgence.commencer(this) } }
            "urgenceFinir" -> runOnUiThread { Urgence.finir(this) }
            "urgenceEtape" -> Memoire.etapes = Memoire.etapes.toMutableSet().apply { if (a.getBoolean("fait")) add(a.getString("id")) else remove(a.getString("id")) }
            "maximale" -> runOnUiThread {
                if (a.getBoolean("oui")) demanderVpn("Sans votre accord, la sécurité maximale ne peut pas protéger le réseau") { Maximale.activer(this) } else Maximale.arreter(this)
            }
            "sos" -> return Sos.etat()
            "sosRegler" -> Sos.regler(a.getString("message"), a.getBoolean("position"))
            "sosAjouter" -> Sos.ajouter(a.optString("nom"), a.getString("numero"))
            "sosRetirer" -> Sos.retirer(a.getString("numero"))
            "sosChoisir" -> runOnUiThread(::choisirProche)
            "sosLancer" -> if (Sos.direct) Sos.lancer() else {
                require(Sos.pret) { "Choisissez d'abord un proche" }
                runOnUiThread { runCatching { startActivity(Sos.aLaMain()) }.onFailure { envoyer("bulle", "Aucune application de messages") } }
            }
            "sosAnnuler" -> Sos.annuler()
            "banque" -> { NgubaApp.noyau(); return Banque.etat() }
            "controle" -> { NgubaApp.noyau(); return Controle.faire(this) }
            "ecoute" -> { NgubaApp.noyau(); return Telephone.ecoute() }
            "composer" -> runOnUiThread { composer(a.getString("code")) }
            "scannerQr" -> runOnUiThread(::scanner)
            "imageQr" -> runOnUiThread { choisir("image/*", IMAGE_QR) }
            "ouvrirLien" -> {
                val u = Uri.parse(a.getString("adresse"))
                require(u.scheme?.lowercase() in setOf("http", "https")) { "adresse refusée" }
                runOnUiThread { runCatching { startActivity(Intent(Intent.ACTION_VIEW, u)) }.onFailure { envoyer("bulle", "Aucun navigateur") } }
            }
            "testerReseau" -> { NgubaApp.noyau(); return Reseau.tester() }
            "discret" -> runOnUiThread { discret(a.getBoolean("oui")) }
            "coffre" -> { NgubaApp.noyau(); return Coffre.etat() }
            "coffreOuvrir" -> Coffre.ouvrir(a.getString("motDePasse"), a.getBoolean("creer"))
            "coffreFermer" -> Coffre.fermer()
            "coffreAjouter" -> runOnUiThread { groupe = a.optString("groupe"); choisir("*/*", AJOUTER, groupe.isEmpty()) }
            "mots" -> return Mots.etat()
            "motsOuvrir" -> Mots.ouvrir(a.getString("motDePasse"), a.getBoolean("creer"))
            "motsFermer" -> Mots.fermer()
            "motsLire" -> return Mots.lire(a.getString("id"))
            "motsEcrire" -> return Mots.ecrire(a.getJSONObject("compte"))
            "motsSupprimer" -> Mots.supprimer(a.getString("id"))
            "motsCopier" -> { val id = a.getString("id"); val quoi = a.getString("quoi"); runOnUiThread { envoyer("bulle", runCatching { Mots.copier(id, quoi) }.getOrElse { it.message }) } }
            "motsSolidite" -> return Noyau.objet(Noyau.motsSolidite(a.getString("mot"), a.optString("aPropos")))
            "motsGenerer" -> return Noyau.lire(Noyau.motsGenerer(a.getInt("longueur"), a.getBoolean("signes")))
            "motsChanger" -> { Noyau.lire(Noyau.motsChanger(a.getString("ancien"), a.getString("nouveau"))); Memoire.journal("ok", "Mot de passe principal changé") }
            "motsEmpreinte" -> runOnUiThread { Empreinte.ouvrir(this) { m -> m?.let { envoyer("bulle", it) }; envoyer("retour") } }
            "motsEmpreinteRegler" -> if (a.getBoolean("oui")) {
                val cle = Noyau.lire(Noyau.motsCle()) as String
                runOnUiThread { Empreinte.activer(this, cle) { m -> m?.let { envoyer("bulle", it) }; envoyer("retour") } }
            } else Empreinte.oublier()
            "remplissage" -> runOnUiThread {
                runCatching { startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:$packageName"))) }.onFailure { ouvrir(Settings.ACTION_SETTINGS) }
            }
            "archiver" -> { if (Sauvegarde.vide) error("Rien à sauvegarder : créez d'abord un coffre ou un compte"); runOnUiThread(::creerArchive) }
            "reprendreArchive" -> runOnUiThread { choisir("*/*", REPRENDRE) }
            "coffreOriginaux" -> return if (a.getBoolean("supprimer")) Coffre.supprimerOriginaux() else { Coffre.garderOriginaux(); null }
            "coffreVoir" -> {
                val p = Coffre.pages(a.getString("id"), a.getString("type"), resources.displayMetrics.widthPixels.coerceAtMost(1080))
                runOnUiThread { if (!isFinishing) Coffre.montrer(this, p) }
            }
            "coffreSortir" -> return Coffre.sortir(a.getString("id"), a.getString("nom"))
            "coffreSupprimer" -> Coffre.supprimer(a.getString("id"))
            "coffreSauvegarder" -> return Coffre.sauvegarder()
            "coffreReprendre" -> Coffre.reprendre()
            "alarme" -> return JSONObject().put("phase", AlarmeService.etat).put("verrouillage", AlarmeService.verrouillage(this))
                .put("photo", Memoire.photoVoleur && Photo.permise(this)).put("photos", Photo.liste())
            "alarmeSimuler" -> runOnUiThread { AlarmeService.demarrer(this, simulation = true) }
            "photoVoleur" -> runOnUiThread { reglerPhoto(a.getBoolean("oui")) }
            "photosSupprimer" -> Photo.supprimer()
            "localiser" -> runOnUiThread { runCatching { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://www.google.com/android/find"))) }.onFailure { envoyer("bulle", "Aucun navigateur") } }
            "appels" -> return FiltreAppels.etat(this)
            "appelsActiver" -> runOnUiThread { activerAppels() }
            "appelsRegler" -> FiltreAppels.regler(a.getString("cle"), a.getBoolean("oui"))
            "appelsLister" -> FiltreAppels.lister(a.getString("liste"), a.getString("numero"), a.getBoolean("ajouter"))
            "sms" -> return Distance.etat()
            "smsAlertes" -> Memoire.smsAlertes = a.getBoolean("oui")
            "secret" -> {
                val m = a.getString("mot").trim()
                require(m.isEmpty() || Noyau.lire(Noyau.bonSecret(m)) == true) { "Choisissez un seul mot d'au moins 8 caractères, avec des lettres et des chiffres" }
                Memoire.secret = m
                Memoire.journal(if (m.isEmpty()) "attention" else "ok", if (m.isEmpty()) "Ordres par SMS désactivés" else "Mot secret enregistré")
                // La sirène à distance a besoin que Nguba reste éveillé.
                if (m.isNotEmpty()) { Memoire.garde = true; runOnUiThread { GardeService.appliquer(this) } }
            }
            "installerModule" -> {
                val i = ModuleJoint.installer(this)
                runOnUiThread { runCatching { startActivity(i) }.onFailure { envoyer("bulle", "Android n'a pas ouvert l'installation") } }
            }
            "ouvrirModule" -> runOnUiThread { runCatching { startActivity(Intent().setClassName(Distance.MODULE, "${Distance.MODULE}.SmsActivity").putExtra("langue", Langue.active)) }.onFailure { envoyer("bulle", "Nguba SMS n'est pas installé") } }
            "alarmeActiver" -> runOnUiThread { if (a.getBoolean("oui")) AlarmeService.demarrer(this) else AlarmeService.arreter(this) }
            "journal" -> return Memoire.lignesJournal()
            "confiance" -> Memoire.faireConfiance(paquet(), a.getBoolean("oui"))
            "desinstaller" -> runOnUiThread { runCatching { startActivity(Analyse.intentionDesinstaller(paquet())) } }
            "reglagesApplication" -> runOnUiThread { ouvrir(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, paquet()) }
            "majSignatures" -> return MisesAJour.chercher()
            "choisirFichier" -> runOnUiThread { choisir("*/*", CHOISIR) }
            "quarantaine" -> { NgubaApp.noyau(); return Noyau.liste(Noyau.quarantaineListe()) }
            "isoler" -> return Analyse.isoler(a.getString("chemin"), a.getString("motif"))
            "rapportApk" -> {
                val f = File(a.getString("chemin"))
                if (!f.isFile) error("Ce fichier n'est plus sur le téléphone")
                return Analyse.rapportApk(f.inputStream()).put("path", f.path)
            }
            "installerApk" -> runOnUiThread { runCatching { startActivity(ModuleJoint.installerVerifiee(this)) }.onFailure { envoyer("bulle", "Android n'a pas ouvert l'installation") } }
            "historique" -> { runCatching { Historique.relever() }; return Memoire.historique() }
            "desinstallerPlusieurs" -> {
                val l = a.getJSONArray("paquets")
                runOnUiThread { aDesinstaller.clear(); (0 until l.length()).mapTo(aDesinstaller) { l.getString(it) }; desinstallerSuivante() }
            }
            "rapportPdf" -> { NgubaApp.noyau(); runOnUiThread(::enregistrerRapport) }
            "restaurer" -> {
                val chemin = Noyau.lire(Noyau.quarantaineRestaurer(a.getString("id")))
                Memoire.journal("attention", "Sorti de quarantaine", chemin.toString())
                return chemin
            }
            "supprimer" -> {
                Noyau.lire(Noyau.quarantaineSupprimer(a.getString("id")))
                Memoire.journal("ok", "Fichier en quarantaine supprimé définitivement")
            }
            "regler" -> regler(a.getString("cle"), a.get("valeur"))
            "autoriser" -> runOnUiThread { autoriser(a.getString("quoi")) }
            "ouvrirReglage" -> runOnUiThread { ouvrirReglage(a.getString("id")) }
            else -> throw IllegalArgumentException("appel inconnu : $nom")
        }
        return null
    }

    private fun regler(cle: String, v: Any) {
        when (cle) {
            "garde" -> { Memoire.garde = v as Boolean; Memoire.journal(if (v) "ok" else "attention", if (v) "Surveillance activée" else "Surveillance désactivée") }
            "telechargements" -> Memoire.telechargements = v as Boolean
            "comportements" -> Memoire.comportements = v as Boolean
            "reseau" -> { if (v as Boolean) runOnUiThread(::activerReseau) else couperReseau(); return }
            "pubs" -> { Memoire.pubs = v as Boolean; if (v && !Memoire.reseau) { runOnUiThread(::activerReseau); return } }
            "alerteBanque" -> { Memoire.alerteBanque = v as Boolean; Comportements.revoir() }
            "nuit" -> Memoire.nuit = v as Boolean
            "economie" -> Memoire.economie = v as Boolean
            "majAuto" -> Memoire.majAuto = v as Boolean
            "theme" -> { Memoire.theme = v as String; runOnUiThread(::couleurs); return }
            "langue" -> {
                Memoire.langue = v as String
                // Les noms donnés aux notifications et le widget suivent la langue.
                Alertes.creerCanaux(this)
                Widget.actualiser(this)
            }
            "taille" -> { Memoire.taille = v as Int; runOnUiThread(::agrandir); return }
            "simple" -> { Memoire.simple = v as Boolean; return }
        }
        runOnUiThread { GardeService.appliquer(this) }
    }

    /** Demande l'accord d'Android (« Demande de connexion ») s'il n'a pas encore été donné. */
    private fun activerReseau() = demanderVpn("Sans votre accord, la protection réseau reste arrêtée", ::reseauAccorde)

    /** Ce qui attend l'accord d'Android, et ce qu'il faut dire en cas de refus. */
    private var apresVpn: Pair<String, () -> Unit>? = null

    private fun demanderVpn(refus: String, suite: () -> Unit) {
        apresVpn = refus to suite
        val accord = try {
            VpnService.prepare(this)
        } catch (e: Exception) {
            null
        }
        if (accord == null) vpnAccorde() else runCatching {
            @Suppress("DEPRECATION")
            startActivityForResult(accord, ACCORD_VPN)
        }.onFailure { envoyer("bulle", "Ce téléphone ne permet pas la protection réseau") }
    }

    private fun vpnAccorde() {
        apresVpn?.second?.invoke()
        apresVpn = null
        envoyer("retour")
    }

    private fun choisirProche() {
        // L'utilisateur montre un seul contact : Nguba n'a pas accès aux autres.
        @Suppress("DEPRECATION")
        runCatching { startActivityForResult(Intent(Intent.ACTION_PICK, ContactsContract.CommonDataKinds.Phone.CONTENT_URI), PROCHE) }.onFailure { envoyer("bulle", "Aucune application de contacts : tapez le numéro") }
    }

    private fun ajouterProche(u: Uri) {
        val colonnes = arrayOf(ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME, ContactsContract.CommonDataKinds.Phone.NUMBER)
        val r = runCatching {
            contentResolver.query(u, colonnes, null, null, null)!!.use { check(it.moveToFirst()); Sos.ajouter(it.getString(0).orEmpty(), it.getString(1).orEmpty()) }
        }
        envoyer("bulle", r.fold({ "Proche ajouté" }, { it.message ?: "Contact illisible : tapez le numéro" }))
        envoyer("retour")
    }

    private fun reseauAccorde() {
        Memoire.reseau = true
        // La protection réseau vit avec la surveillance permanente.
        Memoire.garde = true
        Memoire.journal("ok", "Protection réseau activée", "Les serveurs d'espions et de virus connus sont bloqués.")
        GardeService.appliquer(this)
    }

    private fun couperReseau() {
        Memoire.reseau = false
        Memoire.journal("attention", "Protection réseau désactivée")
        runOnUiThread { GardeService.appliquer(this) }
    }

    /** Ouvre le clavier d'appel avec un code prêt : c'est l'utilisateur qui appelle. */
    private fun composer(code: String) {
        require(code in CODES) { "code inconnu" }
        runCatching { startActivity(Intent(Intent.ACTION_DIAL, Uri.fromParts("tel", code, null))) }
            .onFailure { envoyer("bulle", "Aucune application de téléphone") }
    }

    /** Petit téléphone (Android Go) : l'interface se passe d'animations. */
    private val leger by lazy { getSystemService(android.app.ActivityManager::class.java).isLowRamDevice }

    private fun etat(): JSONObject {
        val pret = NgubaApp.noyauPret
        return JSONObject()
            .put("noyau", if (pret) NgubaApp.noyau() else JSONObject.NULL)
            .put("version", packageManager.getPackageInfo(packageName, 0).versionName)
            .put("avancement", Analyse.avancement())
            .put("derniereAnalyse", Memoire.derniereAnalyse.ifEmpty { null }?.let(::JSONObject) ?: JSONObject.NULL)
            .put("alertes", Analyse.alertes()).put("alertesFichiers", Memoire.fichiersSignales().length())
            .put("derniereMaj", Memoire.derniereMaj).put("nouvelleVersion", nouvelleVersion())
            .put("coffreOuvert", Coffre.ouvert).put("motsOuverts", Mots.ouvert).put("alarme", AlarmeService.etat).put("gardeActive", GardeService.active).put("reseauActif", GardeReseau.active)
            .put("visite", Memoire.visite || Memoire.derniereAnalyse.isNotEmpty()).put("accueil", Memoire.accueil)
            .put("langue", Langue.active).put("theme", theme()).put("echelle", echelle).put("leger", leger)
            .put("urgence", Memoire.urgence).put("maximale", Memoire.maximale.isNotEmpty()).put("sosPret", Sos.pret)
            .put("reglages", JSONObject().put("pubs", Memoire.pubs).put("alerteBanque", Memoire.alerteBanque).put("garde", Memoire.garde).put("telechargements", Memoire.telechargements)
                .put("comportements", Memoire.comportements).put("reseau", Memoire.reseau).put("majAuto", Memoire.majAuto).put("nuit", Memoire.nuit).put("economie", Memoire.economie).put("theme", Memoire.theme)
                .put("langue", Memoire.langue).put("taille", Memoire.taille).put("simple", Memoire.simple))
            .put("autorisations", JSONObject()
                .put("fichiers", Analyse.accesFichiers()).put("utilisation", Comportements.accesUtilisation())
                .put("notifications", getSystemService(android.app.NotificationManager::class.java).areNotificationsEnabled())
                .put("batterie", getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName)))
    }

    private fun applications(): JSONArray {
        val confiance = Memoire.confiance
        val presentes = packageManager.getInstalledPackages(0).associateBy { it.packageName }
        return JSONArray(Memoire.rapports().map {
            val p = presentes[it.getString("package")]
            it.put("confiance", it.getString("package") in confiance).put("installee", p?.firstInstallTime ?: 0).put("maj", p?.lastUpdateTime ?: 0)
        })
    }

    /** L'avis reste jusqu'à ce que cette version, ou une plus récente, soit installée. */
    private fun nouvelleVersion(): Any {
        val avis = Memoire.nouvelleVersion.ifEmpty { return JSONObject.NULL }.let(::JSONObject)
        fun rang(v: String) = v.split('.').fold(0) { n, x -> n * 1000 + (x.toIntOrNull() ?: 0) }
        return if (rang(avis.getString("version")) > rang(packageManager.getPackageInfo(packageName, 0).versionName ?: "")) avis else JSONObject.NULL
    }

    private fun icone(paquet: String): String? {
        val d = runCatching { packageManager.getApplicationIcon(paquet) }.getOrNull() ?: return null
        val b = Bitmap.createBitmap(96, 96, Bitmap.Config.ARGB_8888)
        d.setBounds(0, 0, 96, 96)
        d.draw(Canvas(b))
        val o = ByteArrayOutputStream()
        b.compress(Bitmap.CompressFormat.PNG, 100, o)
        return "data:image/png;base64," + Base64.encodeToString(o.toByteArray(), Base64.NO_WRAP)
    }

    private fun autoriser(quoi: String) {
        when (quoi) {
            "fichiers" -> if (Build.VERSION.SDK_INT >= 30) ouvrir(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, packageName)
            else requestPermissions(arrayOf(android.Manifest.permission.WRITE_EXTERNAL_STORAGE), 1)
            "notifications" ->
                if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED &&
                    !demande) {
                    demande = true
                    requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 2)
                } else startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
            "utilisation" -> ouvrir(Settings.ACTION_USAGE_ACCESS_SETTINGS)
            "verrouillage" -> ouvrir(android.app.admin.DevicePolicyManager.ACTION_SET_NEW_PASSWORD)
            "restriction" -> ouvrir(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, packageName)
            "batterie" -> ouvrir(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
        }
    }

    /** Android réserve le retrait à l'utilisateur : on ouvre l'écran exact où il se fait. */
    private fun retirerDroit(droit: String, paquet: String) = when (droit) {
        "accessibilite" -> ouvrir(Settings.ACTION_ACCESSIBILITY_SETTINGS)
        "notifications" -> ouvrir(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
        "sms_defaut" -> ouvrir(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)
        "superposition" -> ouvrir(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, paquet)
        "clavier" -> ouvrir(Settings.ACTION_INPUT_METHOD_SETTINGS)
        "admin" -> runCatching {
            startActivity(Intent().setClassName("com.android.settings", "com.android.settings.Settings\$DeviceAdminSettingsActivity"))
        }.getOrElse { ouvrir(Settings.ACTION_SECURITY_SETTINGS) }
        else -> ouvrir(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, paquet)
    }

    private var demande = false

    private fun ouvrirReglage(id: String) = ouvrir(
        when (id) {
            "ecran", "certificats", "chiffrement", "administrateurs", "play_protect" -> Settings.ACTION_SECURITY_SETTINGS
            "correctifs", "root" -> Settings.ACTION_DEVICE_INFO_SETTINGS
            "adb", "adb_wifi", "developpeur" -> Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
            "confidentialite" -> if (Build.VERSION.SDK_INT >= 29) Settings.ACTION_PRIVACY_SETTINGS else Settings.ACTION_SETTINGS
            "accessibilite" -> Settings.ACTION_ACCESSIBILITY_SETTINGS
            "reseau" -> Settings.ACTION_WIRELESS_SETTINGS
            "wifi" -> Settings.ACTION_WIFI_SETTINGS
            "mobile" -> Settings.ACTION_NETWORK_OPERATOR_SETTINGS
            "avion" -> Settings.ACTION_AIRPLANE_MODE_SETTINGS
            "vpn" -> Settings.ACTION_VPN_SETTINGS
            "sources" -> Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES
            else -> Settings.ACTION_SETTINGS
        }
    )

    companion object {
        private const val CHOISIR = 7
        private const val ACCORD_VPN = 8
        private const val LIRE_QR = 9
        private const val IMAGE_QR = 10
        private const val AJOUTER = 11
        private const val CAMERA = 12
        private const val CAMERA_AVANT = 13
        private const val ROLE_APPELS = 14
        private const val RAPPORT = 15
        private const val DESINSTALLER = 16
        private const val ARCHIVER = 17
        private const val REPRENDRE = 18
        private const val PROCHE = 19
        private const val TEXTE = 20
        /** Renvoi d'appel : voir s'il existe, puis tout annuler. */
        private val CODES = setOf("*#21#", "*#62#", "##002#")
    }
}
