package com.umutumlab.nguba

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.util.Base64
import android.view.WindowInsets
import android.view.WindowInsetsController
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
        web.setBackgroundColor(Color.TRANSPARENT)
        web.isVerticalScrollBarEnabled = false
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
        couleurs(Memoire.theme)
        web.loadUrl("file:///android_asset/ui/index.html")
        GardeService.appliquer(this)
        if (etat == null) traiter(intent)
    }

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
        i.getStringExtra("vue")?.let { envoyer("vue", it) }
        // Version d'essai seulement : actions lancées par adb.
        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
            if (i.getBooleanExtra("essai_analyse", false)) Analyse.lancer(true)
            if (i.getBooleanExtra("essai_reseau", false)) activerReseau()
            if (i.getBooleanExtra("essai_ecoute", false)) appels.execute {
                NgubaApp.noyau()
                val r = runCatching { "ecoute ${Telephone.ecoute()}\nreseau ${Reseau.resume().getJSONObject("liaison")}\ncomptes ${Comportements.comptes()}\nmaj ${MisesAJour.chercher()}\nmessage ${Noyau.message(i.getStringExtra(Intent.EXTRA_TEXT) ?: "")}" }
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
        val fichier = if (i.action == Intent.ACTION_SEND) i.getParcelableExtra<Uri>(Intent.EXTRA_STREAM) else null
        if (fichier != null) verifier(fichier) else if (!texte.isNullOrBlank()) envoyer("message", texte.take(20_000))
    }

    private fun verifier(uri: Uri) {
        // Seulement les fichiers partagés : jamais un chemin direct, qui pourrait viser nos propres données.
        if (uri.scheme != "content") return
        envoyer("verification")
        appels.execute {
            val r = runCatching { Analyse.fichierPartage(uri) }.getOrElse { JSONObject().put("erreur", it.message ?: "fichier illisible") }
            envoyer("fichier", r)
        }
    }

    @Deprecated("API simple, sans dépendance AndroidX")
    override fun onActivityResult(code: Int, resultat: Int, data: Intent?) {
        super.onActivityResult(code, resultat, data)
        if (code == CHOISIR && resultat == RESULT_OK) data?.data?.let(::verifier)
        if (code == ACCORD_VPN) {
            if (resultat == RESULT_OK) reseauAccorde() else envoyer("bulle", "Sans votre accord, la protection réseau reste arrêtée")
        }
    }

    /** Envoie un évènement à l'interface (gardé jusqu'à ce qu'elle soit prête). */
    private fun envoyer(nom: String, valeur: Any? = null) = runOnUiThread {
        val e = JSONObject().put("nom", nom).put("valeur", valeur ?: JSONObject.NULL)
        if (prete) js("nguba.evenement", e.toString()) else enAttente.add(e)
    }

    private fun js(fonction: String, vararg args: String) {
        if (!isDestroyed) web.evaluateJavascript("$fonction(${args.joinToString(",") { JSONObject.quote(it) }})", null)
    }

    private fun couleurs(theme: String) {
        val fond = Color.parseColor(when (theme) { "violet" -> "#111114"; "clair" -> "#F3F5F9"; else -> "#0A0F1E" })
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
            }
            "ecoute" -> { NgubaApp.noyau(); return Telephone.ecoute() }
            "composer" -> runOnUiThread { composer(a.getString("code")) }
            "journal" -> return Memoire.lignesJournal()
            "confiance" -> Memoire.faireConfiance(paquet(), a.getBoolean("oui"))
            "desinstaller" -> runOnUiThread { runCatching { startActivity(Analyse.intentionDesinstaller(paquet())) } }
            "reglagesApplication" -> runOnUiThread { ouvrir(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, paquet()) }
            "majSignatures" -> return MisesAJour.chercher()
            "choisirFichier" -> runOnUiThread {
                @Suppress("DEPRECATION")
                startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), CHOISIR)
            }
            "quarantaine" -> { NgubaApp.noyau(); return Noyau.liste(Noyau.quarantaineListe()) }
            "isoler" -> {
                val r = Noyau.objet(Noyau.quarantaineAjouter(a.getString("chemin"), a.getString("motif")))
                Memoire.journal("ok", "Mis en quarantaine : ${File(a.getString("chemin")).name}", a.getString("motif"))
                return r
            }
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
            "majAuto" -> Memoire.majAuto = v as Boolean
            "theme" -> { Memoire.theme = v as String; runOnUiThread { couleurs(v) }; return }
        }
        runOnUiThread { GardeService.appliquer(this) }
    }

    /** Demande l'accord d'Android (« Demande de connexion ») s'il n'a pas encore été donné. */
    private fun activerReseau() {
        val accord = try {
            VpnService.prepare(this)
        } catch (e: Exception) {
            null
        }
        if (accord == null) reseauAccorde() else runCatching {
            @Suppress("DEPRECATION")
            startActivityForResult(accord, ACCORD_VPN)
        }.onFailure { envoyer("bulle", "Ce téléphone ne permet pas la protection réseau") }
    }

    private fun reseauAccorde() {
        Memoire.reseau = true
        // La protection réseau vit avec la surveillance permanente.
        Memoire.garde = true
        Memoire.journal("ok", "Protection réseau activée", "Les serveurs d'espions et de virus connus sont bloqués.")
        GardeService.appliquer(this)
        envoyer("retour")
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

    private fun etat(): JSONObject {
        val pret = NgubaApp.noyauPret
        return JSONObject()
            .put("noyau", if (pret) NgubaApp.noyau() else JSONObject.NULL)
            .put("version", packageManager.getPackageInfo(packageName, 0).versionName)
            .put("avancement", Analyse.avancement())
            .put("derniereAnalyse", Memoire.derniereAnalyse.ifEmpty { null }?.let(::JSONObject) ?: JSONObject.NULL)
            .put("alertes", Analyse.alertes()).put("alertesFichiers", Memoire.fichiersSignales().length())
            .put("derniereMaj", Memoire.derniereMaj)
            .put("gardeActive", GardeService.active).put("reseauActif", GardeReseau.active)
            .put("reglages", JSONObject().put("garde", Memoire.garde).put("telechargements", Memoire.telechargements)
                .put("comportements", Memoire.comportements).put("reseau", Memoire.reseau).put("majAuto", Memoire.majAuto).put("theme", Memoire.theme))
            .put("autorisations", JSONObject()
                .put("fichiers", Analyse.accesFichiers()).put("utilisation", Comportements.accesUtilisation())
                .put("notifications", getSystemService(android.app.NotificationManager::class.java).areNotificationsEnabled())
                .put("batterie", getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName)))
    }

    private fun applications(): JSONArray {
        val confiance = Memoire.confiance
        return JSONArray(Memoire.rapports().map { it.put("confiance", it.getString("package") in confiance) })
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
            "vpn" -> Settings.ACTION_VPN_SETTINGS
            "sources" -> Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES
            else -> Settings.ACTION_SETTINGS
        }
    )

    companion object {
        private const val CHOISIR = 7
        private const val ACCORD_VPN = 8
        /** Renvoi d'appel : voir s'il existe, puis tout annuler. */
        private val CODES = setOf("*#21#", "*#62#", "##002#")
    }
}
