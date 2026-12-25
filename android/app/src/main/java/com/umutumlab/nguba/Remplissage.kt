package com.umutumlab.nguba

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.widget.RemoteViews

/**
 * Remplissage automatique : Android demande à Nguba quoi écrire dans une page de connexion. Nguba propose une
 * seule ligne ; la touche ouvre [MotsActivity], où l'utilisateur ouvre ses mots de passe et choisit.
 * Rien n'est donc remis à une application sans son geste.
 */
class Remplissage : AutofillService() {
    override fun onFillRequest(r: FillRequest, annulation: CancellationSignal, retour: FillCallback) {
        val f = runCatching { Formulaire.lire(listOf(r.fillContexts.last().structure)) }.getOrNull()
        if (f == null || f.vide || f.paquet == packageName || !Mots.existe) return retour.onSuccess(null)
        val vue = presentation(this)
        val ids = listOfNotNull(f.identifiant?.id, f.motDePasse?.id)
        val i = Intent(this, MotsActivity::class.java).putExtra(MotsActivity.MODE, MotsActivity.REMPLIR)
            .putExtra(MotsActivity.HOTE, f.hote).putExtra(MotsActivity.PAQUET, f.paquet).putExtra(MotsActivity.NOUVEAU, f.nouveau)
            .putExtra(MotsActivity.IDENTIFIANT, f.identifiant?.id).putExtra(MotsActivity.MOT_DE_PASSE, f.motDePasse?.id)
        @Suppress("DEPRECATION")
        val d = Dataset.Builder(vue).apply { ids.forEach { setValue(it, null, vue) } }.setAuthentication(geste(this, i).intentSender).build()
        val rep = FillResponse.Builder().addDataset(d)
        f.motDePasse?.let { m ->
            val s = SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD or SaveInfo.SAVE_DATA_TYPE_USERNAME, arrayOf(m.id))
            f.identifiant?.let { s.setOptionalIds(arrayOf(it.id)) }
            // Une page Web se vide sans changer d'écran.
            s.setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
            rep.setSaveInfo(s.build())
        }
        retour.onSuccess(rep.build())
    }

    /** L'utilisateur a accepté la question d'Android « Enregistrer dans Nguba ? ». */
    override fun onSaveRequest(r: SaveRequest, retour: SaveCallback) {
        val f = runCatching { Formulaire.lire(r.fillContexts.map { it.structure }) }.getOrNull()
        val mot = f?.motDePasse?.valeur.orEmpty()
        if (f == null || mot.isEmpty() || f.paquet == packageName) return retour.onSuccess()
        attente = Attente(f.identifiant?.valeur.orEmpty(), mot, f.hote, f.paquet)
        val i = Intent(this, MotsActivity::class.java).putExtra(MotsActivity.MODE, MotsActivity.ENREGISTRER)
        if (Build.VERSION.SDK_INT >= 28) retour.onSuccess(geste(this, i).intentSender)
        else {
            retour.onSuccess()
            startActivity(i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }
    }

    class Attente(val identifiant: String, val motDePasse: String, val hote: String, val paquet: String)

    companion object {
        /** Compte à enregistrer, en mémoire seulement, le temps d'ouvrir l'écran. */
        @Volatile var attente: Attente? = null
        private var numero = 0

        fun presentation(c: Context) = RemoteViews(c.packageName, R.layout.remplissage)

        /** Android y ajoute l'état du formulaire : il doit être modifiable, et ne vise que notre écran. */
        private fun geste(c: Context, i: Intent) = PendingIntent.getActivity(c, ++numero, i,
            PendingIntent.FLAG_CANCEL_CURRENT or if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)

        fun etat(c: Context): String {
            val m = c.getSystemService(AutofillManager::class.java)
            return if (m == null || !m.isAutofillSupported) "absent" else if (m.hasEnabledAutofillServices()) "actif" else "possible"
        }
    }
}

/** Champs de connexion trouvés dans l'écran d'une autre application. */
class Formulaire private constructor(val paquet: String, val identifiant: Champ?, val motDePasse: Champ?, val hote: String, val nouveau: Boolean) {
    class Champ(val id: AutofillId, val genre: Genre, val hote: String, val actif: Boolean, val valeur: String)
    enum class Genre { IDENTIFIANT, MOT_DE_PASSE, NOUVEAU, TEXTE }

    val vide get() = identifiant == null && motDePasse == null

    companion object {
        private val IDENTIFIANTS = Regex("user|login|e-?mail|identifiant|utilisateur|compte|account|phone|t[ée]l[ée]phone|num[ée]ro", RegexOption.IGNORE_CASE)
        private val PAS_IDENTIFIANTS = Regex("search|recherche|captcha|otp|code", RegexOption.IGNORE_CASE)

        /** Plusieurs écrans : l'identifiant peut être sur le premier et le mot de passe sur le suivant. */
        fun lire(ecrans: List<AssistStructure>): Formulaire {
            val paquet = ecrans.last().activityComponent.packageName
            val l = mutableListOf<Champ>()
            for (s in ecrans.filter { it.activityComponent.packageName == paquet }) for (w in 0 until s.windowNodeCount) parcourir(s.getWindowNodeAt(w).rootViewNode, "", l)
            // Un cadre d'un autre site, glissé dans la page, ne se mélange pas au reste.
            val mots = l.filter { it.genre == Genre.MOT_DE_PASSE || it.genre == Genre.NOUVEAU }
            val repere = l.lastOrNull { it.actif } ?: mots.lastOrNull() ?: l.lastOrNull()
            val hote = repere?.hote.orEmpty()
            val ici = l.filter { it.hote == hote }
            val mot = ici.lastOrNull { it.genre == Genre.MOT_DE_PASSE } ?: ici.firstOrNull { it.genre == Genre.NOUVEAU }
            val sur = ici.lastOrNull { it.genre == Genre.IDENTIFIANT }
            // Sans indice, c'est le champ de texte juste avant le mot de passe.
            val identifiant = sur ?: mot?.let { m -> ici.takeWhile { it !== m }.lastOrNull { it.genre == Genre.TEXTE } }
            return Formulaire(paquet, identifiant, mot, hote, mot?.genre == Genre.NOUVEAU)
        }

        private fun parcourir(n: AssistStructure.ViewNode, dessus: String, l: MutableList<Champ>) {
            val hote = n.webDomain?.takeIf { it.isNotEmpty() } ?: dessus
            val id = n.autofillId
            if (id != null && n.visibility == View.VISIBLE && n.autofillType == View.AUTOFILL_TYPE_TEXT) genre(n)?.let { g ->
                l.add(Champ(id, g, hote, n.isFocused, n.autofillValue?.takeIf { it.isText }?.textValue?.toString() ?: ""))
            }
            for (i in 0 until n.childCount) parcourir(n.getChildAt(i), hote, l)
        }

        private fun genre(n: AssistStructure.ViewNode): Genre? {
            val html = n.htmlInfo?.takeIf { it.tag.equals("input", true) }?.attributes.orEmpty().associate { it.first.lowercase() to it.second.orEmpty().lowercase() }
            val indices = n.autofillHints.orEmpty().map { it.lowercase() } + html["autocomplete"].orEmpty().split(' ')
            val type = n.inputType
            val classe = type and InputType.TYPE_MASK_CLASS
            val variante = type and InputType.TYPE_MASK_VARIATION
            val secret = html["type"] == "password" || classe == InputType.TYPE_CLASS_NUMBER && variante == InputType.TYPE_NUMBER_VARIATION_PASSWORD ||
                classe == InputType.TYPE_CLASS_TEXT && (variante == InputType.TYPE_TEXT_VARIATION_PASSWORD || variante == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD)
            // Un code reçu par SMS n'est pas un mot de passe à garder.
            if (indices.any { "one-time" in it || "otp" in it || it.startsWith("cc-") || "creditcard" in it }) return null
            if (indices.any { it == "new-password" || it == "newpassword" }) return Genre.NOUVEAU
            if (secret || indices.any { it == "password" || it == "current-password" }) return Genre.MOT_DE_PASSE
            if (indices.any { it in setOf("username", "email", "emailaddress", "phone", "phonenumber", "tel") } || html["type"] == "email" ||
                classe == InputType.TYPE_CLASS_TEXT && (variante == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || variante == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)) return Genre.IDENTIFIANT
            if (html.isNotEmpty() && html["type"].orEmpty() !in setOf("", "text", "tel", "number")) return null
            val nom = listOfNotNull(n.idEntry, n.hint, html["name"], html["id"]).joinToString(" ")
            return if (PAS_IDENTIFIANTS.containsMatchIn(nom)) null else if (IDENTIFIANTS.containsMatchIn(nom)) Genre.IDENTIFIANT else Genre.TEXTE
        }
    }
}

/** L'adresse d'une page vient du navigateur : on n'en croit un que s'il est connu et installé par une voie sûre. */
object Navigateurs {
    private val CONNUS = setOf("com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary", "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.mozilla.focus", "org.mozilla.fennec_fdroid",
        "com.brave.browser", "com.microsoft.emmx", "com.opera.browser", "com.opera.mini.native", "com.opera.gx", "com.sec.android.app.sbrowser", "com.duckduckgo.mobile.android", "com.heytap.browser", "com.coloros.browser", "com.mi.globalbrowser",
        "com.vivaldi.browser", "com.kiwibrowser.browser", "com.UCMobile.intl", "org.torproject.torbrowser", "com.ecosia.android", "com.transsion.phoenix", "com.android.browser", "com.huawei.browser")
    private val MAGASINS = setOf("com.android.vending", "org.fdroid.fdroid", "com.sec.android.app.samsungapps", "com.huawei.appmarket", "com.heytap.market", "com.oppo.market", "com.xiaomi.mipicks", "com.amazon.venezia", "com.transsnet.store")

    fun connu(paquet: String) = paquet in CONNUS

    fun fiable(paquet: String): Boolean {
        if (!connu(paquet)) return false
        val a = runCatching { NgubaApp.instance.packageManager.getApplicationInfo(paquet, 0) }.getOrNull() ?: return false
        if (Memoire.rapport(paquet)?.optJSONObject("rapport")?.optString("level") in setOf("suspect", "malveillant")) return false
        return a.flags and ApplicationInfo.FLAG_SYSTEM != 0 || Analyse.installateur(paquet) in MAGASINS
    }
}
