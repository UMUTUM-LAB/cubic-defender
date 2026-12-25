package com.umutumlab.nguba

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.KeyEvent
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

/** Écran ouvert par le remplissage automatique : ouvrir ses mots de passe, puis choisir ou enregistrer un compte. */
class MotsActivity : Activity() {
    private lateinit var page: LinearLayout
    private val fond = Executors.newSingleThreadExecutor()
    private val hote get() = intent.getStringExtra(HOTE).orEmpty()
    private val paquet get() = intent.getStringExtra(PAQUET).orEmpty()

    /** Adresse de la page, seulement si elle vient d'un navigateur. Une application, elle, est reconnue à sa signature. */
    private val site get() = if (Navigateurs.connu(paquet)) hote else ""
    private val lieu get() = site.ifEmpty { Mots.nomDe(paquet) }

    override fun onCreate(etat: Bundle?) {
        super.onCreate(etat)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        page = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(20), dp(20), dp(20), dp(20)) }
        val rouleau = ScrollView(this).apply {
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            // Un écran posé par-dessus par une autre application ne peut pas détourner les appuis.
            filterTouchesWhenObscured = true
            isFillViewport = true
            addView(page)
            setOnApplyWindowInsetsListener { v, i ->
                if (Build.VERSION.SDK_INT >= 30) i.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime()).let { v.setPadding(it.left, it.top, it.right, it.bottom) }
                i
            }
        }
        setContentView(rouleau)
        if (intent.getStringExtra(MODE) == ENREGISTRER && Remplissage.attente == null) return finish()
        if (Mots.ouvert) suite() else verrou()
    }

    override fun onStart() {
        super.onStart()
        Mots.ecran(true)
    }

    override fun onStop() {
        super.onStop()
        Mots.ecran(false)
    }

    override fun onDestroy() {
        fond.shutdown()
        super.onDestroy()
    }

    /* ---------- ouverture ---------- */

    private fun verrou() {
        page.removeAllViews()
        titre("Vos mots de passe")
        texte(if (intent.getStringExtra(MODE) == ENREGISTRER) "Ouvrez-les pour enregistrer ce compte." else "Ouvrez-les pour remplir : $lieu")
        val mot = champ("Mot de passe principal", secret = true)
        // Version d'essai seulement : ce que l'émulateur écrit vraiment, et quand.
        if (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0) mot.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) = Unit
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) = Unit
            override fun afterTextChanged(s: android.text.Editable?) { android.util.Log.i("nguba-essai", "champ [$s]") }
        })
        // Sous le champ, et non dans un message qui disparaît.
        val refus = TextView(this).apply { textSize = 16f; setTextColor(Color.parseColor("#F87171")); visibility = View.GONE }
        poser(refus, haut = 6)
        lateinit var b: Button
        b = bouton("Ouvrir", fort = true) {
            b.isEnabled = false
            b.text = "Ouverture"
            refus.visibility = View.GONE
            travail({ Mots.ouvrir(mot.text.toString(), false) }) { erreur ->
                if (erreur == null) suite() else {
                    b.isEnabled = true
                    b.text = "Ouvrir"
                    mot.text.clear()
                    refus.text = erreur
                    refus.visibility = View.VISIBLE
                }
            }
        }
        // La touche « OK » du clavier ouvre aussi.
        mot.setOnEditorActionListener { _, _, touche -> if (touche == null || touche.action == KeyEvent.ACTION_DOWN) { if (b.isEnabled) b.performClick() }; true }
        if (Empreinte.etat() != "active") mot.requestFocus()
        if (Empreinte.etat() == "active") {
            val empreinte = { Empreinte.ouvrir(this) { erreur -> if (Mots.ouvert) suite() else erreur?.let(::dire) } }
            bouton("Utiliser l'empreinte") { empreinte() }
            empreinte()
        }
    }

    private fun suite() = if (intent.getStringExtra(MODE) == ENREGISTRER) enregistrer() else choisir()

    /* ---------- remplir ---------- */

    private fun choisir() {
        page.removeAllViews()
        titre(lieu)
        val arnaque = site.isNotEmpty() && NgubaApp.noyauPret && runCatching { Noyau.objet(Noyau.message("https://$site/")).getString("level") == "danger" }.getOrDefault(false)
        if (arnaque) {
            avis("Ce site est signalé comme une arnaque. Nguba n'y écrira aucun mot de passe.")
            bouton("Fermer") { finish() }
            return
        }
        val fiable = site.isEmpty() || Navigateurs.fiable(paquet)
        if (!fiable) avis("Nguba ne peut pas vérifier ce navigateur, installé hors d'un magasin reconnu. Regardez bien l'adresse avant de remplir.")
        val niveau = Memoire.rapport(paquet)?.optJSONObject("rapport")?.optString("level").orEmpty()
        if (niveau in setOf("suspect", "malveillant") && paquet !in Memoire.confiance) avis("Nguba juge cette application ${Analyse.mot(niveau)}. N'y écrivez aucun mot de passe avant de l'avoir vérifiée.")
        val tous = Noyau.liste(Noyau.motsListe()).objets()
        val cible = JSONObject().put("host", site).put("package", paquet).put("cert", Mots.signature(paquet))
        val prevus = if (fiable) Noyau.liste(Noyau.motsPour(cible.toString())).objets() else emptyList()
        prevus.forEach { c -> compte(c) { remplir(c.getString("id")) } }
        if (prevus.isEmpty()) texte(if (tous.isEmpty()) "Vous n'avez encore enregistré aucun compte." else "Aucun compte n'est encore lié à ${if (site.isEmpty()) "cette application" else "ce site"}.")
        val ids = prevus.map { it.getString("id") }.toSet()
        val autres = tous.filter { it.getString("id") !in ids }
        if (intent.id(MOT_DE_PASSE) != null) bouton("Nouveau compte, avec un mot de passe solide", fort = prevus.isEmpty() && intent.getBooleanExtra(NOUVEAU, false)) { nouveau() }
        if (autres.isEmpty()) return
        val cherche = champ("Chercher un autre compte")
        val liste = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        page.addView(liste)
        fun montrer() {
            liste.removeAllViews()
            val q = cherche.text.toString().trim().lowercase()
            if (q.isEmpty() && prevus.isNotEmpty()) return
            autres.filter { c -> listOf("title", "user", "site").any { q in c.getString(it).lowercase() } }.take(30).forEach { c -> compte(c, liste) { verifier(c) } }
        }
        cherche.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) = Unit
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) = Unit
            override fun afterTextChanged(s: Editable?) = montrer()
        })
        montrer()
    }

    /** Compte choisi à la main : c'est là qu'un faux site se remarque. */
    private fun verifier(c: JSONObject) {
        val id = c.getString("id")
        val prevu = c.getString("site")
        val apps = c.getJSONArray("apps").objets()
        val ailleurs = site.isNotEmpty() && prevu.isNotEmpty()
        val copie = apps.any { it.getString("package") == paquet }
        val message = when {
            copie -> "Attention : cette application porte le même nom que celle que vous utilisiez, mais pas la même signature. C'est peut-être une copie."
            ailleurs -> "Ce compte est prévu pour $prevu. Vous êtes sur $site. Un faux site imite souvent le vrai : comparez bien les deux adresses."
            else -> "Ce compte n'a jamais servi ici ($lieu). Nguba le retiendra pour la prochaine fois."
        }
        AlertDialog.Builder(this).setTitle(if (copie || ailleurs) "Est-ce le bon endroit ?" else c.getString("title")).setMessage(message)
            .setNegativeButton("Annuler", null)
            .setPositiveButton(if (copie || ailleurs) "Remplir quand même" else "Remplir") { _, _ ->
                if (copie || ailleurs) return@setPositiveButton remplir(id)
                travail({
                    if (site.isEmpty()) Mots.lier(id, paquet) else Mots.ecrire(Mots.lire(id).put("site", site))
                }) { erreur -> if (erreur == null) remplir(id) else dire(erreur) }
            }.show()
    }

    private fun nouveau() {
        page.removeAllViews()
        titre("Nouveau compte")
        texte(lieu)
        val identifiant = champ("Identifiant, numéro ou adresse e-mail")
        val mot = champ("Mot de passe").apply { setText(generer()) }
        bouton("En proposer un autre") { mot.setText(generer()) }
        bouton("Enregistrer et remplir", fort = true) {
            ajouter(identifiant.text.toString(), mot.text.toString(), site, paquet) { remplir(it) }
        }
        bouton("Retour") { choisir() }
    }

    private fun generer() = Noyau.lire(Noyau.motsGenerer(16, true)) as String

    private fun ajouter(identifiant: String, mot: String, site: String, paquet: String, fin: (String) -> Unit) {
        val e = JSONObject().put("title", site.ifEmpty { Mots.nomDe(paquet) }).put("user", identifiant).put("password", mot).put("site", site)
            .put("apps", if (site.isEmpty()) JSONArray().put(Mots.application(paquet)) else JSONArray())
        var id = ""
        travail({ id = Mots.ecrire(e) }) { erreur -> if (erreur == null) fin(id) else dire(erreur) }
    }

    private fun remplir(id: String) {
        val e = Mots.lire(id)
        val vue = Remplissage.presentation(this)
        @Suppress("DEPRECATION")
        val d = Dataset.Builder(vue)
        listOf(IDENTIFIANT to "user", MOT_DE_PASSE to "password").forEach { (champ, valeur) ->
            @Suppress("DEPRECATION")
            intent.id(champ)?.let { d.setValue(it, AutofillValue.forText(e.getString(valeur)), vue) }
        }
        setResult(RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, d.build()))
        finish()
    }

    /* ---------- enregistrer ---------- */

    private fun enregistrer() {
        val a = Remplissage.attente ?: return finish()
        val site = if (Navigateurs.connu(a.paquet)) a.hote else ""
        val cible = JSONObject().put("host", site).put("package", a.paquet).put("cert", Mots.signature(a.paquet))
        val prevus = Noyau.liste(Noyau.motsPour(cible.toString())).objets()
        val meme = prevus.filter { a.identifiant.isEmpty() || it.getString("user").equals(a.identifiant, true) }
        if (meme.any { Mots.lire(it.getString("id")).getString("password") == a.motDePasse }) return termine("Ce compte est déjà enregistré")
        page.removeAllViews()
        titre("Enregistrer ce compte ?")
        texte(site.ifEmpty { Mots.nomDe(a.paquet) })
        meme.forEach { c ->
            bouton("Changer le mot de passe de ${c.getString("title")}${c.getString("user").let { if (it.isEmpty()) "" else " ($it)" }}", fort = true) {
                travail({ Mots.ecrire(Mots.lire(c.getString("id")).put("password", a.motDePasse)) }) { if (it == null) termine("Mot de passe changé") else dire(it) }
            }
        }
        val identifiant = champ("Identifiant, numéro ou adresse e-mail").apply { setText(a.identifiant) }
        bouton("Enregistrer un nouveau compte", fort = meme.isEmpty()) { ajouter(identifiant.text.toString(), a.motDePasse, site, a.paquet) { termine("Compte enregistré") } }
        bouton("Pas maintenant") { termine(null) }
    }

    private fun termine(message: String?) {
        Remplissage.attente = null
        message?.let(::dire)
        finish()
    }

    /* ---------- petits outils ---------- */

    /** Hors du fil d'affichage ; [fin] reçoit l'erreur, ou rien si tout va bien. */
    private fun travail(action: () -> Unit, fin: (String?) -> Unit) = fond.execute {
        val e = runCatching(action).exceptionOrNull()
        runOnUiThread { if (!isDestroyed) fin(e?.let { it.message ?: "Opération impossible" }) }
    }

    private fun JSONArray.objets() = (0 until length()).map { getJSONObject(it) }

    @Suppress("DEPRECATION")
    private fun Intent.id(cle: String) = getParcelableExtra<AutofillId>(cle)

    private fun dire(t: String) = Toast.makeText(this, t, Toast.LENGTH_LONG).show()
    private fun dp(n: Int) = (n * resources.displayMetrics.density).toInt()

    private fun poser(v: View, ou: LinearLayout = page, haut: Int = 12) = v.also {
        ou.addView(it, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(haut) })
    }

    private fun fond(couleur: String, bord: String = couleur) = GradientDrawable().apply { setColor(Color.parseColor(couleur)); cornerRadius = dp(12).toFloat(); setStroke(dp(1), Color.parseColor(bord)) }

    private fun titre(t: String) { poser(TextView(this).apply { text = t; textSize = 22f; setTextColor(Color.WHITE); setTypeface(typeface, android.graphics.Typeface.BOLD) }) }
    private fun texte(t: String) { poser(TextView(this).apply { text = t; textSize = 16f; setTextColor(Color.parseColor("#A9B4D0")) }, haut = 6) }
    private fun avis(t: String) { poser(TextView(this).apply { text = t; textSize = 16f; setTextColor(Color.WHITE); background = fond("#4A1D24", "#F87171"); setPadding(dp(14), dp(12), dp(14), dp(12)) }) }

    private fun champ(nom: String, secret: Boolean = false) = EditText(this).apply {
        hint = nom
        inputType = InputType.TYPE_CLASS_TEXT or if (secret) InputType.TYPE_TEXT_VARIATION_PASSWORD else InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
        setTextColor(Color.WHITE)
        setHintTextColor(Color.parseColor("#7F8BAA"))
        background = fond("#111A33", "#2A3658")
        setPadding(dp(14), dp(13), dp(14), dp(13))
        poser(this)
    }

    private fun bouton(t: String, fort: Boolean = false, action: () -> Unit) = Button(this).apply {
        text = t
        isAllCaps = false
        textSize = 16f
        setTextColor(Color.WHITE)
        background = if (fort) fond("#2F5BEA") else fond("#18213D", "#2A3658")
        stateListAnimator = null
        minHeight = dp(50)
        setPadding(dp(12), dp(10), dp(12), dp(10))
        setOnClickListener { action() }
        poser(this)
    }

    private fun compte(c: JSONObject, ou: LinearLayout = page, action: () -> Unit) {
        val detail = listOf(c.getString("user"), c.getString("site")).filter { it.isNotEmpty() && it != c.getString("title") }.joinToString(" · ")
        poser(TextView(this).apply {
            text = if (detail.isEmpty()) c.getString("title") else "${c.getString("title")}\n$detail"
            textSize = 16f
            setTextColor(Color.WHITE)
            background = fond("#111A33", "#2A3658")
            setPadding(dp(14), dp(12), dp(14), dp(12))
            isClickable = true
            setOnClickListener { action() }
        }, ou, 10)
    }

    companion object {
        const val MODE = "mode"
        const val REMPLIR = "remplir"
        const val ENREGISTRER = "enregistrer"
        const val HOTE = "hote"
        const val PAQUET = "paquet"
        const val NOUVEAU = "nouveau"
        const val IDENTIFIANT = "identifiant"
        const val MOT_DE_PASSE = "motDePasse"
    }
}
