package com.umutumlab.nguba.sms

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.WindowInsets
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/** Écran unique du module : ce qu'il fait, et les autorisations à donner une par une. */
class SmsActivity : Activity() {
    private lateinit var colonne: LinearLayout
    private val dp get() = resources.displayMetrics.density
    /** Droit refusé pendant cette visite : Android n'affichera peut-être plus sa question. */
    private var refuse = false

    override fun onCreate(etat: Bundle?) {
        super.onCreate(etat)
        colonne = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val page = ScrollView(this).apply { setBackgroundColor(FOND); addView(colonne) }
        page.setOnApplyWindowInsetsListener { v, i ->
            @Suppress("DEPRECATION")
            if (Build.VERSION.SDK_INT >= 30) i.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout()).let { v.setPadding(it.left, it.top, it.right, it.bottom) }
            else v.setPadding(i.systemWindowInsetLeft, i.systemWindowInsetTop, i.systemWindowInsetRight, i.systemWindowInsetBottom)
            i
        }
        setContentView(page)
    }

    override fun onResume() {
        super.onResume()
        dessiner()
    }

    private fun accorde(d: String) = checkSelfPermission(d) == PackageManager.PERMISSION_GRANTED

    private fun texte(t: String, taille: Float = 16f, couleur: Int = CLAIR, gras: Boolean = false) = TextView(this).apply {
        text = t
        textSize = taille
        setTextColor(couleur)
        if (gras) typeface = Typeface.DEFAULT_BOLD
        setPadding(0, 0, 0, (10 * dp).toInt())
    }

    private fun bouton(t: String, action: () -> Unit) = Button(this).apply {
        text = t
        isAllCaps = false
        textSize = 16f
        setTextColor(Color.WHITE)
        background = GradientDrawable().apply { cornerRadius = 12 * dp; setColor(BLEU) }
        minHeight = (50 * dp).toInt()
        setOnClickListener { action() }
    }

    private fun carte(vararg vues: android.view.View) = colonne.addView(LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = GradientDrawable().apply { cornerRadius = 16 * dp; setColor(CARTE) }
        val m = (18 * dp).toInt()
        setPadding(m, m, m, m)
        vues.forEach(::addView)
    }, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
        val m = (16 * dp).toInt()
        setMargins(m, m, m, 0)
    })

    private fun etape(titre: String, pourquoi: String, fait: Boolean, vararg droits: String) = carte(*listOfNotNull(
        texte(titre, 18f, gras = true), texte(if (fait) "Accordé. $pourquoi" else pourquoi, couleur = if (fait) VERT else GRIS),
        if (fait) null else bouton("Autoriser") { requestPermissions(droits, 1) },
    ).toTypedArray())

    private fun dessiner() {
        colonne.removeAllViews()
        carte(texte("Nguba SMS", 24f, gras = true), texte("Ce module aide Nguba à repérer les SMS d'arnaque et à retrouver votre téléphone. Il n'a pas accès à Internet : vos SMS restent sur ce téléphone."))
        if (!Nguba.present(this)) return carte(texte("Installez d'abord Nguba", 18f, gras = true), texte("Ce module ne fait rien sans l'application Nguba.", couleur = GRIS))
        val sms = accorde(Manifest.permission.RECEIVE_SMS)
        // Android 8.0 exige aussi l'état du téléphone pour envoyer un SMS.
        val envoi = listOfNotNull(Manifest.permission.SEND_SMS, if (Build.VERSION.SDK_INT == 26) Manifest.permission.READ_PHONE_STATE else null)
        etape("1. SMS", "Pour vérifier chaque SMS à son arrivée, et répondre à votre mot secret. Une réponse coûte le prix d'un SMS.", sms && envoi.all(::accorde), Manifest.permission.RECEIVE_SMS, *envoi.toTypedArray())
        val pres = accorde(Manifest.permission.ACCESS_FINE_LOCATION)
        val fond = Build.VERSION.SDK_INT < 29 || accorde(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
        if (!pres) etape("2. Position, au choix", "Pour envoyer la position à qui connaît votre mot secret, et à personne d'autre. Choisissez la position exacte.", false, Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
        else if (!fond) etape("2. Position, au choix", "Choisissez « Toujours autoriser » : un téléphone volé a son écran éteint.", false, Manifest.permission.ACCESS_BACKGROUND_LOCATION)
        else etape("2. Position", "Elle n'est cherchée que lorsqu'un SMS avec votre mot secret arrive.", true)
        if (refuse && !(sms && pres && fond)) carte(texte("Android refuse ?", 18f, gras = true),
            texte("Ouvrez la fiche de Nguba SMS, touchez les trois points en haut à droite, puis « Autoriser les paramètres restreints ». Revenez ensuite ici.", couleur = GRIS),
            bouton("Ouvrir la fiche") { startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null))) })
        carte(texte("3. Mot secret", 18f, gras = true), texte("Il se choisit dans Nguba, écran « SMS et vol ».", couleur = GRIS),
            bouton("Ouvrir Nguba") { packageManager.getLaunchIntentForPackage(Nguba.PAQUET)?.let { startActivity(it.putExtra("vue", "sms")) } })
        colonne.addView(texte(""))
    }

    override fun onRequestPermissionsResult(code: Int, droits: Array<out String>, r: IntArray) {
        super.onRequestPermissionsResult(code, droits, r)
        if (r.isEmpty() || r.any { it != PackageManager.PERMISSION_GRANTED }) refuse = true
        dessiner()
    }

    private companion object {
        val FOND = Color.parseColor("#0A0F1E")
        val CARTE = Color.parseColor("#141B30")
        val CLAIR = Color.parseColor("#F2F5FC")
        val GRIS = Color.parseColor("#A9B4CC")
        val VERT = Color.parseColor("#5BD6A0")
        val BLEU = Color.parseColor("#3D68F0")
    }
}
