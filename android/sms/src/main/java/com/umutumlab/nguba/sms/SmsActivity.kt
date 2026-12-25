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
    private val memoire by lazy { getSharedPreferences("module", MODE_PRIVATE) }
    /** Position refusée pendant cette visite : Android n'affichera peut-être plus sa question. */
    private var refuse = false

    override fun onCreate(etat: Bundle?) {
        super.onCreate(etat)
        Langue.retenir(this, intent)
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
        text = Langue.dire(this@SmsActivity, t)
        textSize = taille
        setTextColor(couleur)
        if (gras) typeface = Typeface.DEFAULT_BOLD
        setPadding(0, 0, 0, (10 * dp).toInt())
    }

    private fun bouton(t: String, action: () -> Unit) = Button(this).apply {
        text = Langue.dire(this@SmsActivity, t)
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
        texte(titre, 18f, gras = true), texte((if (fait) Langue.dire(this, "Accordé. ") else "") + Langue.dire(this, pourquoi), couleur = if (fait) VERT else GRIS),
        if (fait) null else bouton("Autoriser") { requestPermissions(droits, if (Manifest.permission.RECEIVE_SMS in droits) SMS else POSITION) },
    ).toTypedArray())

    private fun ouvrirFiche() = startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null)))

    /** Android bloque les SMS des applications installées hors d'un magasin : seul l'utilisateur peut lever ce blocage. */
    private fun debloquer(droits: Array<String>) {
        val restreint = Build.VERSION.SDK_INT >= 33
        val etapes = listOfNotNull(
            "Touchez « Ouvrir la fiche » ci-dessous.",
            if (restreint) "Touchez les trois points en haut à droite, puis « Autoriser les paramètres restreints ». Confirmez avec votre code ou votre empreinte." else null,
            "Sur la même fiche, ouvrez « Autorisations », puis « SMS », et choisissez « Autoriser ».",
            "Revenez ici : cette carte devient verte.",
        )
        carte(*listOfNotNull(
            texte("1. SMS : à débloquer", 18f, gras = true),
            texte("Android bloque les SMS pour les applications installées hors du Play Store. Vous seul pouvez lever ce blocage :", couleur = GRIS),
            *etapes.mapIndexed { i, e -> texte("${i + 1}. ${Langue.dire(this, e)}") }.toTypedArray(),
            bouton("Ouvrir la fiche", ::ouvrirFiche),
            if (restreint) texte("\nPas de trois points ? Touchez « Redemander », fermez le message d'Android, puis recommencez. Sur certaines marques, ils sont dans la page « Autorisations ».", couleur = GRIS) else texte(""),
            bouton("Redemander") { requestPermissions(droits, SMS) },
        ).toTypedArray())
    }

    private fun dessiner() {
        colonne.removeAllViews()
        carte(texte("Nguba SMS", 24f, gras = true), texte("Ce module aide Nguba à repérer les SMS d'arnaque et à retrouver votre téléphone. Il n'a pas accès à Internet : vos SMS restent sur ce téléphone."))
        if (!Nguba.present(this)) return carte(texte("Installez d'abord Nguba", 18f, gras = true), texte("Ce module ne fait rien sans l'application Nguba.", couleur = GRIS))
        val sms = accorde(Manifest.permission.RECEIVE_SMS)
        // Android 8.0 exige aussi l'état du téléphone pour envoyer un SMS.
        val envoi = listOfNotNull(Manifest.permission.SEND_SMS, if (Build.VERSION.SDK_INT == 26) Manifest.permission.READ_PHONE_STATE else null)
        val smsPret = sms && envoi.all(::accorde)
        if (!smsPret && memoire.getBoolean(REFUS_SMS, false)) debloquer(arrayOf(Manifest.permission.RECEIVE_SMS, *envoi.toTypedArray()))
        else etape("1. SMS", "Pour vérifier chaque SMS à son arrivée, et répondre à votre mot secret. Une réponse coûte le prix d'un SMS.", smsPret, Manifest.permission.RECEIVE_SMS, *envoi.toTypedArray())
        val pres = accorde(Manifest.permission.ACCESS_FINE_LOCATION)
        val fond = Build.VERSION.SDK_INT < 29 || accorde(Manifest.permission.ACCESS_BACKGROUND_LOCATION)
        if (!pres) etape("2. Position, au choix", "Pour envoyer la position à qui connaît votre mot secret, et à personne d'autre. Choisissez la position exacte.", false, Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION)
        else if (!fond) etape("2. Position, au choix", "Choisissez « Toujours autoriser » : un téléphone volé a son écran éteint.", false, Manifest.permission.ACCESS_BACKGROUND_LOCATION)
        else etape("2. Position", "Elle n'est cherchée que lorsqu'un SMS avec votre mot secret arrive, ou quand vous lancez un SOS.", true)
        if (refuse && !(pres && fond)) carte(texte("Position refusée ?", 18f, gras = true),
            texte("Ouvrez la fiche de Nguba SMS, puis « Autorisations », « Position », « Toujours autoriser ».", couleur = GRIS),
            bouton("Ouvrir la fiche", ::ouvrirFiche))
        carte(texte("3. Mot secret", 18f, gras = true), texte("Il se choisit dans Nguba, écran « SMS et vol ».", couleur = GRIS),
            bouton("Ouvrir Nguba") { packageManager.getLaunchIntentForPackage(Nguba.PAQUET)?.let { startActivity(it.putExtra("vue", "sms")) } })
        colonne.addView(texte(""))
    }

    override fun onRequestPermissionsResult(code: Int, droits: Array<out String>, r: IntArray) {
        super.onRequestPermissionsResult(code, droits, r)
        // Une réponse vide (message d'Android fermé) compte aussi comme un refus.
        val non = r.isEmpty() || r.any { it != PackageManager.PERMISSION_GRANTED }
        if (code == SMS) memoire.edit().putBoolean(REFUS_SMS, non).apply() else if (non) refuse = true
        dessiner()
    }

    private companion object {
        const val SMS = 1
        const val POSITION = 2
        const val REFUS_SMS = "refus_sms"
        val FOND = Color.parseColor("#0A0F1E")
        val CARTE = Color.parseColor("#141B30")
        val CLAIR = Color.parseColor("#F2F5FC")
        val GRIS = Color.parseColor("#A9B4CC")
        val VERT = Color.parseColor("#5BD6A0")
        val BLEU = Color.parseColor("#3D68F0")
    }
}
