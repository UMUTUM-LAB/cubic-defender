package com.umutumlab.nguba.sms

import android.content.Context
import android.content.Intent
import java.util.Locale

/** Français ou anglais, comme dans Nguba. Les résultats remis à Nguba restent en français : c'est lui qui les traduit. */
object Langue {
    private const val CLE = "langue"
    private fun memoire(c: Context) = c.getSharedPreferences("module", Context.MODE_PRIVATE)

    /** Retient la langue choisie dans Nguba, jointe à chacune de ses demandes. */
    fun retenir(c: Context, i: Intent?) {
        i?.getStringExtra(CLE)?.takeIf { it == "fr" || it == "en" }?.let { memoire(c).edit().putString(CLE, it).apply() }
    }

    fun anglais(c: Context) = (memoire(c).getString(CLE, null) ?: Locale.getDefault().language) != "fr"

    fun dire(c: Context, t: String) = if (anglais(c)) ANGLAIS[t] ?: t else t

    private val ANGLAIS = mapOf(
        "Accordé. " to "Allowed. ",
        "Autoriser" to "Allow",
        "Ouvrir la fiche" to "Open app info",
        "Ouvrir Nguba" to "Open Nguba",
        "Redemander" to "Ask again",
        "Touchez « Ouvrir la fiche » ci-dessous." to "Tap “Open app info” below.",
        "Touchez les trois points en haut à droite, puis « Autoriser les paramètres restreints ». Confirmez avec votre code ou votre empreinte." to "Tap the three dots at the top right, then “Allow restricted settings”. Confirm with your PIN or fingerprint.",
        "Sur la même fiche, ouvrez « Autorisations », puis « SMS », et choisissez « Autoriser »." to "On the same page, open “Permissions”, then “SMS”, and choose “Allow”.",
        "Revenez ici : cette carte devient verte." to "Come back here: this card turns green.",
        "1. SMS : à débloquer" to "1. SMS: needs unlocking",
        "Android bloque les SMS pour les applications installées hors du Play Store. Vous seul pouvez lever ce blocage :" to "Android blocks SMS for apps installed from outside the Play Store. Only you can lift this block:",
        "\nPas de trois points ? Touchez « Redemander », fermez le message d'Android, puis recommencez. Sur certaines marques, ils sont dans la page « Autorisations »." to "\nNo three dots? Tap “Ask again”, close Android's message, then try again. On some brands they are on the “Permissions” page.",
        "Ce module aide Nguba à repérer les SMS d'arnaque et à retrouver votre téléphone. Il n'a pas accès à Internet : vos SMS restent sur ce téléphone." to "This module helps Nguba spot scam text messages and find your phone. It has no Internet access: your messages stay on this phone.",
        "Installez d'abord Nguba" to "Install Nguba first",
        "Ce module ne fait rien sans l'application Nguba." to "This module does nothing without the Nguba app.",
        "Pour vérifier chaque SMS à son arrivée, et répondre à votre mot secret. Une réponse coûte le prix d'un SMS." to "To check each text message as it arrives, and to answer your secret word. A reply costs the price of one text message.",
        "2. Position, au choix" to "2. Location, optional",
        "2. Position" to "2. Location",
        "Pour envoyer la position à qui connaît votre mot secret, et à personne d'autre. Choisissez la position exacte." to "To send the location to whoever knows your secret word, and to nobody else. Choose the precise location.",
        "Choisissez « Toujours autoriser » : un téléphone volé a son écran éteint." to "Choose “Allow all the time”: a stolen phone has its screen off.",
        "Elle n'est cherchée que lorsqu'un SMS avec votre mot secret arrive, ou quand vous lancez un SOS." to "It is only looked up when a text message with your secret word arrives, or when you send an SOS.",
        "Position refusée ?" to "Location refused?",
        "Ouvrez la fiche de Nguba SMS, puis « Autorisations », « Position », « Toujours autoriser »." to "Open the Nguba SMS app info, then “Permissions”, “Location”, “Allow all the time”.",
        "3. Mot secret" to "3. Secret word",
        "Il se choisit dans Nguba, écran « SMS et vol »." to "You choose it in Nguba, on the “SMS and theft” screen.",
    )
}
