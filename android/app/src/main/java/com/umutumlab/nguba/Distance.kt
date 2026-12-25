package com.umutumlab.nguba

import android.content.ComponentName
import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import org.json.JSONObject

/**
 * Lien avec « Nguba SMS », le module séparé qui a seul le droit de lire et
 * d'envoyer des SMS et de lire la position. Il n'a pas accès à Internet.
 */
object Distance {
    const val MODULE = "com.umutumlab.nguba.sms"
    private const val HEURE = 3_600_000L
    /** Chaque réponse coûte un SMS : un mot secret découvert ne doit pas vider le crédit. */
    private const val REPONSES_PAR_HEURE = 5
    private val ctx: Context get() = NgubaApp.instance
    private val h = Handler(Looper.getMainLooper())
    private val reponses = ArrayDeque<Long>()
    private var lien: ServiceConnection? = null
    private val delier = Runnable { fini() }

    fun installe() = Analyse.nous(MODULE)

    private fun accorde(droit: String) = ctx.packageManager.checkPermission(droit, MODULE) == PackageManager.PERMISSION_GRANTED

    private fun version(p: String) = ctx.packageManager.getPackageInfo(p, 0).versionName

    fun etat(): JSONObject {
        val la = installe()
        return JSONObject().put("installe", la).put("aJour", la && version(MODULE) == version(ctx.packageName)).put("alertes", Memoire.smsAlertes).put("secret", Memoire.secret.isNotEmpty())
            .put("recevoir", la && accorde("android.permission.RECEIVE_SMS")).put("envoyer", la && accorde("android.permission.SEND_SMS"))
            .put("position", la && accorde("android.permission.ACCESS_FINE_LOCATION") && (android.os.Build.VERSION.SDK_INT < 29 || accorde("android.permission.ACCESS_BACKGROUND_LOCATION")))
    }

    /** Un SMS vient d'arriver. Son texte n'est ni gardé ni recopié. */
    fun sms(texte: String, de: String) {
        val secret = Memoire.secret
        val ordre = if (secret.isEmpty()) null else Noyau.lire(Noyau.ordre(texte, secret)) as String?
        if (ordre != null) {
            h.post { executer(ordre, de) }
            return
        }
        if (!Memoire.smsAlertes) return
        NgubaApp.noyau()
        val r = Noyau.lire(Noyau.smsSuspect(texte)) as JSONObject? ?: return
        val qui = de.ifEmpty { "un numéro masqué" }
        val raisons = r.getJSONArray("reasons").let { l -> (0 until l.length()).map { l.getJSONObject(it) } }.filter { it.getString("level") != "info" }.take(2).joinToString(" ") { it.getString("text") }
        Memoire.journal(r.getString("level"), "SMS suspect de $qui", raisons)
        Alertes.prevenir(ctx, "sms $de", "SMS suspect de $qui", "$raisons N'ouvrez pas le lien et ne donnez aucun code.", "journal")
    }

    private fun executer(ordre: String, de: String) {
        when (ordre) {
            "alarme" -> {
                Memoire.journal("danger", "Sirène déclenchée par SMS", "Ordre envoyé par $de.")
                Alertes.prevenir(ctx, "distance", "Sirène déclenchée par SMS", "Déverrouillez le téléphone pour l'arrêter.", "alarme")
                Sirene.sonnerDistance()
            }
            "stop" -> AlarmeService.arreter(ctx)
            "position" -> position(de)
        }
    }

    private fun position(de: String) {
        val maintenant = System.currentTimeMillis()
        reponses.removeAll { maintenant - it > HEURE }
        if (de.isEmpty() || reponses.size >= REPONSES_PAR_HEURE || lien != null) return Memoire.journal("attention", "Demande de position ignorée", "Trop de demandes en une heure, ou numéro masqué.")
        reponses.add(maintenant)
        val c = object : ServiceConnection {
            override fun onServiceConnected(n: ComponentName, b: IBinder?) {}
            override fun onServiceDisconnected(n: ComponentName) {}
        }
        lien = c
        // Relié à Nguba, le module garde le droit de chercher la position écran éteint.
        val i = Intent().setClassName(MODULE, "$MODULE.PositionService").putExtra("de", de).putExtra("langue", Langue.active)
        if (!runCatching { ctx.bindService(i, c, Context.BIND_AUTO_CREATE or Context.BIND_IMPORTANT) }.getOrDefault(false)) {
            fini()
            return Memoire.journal("attention", "Position non envoyée", "Le module Nguba SMS ne répond pas.")
        }
        h.postDelayed(delier, 90_000)
    }

    /** Le module a répondu, ou n'a pas répondu à temps. */
    fun fini(envoyee: Boolean? = null, detail: String = "") {
        h.removeCallbacks(delier)
        lien?.let { runCatching { ctx.unbindService(it) } }
        lien = null
        if (envoyee != null) Memoire.journal(if (envoyee) "attention" else "danger", if (envoyee) "Position envoyée par SMS" else "Position non envoyée", detail)
    }
}

/** Porte d'entrée du module, fermée aux autres applications par une permission de signature. */
class Relais : ContentProvider() {
    override fun onCreate() = true

    override fun call(methode: String, texte: String?, extra: Bundle?): Bundle? {
        when (methode) {
            "sms" -> runCatching { Distance.sms(texte.orEmpty(), extra?.getString("de").orEmpty()) }
                .onFailure { Memoire.journal("attention", "SMS non vérifié", it.message ?: "") }
            "sos" -> Sos.nouvelle(extra ?: return null)
            "position" -> Handler(Looper.getMainLooper()).post { Distance.fini(extra?.getBoolean("envoyee") == true, texte.orEmpty()) }
        }
        return null
    }

    override fun query(u: Uri, p: Array<String>?, s: String?, a: Array<String>?, o: String?) = null
    override fun getType(u: Uri) = null
    override fun insert(u: Uri, v: ContentValues?) = null
    override fun delete(u: Uri, s: String?, a: Array<String>?) = 0
    override fun update(u: Uri, v: ContentValues?, s: String?, a: Array<String>?) = 0
}
