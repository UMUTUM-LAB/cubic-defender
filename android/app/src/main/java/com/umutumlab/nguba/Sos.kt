package com.umutumlab.nguba

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import org.json.JSONArray
import org.json.JSONObject

/**
 * Bouton SOS : un SMS de détresse à des proches choisis. Le module « Nguba SMS » l'envoie,
 * avec la position ; sans lui, l'application de messages s'ouvre avec le texte prêt.
 */
object Sos {
    const val PROCHES_MAX = 5
    private const val MESSAGE_MAX = 200
    private const val COMPTE = 5_000L
    const val MESSAGE = "J'ai besoin d'aide. Appelez-moi, et prévenez les secours si je ne réponds pas."

    private val ctx: Context get() = NgubaApp.instance
    private val h = Handler(Looper.getMainLooper())
    private var lien: ServiceConnection? = null
    /** Heure d'envoi prévue pendant le compte à rebours ; 0 sinon. */
    @Volatile private var depart = 0L
    /** Numéro → résultat, pour l'envoi en cours ou le dernier. */
    private val resultats = linkedMapOf<String, JSONObject>()

    val message get() = Memoire.sos.optString("message").ifEmpty { Langue.dire(MESSAGE) }
    private fun proches() = Memoire.sos.optJSONArray("proches").let { l -> (0 until (l?.length() ?: 0)).map { l!!.getJSONObject(it) } }
    val pret get() = proches().isNotEmpty()

    /** Le module peut envoyer sans que l'utilisateur ouvre une autre application. */
    val direct get() = Distance.installe() && Distance.etat().getBoolean("envoyer")

    fun etat(): JSONObject = synchronized(this) {
        JSONObject().put("message", message).put("position", Memoire.sos.optBoolean("position", true)).put("proches", JSONArray(proches()))
            .put("reste", if (depart == 0L) 0 else (depart - System.currentTimeMillis()).coerceAtLeast(1)).put("envoi", lien != null)
            .put("resultats", JSONArray(resultats.values)).put("max", PROCHES_MAX)
            .put("direct", direct).put("module", Distance.etat())
    }

    fun regler(texte: String, position: Boolean) {
        val m = texte.trim()
        require(m.length <= MESSAGE_MAX) { "Le message est trop long : $MESSAGE_MAX caractères au plus" }
        Memoire.sos = Memoire.sos.put("message", m).put("position", position)
    }

    fun ajouter(nom: String, numero: String) {
        val n = numero.filter { it.isDigit() || it == '+' }
        // Un numéro court peut être surtaxé, et les secours ne lisent pas toujours les SMS.
        require(n.count(Char::isDigit) in 8..15 && n.lastIndexOf('+') <= 0) { "Ce numéro n'est pas complet" }
        val l = proches()
        require(l.none { it.getString("numero") == n }) { "Ce numéro est déjà dans la liste" }
        require(l.size < PROCHES_MAX) { "$PROCHES_MAX proches au plus" }
        Memoire.sos = Memoire.sos.put("proches", JSONArray(l + JSONObject().put("nom", nom.trim().take(40)).put("numero", n)))
    }

    fun retirer(numero: String) {
        Memoire.sos = Memoire.sos.put("proches", JSONArray(proches().filter { it.getString("numero") != numero }))
    }

    private val partir = Runnable { depart = 0; envoyer() }

    /** Commence le compte à rebours. */
    fun lancer() {
        require(pret) { "Choisissez d'abord un proche" }
        check(depart == 0L && lien == null) { "Un message est déjà en cours d'envoi" }
        synchronized(this) { resultats.clear() }
        depart = System.currentTimeMillis() + COMPTE
        h.postDelayed(partir, COMPTE)
    }

    fun annuler() {
        h.removeCallbacks(partir)
        depart = 0
    }

    private fun envoyer() {
        val l = proches()
        synchronized(this) { l.forEach { resultats[it.getString("numero")] = JSONObject().put("nom", it.optString("nom")).put("numero", it.getString("numero")) } }
        val c = object : ServiceConnection {
            override fun onServiceConnected(n: ComponentName, b: IBinder?) {}
            override fun onServiceDisconnected(n: ComponentName) {}
        }
        lien = c
        val i = Intent().setClassName(Distance.MODULE, "${Distance.MODULE}.SosService")
            .putExtra("langue", Langue.active).putExtra("numeros", l.map { it.getString("numero") }.toTypedArray()).putExtra("message", message).putExtra("position", Memoire.sos.optBoolean("position", true))
        // Relié à Nguba, le module garde le droit de chercher la position.
        if (!runCatching { ctx.bindService(i, c, Context.BIND_AUTO_CREATE or Context.BIND_IMPORTANT) }.getOrDefault(false)) {
            l.forEach { resultat(it.getString("numero"), false, "Nguba SMS ne répond pas") }
            finir()
            return
        }
        h.postDelayed(::finir, 90_000)
    }

    /** Annonce du module, une par numéro ; `fin` quand il n'a plus rien à envoyer. */
    fun nouvelle(x: Bundle) {
        x.getString("numero")?.let { resultat(it, x.getBoolean("envoye"), x.getString("detail").orEmpty()) }
        if (x.getBoolean("fin")) h.post(::finir)
    }

    private fun resultat(numero: String, envoye: Boolean, detail: String) {
        val qui = synchronized(this) {
            val r = resultats[numero] ?: return
            // La position précise part dans un second SMS : le premier résultat reste s'il était bon.
            if (r.optBoolean("envoye")) return
            r.put("envoye", envoye).put("detail", detail)
            r.getString("nom").ifEmpty { numero }
        }
        Memoire.journal(if (envoye) "attention" else "danger", if (envoye) "SOS envoyé à $qui" else "SOS non envoyé à $qui", detail)
    }

    private fun finir() {
        lien?.let { runCatching { ctx.unbindService(it) } }
        lien = null
    }

    /** Sans le module : le texte est prêt, l'utilisateur touche « Envoyer ». */
    fun aLaMain(): Intent = Intent(Intent.ACTION_SENDTO, Uri.parse("smsto:" + proches().joinToString(";") { Uri.encode(it.getString("numero")) })).putExtra("sms_body", message)
}
