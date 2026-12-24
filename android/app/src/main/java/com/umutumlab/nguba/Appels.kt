package com.umutumlab.nguba

import android.app.role.RoleManager
import android.content.Context
import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import android.telephony.TelephonyManager
import org.json.JSONArray
import org.json.JSONObject

/**
 * Filtrage des appels, à partir d'Android 10. Le téléphone ne demande l'avis de
 * Nguba que pour les numéros absents des contacts ; Nguba ne lit ni les contacts
 * ni le journal d'appels.
 */
class FiltreAppels : CallScreeningService() {
    override fun onScreenCall(d: Call.Details) {
        val entrant = Build.VERSION.SDK_INT < 29 || d.callDirection == Call.Details.DIRECTION_INCOMING
        val numero = d.handle?.schemeSpecificPart.orEmpty()
        // Une erreur ne doit jamais faire perdre un appel.
        val v = if (entrant) runCatching { avis(this, numero) }.getOrNull() else null
        val refuser = v?.getBoolean("block") == true
        respondToCall(d, CallResponse.Builder().setDisallowCall(refuser).setRejectCall(refuser).setSkipNotification(refuser).build())
        if (!refuser) return
        val nom = numero.ifEmpty { "numéro masqué" }
        Memoire.noterRefus(numero, v!!.getString("why"))
        Memoire.journal("info", "Appel refusé : $nom", v.getString("why"))
        Alertes.appelRefuse(this, nom, v.getString("why"))
    }

    companion object {
        fun avis(c: Context, numero: String): JSONObject {
            val pays = c.getSystemService(TelephonyManager::class.java).run { simCountryIso.ifEmpty { networkCountryIso } }
            return Noyau.objet(Noyau.appel(JSONObject().put("number", numero).put("country", pays.orEmpty()).put("rules", Memoire.appels).toString()))
        }

        private fun roles(c: Context) = if (Build.VERSION.SDK_INT >= 29) c.getSystemService(RoleManager::class.java) else null

        fun etat(c: Context): JSONObject {
            val r = roles(c)
            val possible = Build.VERSION.SDK_INT >= 29 && r?.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING) == true
            return JSONObject().put("possible", possible).put("actif", possible && Build.VERSION.SDK_INT >= 29 && r!!.isRoleHeld(RoleManager.ROLE_CALL_SCREENING))
                .put("regles", regles()).put("refuses", Memoire.appelsRefuses())
        }

        fun demande(c: Context) = if (Build.VERSION.SDK_INT >= 29) roles(c)!!.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING) else null

        private val LISTES = listOf("blocked", "prefixes", "allowed")

        private fun regles(): JSONObject = Memoire.appels.also { r ->
            LISTES.forEach { if (!r.has(it)) r.put(it, JSONArray()) }
            listOf("unknown", "hidden", "foreign").forEach { if (!r.has(it)) r.put(it, false) }
        }

        @Synchronized fun regler(cle: String, oui: Boolean) {
            require(cle in listOf("unknown", "hidden", "foreign"))
            Memoire.appels = regles().put(cle, oui)
        }

        /** Ajoute ou retire un numéro ; un numéro n'est jamais dans les deux listes à la fois. */
        @Synchronized fun lister(liste: String, numero: String, ajouter: Boolean) {
            require(liste in LISTES)
            val n = numero.trim()
            require(n.count { it.isDigit() } >= (if (liste == "prefixes") 1 else 3) && n.all { it.isDigit() || it in "+ .-()" }) { "Ce numéro n'est pas valable" }
            val r = regles()
            fun changer(l: String, plus: Boolean) {
                val t = r.getJSONArray(l).let { a -> (0 until a.length()).map(a::getString) }.filter { it != n }
                r.put(l, JSONArray(if (plus) t + n else t))
            }
            changer(liste, ajouter)
            if (ajouter && liste == "allowed") changer("blocked", false)
            if (ajouter && liste == "blocked") changer("allowed", false)
            Memoire.appels = r
        }
    }
}
