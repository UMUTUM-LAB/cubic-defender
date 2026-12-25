package com.umutumlab.nguba

import android.app.NotificationManager
import android.content.Context
import org.json.JSONObject

/**
 * Bouton « Urgence » : Internet coupé pour toutes les applications, analyse complète,
 * puis les étapes à suivre (dans l'interface). Les appels et les SMS marchent toujours.
 */
object Urgence {
    /** Demande la coupure et lance l'analyse. L'accord d'Android pour le VPN est déjà donné. */
    fun commencer(c: Context) {
        if (Memoire.urgence == 0L) {
            Memoire.etapes = emptySet()
            Memoire.journal("danger", "Urgence : Internet coupé", "Vous avez touché le bouton « Urgence ».")
            Memoire.urgence = System.currentTimeMillis()
        }
        // La surveillance garde la coupure en vie, même après un redémarrage.
        Memoire.garde = true
        GardeService.appliquer(c)
        GardeReseau.appliquer(c)
        rappeler(c)
        Analyse.lancer(true)
    }

    fun finir(c: Context) {
        if (Memoire.urgence == 0L) return
        Memoire.urgence = 0
        Memoire.journal("ok", "Internet rétabli", "Fin de la coupure d'urgence.")
        c.getSystemService(NotificationManager::class.java).cancel(Alertes.URGENCE)
        GardeReseau.appliquer(c)
    }

    /** Une coupure oubliée ressemblerait à une panne : son rappel reste affiché. */
    fun rappeler(c: Context) {
        if (Memoire.urgence != 0L) c.getSystemService(NotificationManager::class.java).notify(Alertes.URGENCE, Alertes.urgence(c))
    }
}

/** Mode « sécurité maximale » : toutes les protections d'un coup, puis retour aux réglages d'avant. */
object Maximale {
    fun activer(c: Context) {
        if (Memoire.maximale.isEmpty()) Memoire.maximale = JSONObject()
            .put("garde", Memoire.garde).put("telechargements", Memoire.telechargements).put("comportements", Memoire.comportements)
            .put("reseau", Memoire.reseau).put("pubs", Memoire.pubs).put("nuit", Memoire.nuit).put("economie", Memoire.economie)
            .put("majAuto", Memoire.majAuto).put("smsAlertes", Memoire.smsAlertes).put("alerteBanque", Memoire.alerteBanque).toString()
        appliquer(JSONObject().put("economie", false))
        Memoire.journal("ok", "Sécurité maximale activée", "Publicités et traqueurs bloqués, applications suspectes privées d'Internet.")
        GardeService.appliquer(c)
    }

    fun arreter(c: Context) {
        val avant = Memoire.maximale.ifEmpty { return }
        appliquer(JSONObject(avant))
        Memoire.maximale = ""
        Memoire.journal("attention", "Sécurité maximale arrêtée", "Vos réglages d'avant sont revenus.")
        GardeService.appliquer(c)
    }

    private fun appliquer(r: JSONObject) {
        fun lu(cle: String) = r.optBoolean(cle, true)
        Memoire.garde = lu("garde")
        Memoire.telechargements = lu("telechargements")
        Memoire.comportements = lu("comportements")
        Memoire.reseau = lu("reseau")
        Memoire.pubs = lu("pubs")
        Memoire.nuit = lu("nuit")
        Memoire.economie = lu("economie")
        Memoire.majAuto = lu("majAuto")
        Memoire.smsAlertes = lu("smsAlertes")
        Memoire.alerteBanque = lu("alerteBanque")
    }
}
