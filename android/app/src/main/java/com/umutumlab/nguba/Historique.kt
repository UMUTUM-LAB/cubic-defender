package com.umutumlab.nguba

import org.json.JSONArray
import org.json.JSONObject

/** Applications installées, mises à jour et supprimées, trouvées en comparant deux relevés. */
object Historique {
    @Synchronized fun relever() {
        val pm = NgubaApp.instance.packageManager
        val avant = Memoire.applicationsConnues()
        val apres = JSONObject()
        val nouveaux = mutableListOf<JSONObject>()
        fun noter(paquet: String, genre: String, date: Long, etat: JSONArray, origine: String = "") = nouveaux.add(
            JSONObject().put("package", paquet).put("genre", genre).put("date", date)
                .put("label", etat.getString(0)).put("version", etat.getString(1)).put("origine", origine)
        )
        for (p in pm.getInstalledPackages(0)) {
            if (Analyse.systeme(p.applicationInfo)) continue
            val etat = JSONArray().put(Analyse.nom(p)).put(p.versionName ?: "").put(p.lastUpdateTime)
            apres.put(p.packageName, etat)
            val connue = avant?.optJSONArray(p.packageName)
            // Au premier relevé, la date d'installation donnée par Android suffit.
            if (connue == null) noter(p.packageName, "installee", p.firstInstallTime, etat, origine(p.packageName))
            else if (connue.getLong(2) != p.lastUpdateTime) noter(p.packageName, "maj", p.lastUpdateTime, etat)
        }
        for (paquet in avant?.keys().orEmpty()) if (!apres.has(paquet)) noter(paquet, "supprimee", System.currentTimeMillis(), avant!!.getJSONArray(paquet))
        Memoire.noterHistorique(nouveaux.sortedBy { it.getLong("date") })
        if (nouveaux.isNotEmpty() || avant == null) Memoire.retenirConnues(apres)
    }

    private fun Iterator<String>?.orEmpty(): Sequence<String> = this?.asSequence() ?: emptySequence()

    /** Nom de l'application qui a fait l'installation. */
    private fun origine(paquet: String): String {
        val i = Analyse.installateur(paquet).ifEmpty { return "" }
        val pm = NgubaApp.instance.packageManager
        return runCatching { pm.getApplicationLabel(pm.getApplicationInfo(i, 0)).toString() }.getOrDefault(i)
    }
}
