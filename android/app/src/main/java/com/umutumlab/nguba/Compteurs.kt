package com.umutumlab.nguba

import org.json.JSONArray
import org.json.JSONObject
import java.time.LocalDate

/** Chiffres de la protection réseau, jour par jour. Appelé sous le verrou de [Reseau]. */
object Compteurs {
    private const val JOURS = 30
    /** Applications gardées par jour : les moins actives sont regroupées. */
    private const val APPLICATIONS = 60

    private class Jour(var contacts: Int = 0, val motifs: MutableMap<String, Int> = mutableMapOf(), val applications: MutableMap<String, IntArray> = mutableMapOf())

    private val jours: MutableMap<String, Jour> by lazy(::charger)

    private fun charger(): MutableMap<String, Jour> {
        val m = sortedMapOf<String, Jour>()
        val j = Memoire.joursReseau()
        for (d in j.keys()) runCatching {
            val o = j.getJSONObject(d)
            val x = Jour(o.getInt("contacts"))
            o.getJSONObject("motifs").let { l -> l.keys().forEach { x.motifs[it] = l.getInt(it) } }
            o.getJSONObject("applications").let { l -> l.keys().forEach { p -> l.getJSONArray(p).let { x.applications[p] = intArrayOf(it.getInt(0), it.getInt(1)) } } }
            m[d] = x
        }
        return m
    }

    /** [motif] : `espion`, `maliciel`, `arnaque`, `suivi`, `publicite`, `coupure`, ou vide si la connexion est passée. */
    fun noter(paquet: String, motif: String) {
        val j = jours.getOrPut(LocalDate.now().toString(), ::Jour)
        j.contacts++
        val a = j.applications.getOrPut(paquet) { IntArray(2) }
        a[0]++
        if (motif.isEmpty()) return
        a[1]++
        j.motifs.merge(motif, 1, Int::plus)
    }

    fun enregistrer() {
        val limite = LocalDate.now().minusDays(JOURS - 1L).toString()
        jours.keys.removeAll { it < limite }
        val r = JSONObject()
        for ((d, j) in jours) {
            if (j.applications.size > APPLICATIONS) j.applications.entries.filter { it.value[1] == 0 }.sortedBy { it.value[0] }.take(j.applications.size - APPLICATIONS).forEach { j.applications.remove(it.key) }
            r.put(d, JSONObject().put("contacts", j.contacts).put("motifs", JSONObject(j.motifs as Map<*, *>))
                .put("applications", JSONObject().apply { j.applications.forEach { (p, n) -> put(p, JSONArray(n.toList())) } }))
        }
        Memoire.retenirJours(r)
    }

    fun effacer() {
        jours.clear()
        Memoire.retenirJours(JSONObject())
    }

    /** Pour l'écran « Réseau », du plus ancien au plus récent ; [nom] donne le nom d'une application. */
    fun jours(nom: (String) -> String): JSONArray {
        val noms = mutableMapOf<String, String>()
        return synchronized(Reseau) {
            JSONArray(jours.map { (d, j) ->
                JSONObject().put("jour", d).put("contacts", j.contacts).put("motifs", JSONObject(j.motifs as Map<*, *>))
                    .put("applications", JSONArray(j.applications.map { (p, n) -> JSONObject().put("package", p).put("label", noms.getOrPut(p) { nom(p) }).put("contacts", n[0]).put("bloques", n[1]) }))
            })
        }
    }
}
