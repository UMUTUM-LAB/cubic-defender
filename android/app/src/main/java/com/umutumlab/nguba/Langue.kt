package com.umutumlab.nguba

import org.json.JSONObject
import java.util.Locale

/**
 * Français ou anglais. Les textes sont écrits en français partout, noyau compris, et traduits
 * au moment d'être affichés, avec assets/ui/en.js (fait par tools/mobile/langues). Même méthode
 * que `dire` dans app.js : une phrase sans traduction reste en français.
 */
object Langue {
    /** « auto » suit le téléphone. */
    val active: String get() = when (val l = Memoire.langue) { "fr", "en" -> l; else -> if (Locale.getDefault().language == "fr") "fr" else "en" }
    val locale: Locale get() = if (active == "fr") Locale.FRENCH else Locale.ENGLISH

    private class Modele(val repere: String, val forme: Regex, val sens: String)

    private val textes: JSONObject by lazy {
        JSONObject(NgubaApp.instance.assets.open("ui/en.js").bufferedReader().use { it.readText() }.substringAfter('=').substringBeforeLast(';'))
    }
    private val nets by lazy { modeles("modeles") }
    /** Modèles avec trop peu de mots fixes pour passer avant le découpage en phrases. */
    private val vagues by lazy { modeles("faibles") }

    private fun modeles(cle: String): List<Modele> {
        val l = textes.getJSONArray(cle)
        return (0 until l.length()).map(l::getJSONArray).map { m ->
            val fixes = m.getString(0).split(TROU)
            Modele(fixes.maxByOrNull { it.length }!!, Regex(fixes.joinToString("(.*?)", "^", "$") { Regex.escape(it) }, RegexOption.DOT_MATCHES_ALL), m.getString(1))
        }
    }
    private val TROU = Regex("\\{\\d+\\}")
    private val COMPTE = Regex("^([\\d\\s\u00a0\u202f]+) (.+)$")
    private val vus = object : LinkedHashMap<String, String>(64, .75f, true) {
        override fun removeEldestEntry(e: MutableMap.MutableEntry<String, String>) = size > 400
    }

    fun dire(t: String): String {
        if (active == "fr" || t.isEmpty()) return t
        return synchronized(vus) { vus.getOrPut(t) { runCatching { t.trim().let { t.replace(it, traduire(it, 0)) } }.getOrDefault(t) } }
    }

    private fun traduire(t: String, niveau: Int): String {
        val exact = textes.getJSONObject("textes").optString(t)
        if (exact.isNotEmpty() || niveau > 4 || t.none(Char::isLetter)) return exact.ifEmpty { t }
        for (c in listOf("\n", " · ")) if (c in t) return couper(t, c, niveau)
        suivre(nets, t, niveau)?.let { return it }
        COMPTE.find(t)?.let { r -> return "${r.groupValues[1]} ${traduire(r.groupValues[2], niveau + 1)}" }
        for (c in listOf(". ", " ; ")) if (c in t) return couper(t, c, niveau)
        return suivre(vagues, t, niveau) ?: if (t.length > 1 && t.endsWith('.') && !t.endsWith("..")) traduire(t.dropLast(1), niveau + 1) + "." else if (", " in t) couper(t, ", ", niveau) else t
    }

    private fun suivre(l: List<Modele>, t: String, niveau: Int): String? {
        for (m in l) {
            if (m.repere !in t) continue
            val r = m.forme.find(t) ?: continue
            return TROU.replace(m.sens) { traduire(r.groupValues[it.value.trim('{', '}').toInt()], niveau + 1) }
        }
        return null
    }

    /** Plusieurs phrases ou plusieurs éléments réunis. */
    private fun couper(t: String, coupe: String, niveau: Int): String {
        val m = t.split(coupe)
        return m.mapIndexed { i, x -> if (coupe == ". " && i < m.lastIndex) traduire("$x.", niveau + 1).removeSuffix(".") else traduire(x, niveau + 1) }.joinToString(coupe)
    }
}
