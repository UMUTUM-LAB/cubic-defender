package com.umutumlab.nguba

import android.content.Context
import android.util.AtomicFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** Réglages, derniers résultats et journal, dans le dossier privé de l'application. */
object Memoire {
    private const val JOURNAL_MAX = 300
    private val ctx: Context get() = NgubaApp.instance
    private val prefs get() = ctx.getSharedPreferences("reglages", Context.MODE_PRIVATE)

    var garde: Boolean
        get() = prefs.getBoolean("garde", true)
        set(v) = prefs.edit().putBoolean("garde", v).apply()
    var telechargements: Boolean
        get() = prefs.getBoolean("telechargements", true)
        set(v) = prefs.edit().putBoolean("telechargements", v).apply()
    var comportements: Boolean
        get() = prefs.getBoolean("comportements", true)
        set(v) = prefs.edit().putBoolean("comportements", v).apply()
    /** Protection réseau (VPN local) : demande un accord d'Android, donc jamais activée d'office. */
    var reseau: Boolean
        get() = prefs.getBoolean("reseau", false)
        set(v) = prefs.edit().putBoolean("reseau", v).apply()
    /** Bloquer aussi les serveurs de publicité et de suivi. Demande la protection réseau. */
    var pubs: Boolean
        get() = prefs.getBoolean("pubs", false)
        set(v) = prefs.edit().putBoolean("pubs", v).apply()
    /** Début de la coupure d'urgence ; 0 : Internet marche normalement. */
    var urgence: Long
        get() = prefs.getLong("urgence", 0)
        set(v) = prefs.edit().putLong("urgence", v).apply()
    /** Étapes du guide d'urgence déjà faites. */
    var etapes: Set<String>
        get() = prefs.getStringSet("etapes", emptySet())!!
        set(v) = prefs.edit().putStringSet("etapes", v.toSet()).apply()
    /** Réglages d'avant la sécurité maximale, à rendre ensuite ; vide : mode éteint. */
    var maximale: String
        get() = prefs.getString("maximale", "")!!
        set(v) = prefs.edit().putString("maximale", v).apply()
    /** Prévenir quand une banque s'ouvre alors qu'une application douteuse peut la recouvrir. */
    var alerteBanque: Boolean
        get() = prefs.getBoolean("alerteBanque", true)
        set(v) = prefs.edit().putBoolean("alerteBanque", v).apply()
    /** Message de détresse : { message, position, proches: [{nom, numero}] } (voir [Sos]). */
    var sos: JSONObject
        get() = runCatching { JSONObject(prefs.getString("sos", "")!!) }.getOrDefault(JSONObject())
        set(v) = prefs.edit().putString("sos", v.toString()).apply()
    var majAuto: Boolean
        get() = prefs.getBoolean("majAuto", true)
        set(v) = prefs.edit().putBoolean("majAuto", v).apply()
    /** Analyse complète la nuit, téléphone en charge. */
    var nuit: Boolean
        get() = prefs.getBoolean("nuit", true)
        set(v) = prefs.edit().putBoolean("nuit", v).apply()
    /** Moins de relevés quand la batterie est faible. */
    var economie: Boolean
        get() = prefs.getBoolean("economie", true)
        set(v) = prefs.edit().putBoolean("economie", v).apply()
    /** Avis de nouvelle version de Nguba, vide s'il n'y en a pas. */
    var nouvelleVersion: String
        get() = prefs.getString("nouvelleVersion", "")!!
        set(v) = prefs.edit().putString("nouvelleVersion", v).apply()
    /** Photo par la caméra avant pendant la sirène. */
    var photoVoleur: Boolean
        get() = prefs.getBoolean("photoVoleur", false)
        set(v) = prefs.edit().putBoolean("photoVoleur", v).apply()
    var smsAlertes: Boolean
        get() = prefs.getBoolean("smsAlertes", true)
        set(v) = prefs.edit().putBoolean("smsAlertes", v).apply()
    /** Mot secret des ordres par SMS ; vide : aucun ordre n'est accepté. */
    var secret: String
        get() = prefs.getString("secret", "")!!
        set(v) = prefs.edit().putString("secret", v).apply()
    var theme: String
        get() = prefs.getString("theme", "cobalt")!!
        set(v) = prefs.edit().putString("theme", v).apply()
    /** Visite guidée déjà vue, ou passée. */
    var visite: Boolean
        get() = prefs.getBoolean("visite", false)
        set(v) = prefs.edit().putBoolean("visite", v).apply()
    /** « auto » (comme le téléphone), « fr » ou « en » : voir [Langue]. */
    var langue: String
        get() = prefs.getString("langue", "auto")!!
        set(v) = prefs.edit().putString("langue", v).apply()
    /** Taille du texte choisie dans Nguba, en pourcentage de celle du téléphone. */
    var taille: Int
        get() = prefs.getInt("taille", 100)
        set(v) = prefs.edit().putInt("taille", v.coerceIn(100, 160)).apply()
    /** Accueil réduit à l'essentiel, avec de gros boutons. */
    var simple: Boolean
        get() = prefs.getBoolean("simple", false)
        set(v) = prefs.edit().putBoolean("simple", v).apply()
    /** Lignes de l'accueil : { ordre: [id], caches: [id] }. */
    var accueil: JSONObject
        get() = runCatching { JSONObject(prefs.getString("accueil", "")!!) }.getOrDefault(JSONObject())
        set(v) = prefs.edit().putString("accueil", v.toString()).apply()
    /** Dernière archive des coffres et des mots de passe. */
    var derniereSauvegarde: Long
        get() = prefs.getLong("derniereSauvegarde", 0)
        set(v) = prefs.edit().putLong("derniereSauvegarde", v).apply()
    var derniereMaj: Long
        get() = prefs.getLong("derniereMaj", 0)
        set(v) = prefs.edit().putLong("derniereMaj", v).apply()
    var derniereAnalyse: String
        get() = prefs.getString("derniereAnalyse", "")!!
        set(v) = prefs.edit().putString("derniereAnalyse", v).apply()

    /** Applications que l'utilisateur a jugées sûres. */
    val confiance: Set<String> get() = prefs.getStringSet("confiance", emptySet())!!

    fun faireConfiance(paquet: String, oui: Boolean) = ranger("confiance", paquet, oui)

    /** Serveurs bloqués que l'utilisateur a choisi de rouvrir. */
    val sitesAutorises: Set<String> get() = prefs.getStringSet("sites", emptySet())!!

    fun autoriserSite(nom: String, oui: Boolean) = ranger("sites", nom, oui)

    /** Applications laissées hors de la protection réseau, et applications privées d'Internet. */
    val appsLibres: Set<String> get() = prefs.getStringSet("appsLibres", emptySet())!!
    val appsCoupees: Set<String> get() = prefs.getStringSet("appsCoupees", emptySet())!!

    /** [acces] : `libre`, `coupe` ou `protege`. */
    @Synchronized fun reglerAcces(paquet: String, acces: String) {
        ranger("appsLibres", paquet, acces == "libre")
        ranger("appsCoupees", paquet, acces == "coupe")
    }

    private fun ranger(cle: String, valeur: String, oui: Boolean) {
        // Copie : l'ensemble rendu par Android ne doit pas être modifié.
        val s = prefs.getStringSet(cle, emptySet())!!.toMutableSet()
        if (oui) s.add(valeur) else s.remove(valeur)
        prefs.edit().putStringSet(cle, s).apply()
    }

    /** Vrai si [sujet] n'a pas été signalé depuis [repos] ms, même après un redémarrage. */
    fun nouvelleAlerte(sujet: String, repos: Long): Boolean {
        val maintenant = System.currentTimeMillis()
        if (maintenant - prefs.getLong("alerte-$sujet", 0) in 0 until repos) return false
        prefs.edit().putLong("alerte-$sujet", maintenant).apply()
        return true
    }

    fun signature(nom: String) = prefs.getString("sig-$nom", "")!!
    fun retenirSignature(nom: String, sig: String) = prefs.edit().putString("sig-$nom", sig).apply()

    private fun lire(nom: String): String? = try {
        String(AtomicFile(File(ctx.filesDir, nom)).readFully())
    } catch (e: Exception) {
        null
    }

    private fun ecrire(nom: String, texte: String) {
        val f = AtomicFile(File(ctx.filesDir, nom))
        val s = f.startWrite()
        try {
            s.write(texte.toByteArray())
            f.finishWrite(s)
        } catch (e: Exception) {
            f.failWrite(s)
            throw e
        }
    }

    /** Rapports par application : { paquet: {cle, date, rapport} }. */
    private val applications: JSONObject by lazy { lire("applications.json")?.let { runCatching { JSONObject(it) }.getOrNull() } ?: JSONObject() }

    @Synchronized fun rapport(paquet: String): JSONObject? = applications.optJSONObject(paquet)

    @Synchronized fun noterRapport(paquet: String, cle: String, rapport: JSONObject) {
        applications.put(paquet, JSONObject().put("cle", cle).put("date", System.currentTimeMillis()).put("rapport", rapport))
    }

    @Synchronized fun oublier(paquet: String) {
        applications.remove(paquet)
    }

    @Synchronized fun garderSeulement(presents: Set<String>) {
        applications.keys().asSequence().toList().filter { it !in presents }.forEach { applications.remove(it) }
    }

    @Synchronized fun enregistrerRapports() = ecrire("applications.json", applications.toString())

    @Synchronized fun rapports(): List<JSONObject> =
        applications.keys().asSequence().map { JSONObject(applications.getJSONObject(it).getJSONObject("rapport").toString()) }.toList()

    /** Fichiers signalés par la dernière analyse. */
    private val fichiers: JSONArray by lazy { lire("fichiers.json")?.let { runCatching { JSONArray(it) }.getOrNull() } ?: JSONArray() }

    @Synchronized fun fichiersSignales(): JSONArray {
        // Un fichier supprimé ou mis en quarantaine entre-temps n'est plus à signaler.
        for (i in fichiers.length() - 1 downTo 0) {
            if (!File(fichiers.getJSONObject(i).getString("path")).exists()) fichiers.remove(i)
        }
        return JSONArray(fichiers.toString())
    }

    @Synchronized fun noterFichiers(nouveaux: JSONArray, remplacer: Boolean) {
        if (remplacer) while (fichiers.length() > 0) fichiers.remove(0)
        for (i in 0 until nouveaux.length()) {
            val n = nouveaux.getJSONObject(i)
            for (j in fichiers.length() - 1 downTo 0) {
                if (fichiers.getJSONObject(j).getString("path") == n.getString("path")) fichiers.remove(j)
            }
            fichiers.put(n)
        }
        ecrire("fichiers.json", fichiers.toString())
    }

    /** Comportements relevés, du plus ancien au plus récent. */
    private val comportementsReleves: JSONArray by lazy { lire("comportements.json")?.let { runCatching { JSONArray(it) }.getOrNull() } ?: JSONArray() }

    @Synchronized fun comportementsReleves() = JSONArray(comportementsReleves.toString())

    /** Ajoute un comportement ; le même, répété à la suite, est compté au lieu d'être recopié. */
    @Synchronized fun noterComportement(v: JSONObject) {
        val dernier = comportementsReleves.optJSONObject(comportementsReleves.length() - 1)
        if (dernier != null && dernier.getString("title") == v.getString("title") && v.getLong("date") - dernier.getLong("date") < 600_000) {
            dernier.put("fois", dernier.optInt("fois", 1) + 1).put("date", v.getLong("date"))
        } else {
            comportementsReleves.put(v)
        }
        while (comportementsReleves.length() > JOURNAL_MAX) comportementsReleves.remove(0)
        ecrire("comportements.json", comportementsReleves.toString())
    }

    /** Fin d'une utilisation : sa durée est ajoutée à la dernière ligne correspondante. */
    @Synchronized fun noterDuree(titre: String, ms: Long) {
        for (i in comportementsReleves.length() - 1 downTo 0) {
            val c = comportementsReleves.getJSONObject(i)
            if (c.getString("title") != titre) continue
            c.put("duree", c.optLong("duree") + ms)
            ecrire("comportements.json", comportementsReleves.toString())
            return
        }
    }

    /** Droits de chaque application au dernier relevé ; `null` la première fois. */
    fun droitsConnus(): JSONObject? = lire("droits.json")?.let { runCatching { JSONObject(it) }.getOrNull() }
    fun retenirDroits(d: JSONObject) = ecrire("droits.json", d.toString())

    /** Serveurs contactés par application (voir [Reseau]). */
    fun reseauConnu(): JSONObject? = lire("reseau.json")?.let { runCatching { JSONObject(it) }.getOrNull() }
    fun retenirReseau(r: JSONObject) = ecrire("reseau.json", r.toString())

    /** Contacts et blocages de chaque jour (voir [Compteurs]). */
    fun joursReseau(): JSONObject = lire("jours.json")?.let { runCatching { JSONObject(it) }.getOrNull() } ?: JSONObject()
    fun retenirJours(j: JSONObject) = ecrire("jours.json", j.toString())

    /** Règles du filtrage des appels (voir calls.rs), puis derniers appels refusés. */
    @get:Synchronized @set:Synchronized var appels: JSONObject
        get() = lire("appels.json")?.let { runCatching { JSONObject(it) }.getOrNull() } ?: JSONObject()
        set(v) = ecrire("appels.json", v.toString())

    @Synchronized fun appelsRefuses(): JSONArray = lire("appels-refuses.json")?.let { runCatching { JSONArray(it) }.getOrNull() } ?: JSONArray()

    @Synchronized fun noterRefus(numero: String, raison: String) {
        val l = appelsRefuses().put(JSONObject().put("date", System.currentTimeMillis()).put("numero", numero).put("raison", raison))
        while (l.length() > 50) l.remove(0)
        ecrire("appels-refuses.json", l.toString())
    }

    /** Applications présentes au dernier relevé (voir [Historique]) ; `null` la première fois. */
    fun applicationsConnues(): JSONObject? = lire("connues.json")?.let { runCatching { JSONObject(it) }.getOrNull() }
    fun retenirConnues(c: JSONObject) = ecrire("connues.json", c.toString())

    @Synchronized fun historique(): JSONArray = lire("historique.json")?.let { runCatching { JSONArray(it) }.getOrNull() } ?: JSONArray()

    @Synchronized fun noterHistorique(nouveaux: List<JSONObject>) {
        if (nouveaux.isEmpty()) return
        val l = historique()
        nouveaux.forEach(l::put)
        while (l.length() > 500) l.remove(0)
        ecrire("historique.json", l.toString())
    }

    /** Note du téléphone : la dernière de chaque jour, sur trois mois. */
    @Synchronized fun noterNote(score: Int): JSONArray {
        val l = lire("notes.json")?.let { runCatching { JSONArray(it) }.getOrNull() } ?: JSONArray()
        val jour = java.time.LocalDate.now().toString()
        val dernier = l.optJSONObject(l.length() - 1)
        if (dernier?.getString("jour") == jour) {
            if (dernier.getInt("score") == score) return l
            dernier.put("score", score)
        } else l.put(JSONObject().put("jour", jour).put("score", score))
        while (l.length() > 92) l.remove(0)
        ecrire("notes.json", l.toString())
        return l
    }

    private val lignes: JSONArray by lazy { lire("journal.json")?.let { runCatching { JSONArray(it) }.getOrNull() } ?: JSONArray() }

    /** `gravite` : info, ok, attention ou danger. */
    @Synchronized fun journal(gravite: String, titre: String, detail: String = "") {
        lignes.put(JSONObject().put("date", System.currentTimeMillis()).put("gravite", gravite).put("titre", titre).put("detail", detail))
        while (lignes.length() > JOURNAL_MAX) lignes.remove(0)
        ecrire("journal.json", lignes.toString())
        // Tout ce qui change l'état affiché passe par le journal.
        Widget.actualiser(ctx)
    }

    @Synchronized fun lignesJournal() = JSONArray(lignes.toString())
}
