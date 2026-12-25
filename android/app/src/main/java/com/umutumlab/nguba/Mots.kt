package com.umutumlab.nguba

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.security.MessageDigest

/** Mots de passe, chiffrés par le noyau. Ils se referment une minute après le dernier écran de Nguba, ou quand le téléphone s'éteint. */
object Mots {
    private const val FERMETURE = 60_000L
    /** Le choix d'une sauvegarde se fait dans une autre application : on laisse le temps. */
    private const val FERMETURE_CHOIX = 300_000L
    private const val PRESSE_PAPIERS = 45_000L

    private val ctx: Context get() = NgubaApp.instance
    val fichier get() = File(ctx.filesDir, "mots/mots.nguba-mots")
    val existe get() = Noyau.lire(Noyau.motsExiste(fichier.path)) == true

    @Volatile var ouvert = false
        private set
    private val horloge = Handler(Looper.getMainLooper())
    private var ecrans = 0

    fun etat(): JSONObject = JSONObject().put("ouvert", ouvert).put("existe", existe).put("empreinte", Empreinte.etat())
        .put("remplissage", Remplissage.etat(ctx)).put("sauvegarde", Memoire.derniereSauvegarde)
        .put("comptes", if (ouvert) Noyau.liste(Noyau.motsListe()) else JSONArray())

    @Synchronized fun ouvrir(motDePasse: String, creer: Boolean) {
        try {
            Noyau.lire(Noyau.motsOuvrir(fichier.path, motDePasse, creer))
        } catch (e: IOException) {
            // Ralentit celui qui essaie des mots de passe à la main.
            if (!creer) Thread.sleep(1500)
            throw e
        }
        ouvert = true
        if (creer) Memoire.journal("ok", "Gestionnaire de mots de passe créé")
    }

    @Synchronized fun ouvrirCle(cle: String) {
        Noyau.lire(Noyau.motsOuvrirCle(fichier.path, cle))
        ouvert = true
    }

    @Synchronized fun fermer() {
        if (ouvert) Noyau.lire(Noyau.motsFermer())
        ouvert = false
        Remplissage.attente = null
    }

    /** Un écran de Nguba s'affiche ou disparaît (fil d'affichage). */
    fun ecran(visible: Boolean, choix: Boolean = false) {
        ecrans += if (visible) 1 else -1
        horloge.removeCallbacks(fermeture)
        if (ecrans <= 0) horloge.postDelayed(fermeture, if (choix) FERMETURE_CHOIX else FERMETURE)
    }

    private val fermeture = Runnable { Thread(::fermer).start() }

    private fun maintenant() = System.currentTimeMillis() / 1000

    fun ecrire(compte: JSONObject): String = Noyau.lire(Noyau.motsEcrire(compte.toString(), maintenant())) as String

    fun lire(id: String): JSONObject = Noyau.objet(Noyau.motsLire(id))

    fun lier(id: String, paquet: String) {
        Noyau.lire(Noyau.motsLier(id, application(paquet).toString(), maintenant()))
    }

    fun supprimer(id: String) {
        Noyau.lire(Noyau.motsSupprimer(id, maintenant()))
    }

    fun application(paquet: String): JSONObject = JSONObject().put("package", paquet).put("cert", signature(paquet)).put("label", nomDe(paquet))

    fun nomDe(paquet: String): String = runCatching { ctx.packageManager.run { getApplicationLabel(getApplicationInfo(paquet, 0)).toString() } }.getOrDefault(paquet)

    /** Empreinte de la signature d'une application installée ; vide si elle est inconnue. */
    fun signature(paquet: String): String = runCatching {
        val pm = ctx.packageManager
        val l = if (Build.VERSION.SDK_INT >= 28) pm.getPackageInfo(paquet, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo?.apkContentsSigners
        else @Suppress("DEPRECATION", "PackageManagerGetSignatures") pm.getPackageInfo(paquet, PackageManager.GET_SIGNATURES).signatures
        l.orEmpty().map { s -> MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) } }.sorted().joinToString("+")
    }.getOrDefault("")

    /** Copie l'identifiant ou le mot de passe ; ce dernier est effacé du presse-papiers après 45 secondes. */
    fun copier(id: String, quoi: String): String {
        val texte = lire(id).getString(if (quoi == "user") "user" else "password")
        val presse = ctx.getSystemService(ClipboardManager::class.java)
        val c = ClipData.newPlainText("Nguba", texte)
        if (quoi != "user") {
            // Android 13 et plus : la valeur n'est pas montrée dans l'aperçu.
            if (Build.VERSION.SDK_INT >= 33) c.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
            horloge.removeCallbacks(effacer)
            horloge.postDelayed(effacer, PRESSE_PAPIERS)
        } else horloge.removeCallbacks(effacer)
        presse.setPrimaryClip(c)
        return if (quoi == "user") "Identifiant copié" else "Mot de passe copié, effacé dans 45 secondes"
    }

    private val effacer = Runnable {
        val p = ctx.getSystemService(ClipboardManager::class.java)
        runCatching { if (Build.VERSION.SDK_INT >= 28) p.clearPrimaryClip() else p.setPrimaryClip(ClipData.newPlainText("", "")) }
    }
}
