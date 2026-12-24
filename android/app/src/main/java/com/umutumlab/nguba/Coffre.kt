package com.umutumlab.nguba

import android.app.Activity
import android.app.Dialog
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.pdf.PdfRenderer
import android.media.ExifInterface
import android.net.Uri
import android.os.Environment
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException

/**
 * Coffre : photos et documents chiffrés par le noyau. Les copies en clair ne vivent
 * que le temps d'une opération, dans le cache privé de l'application.
 */
object Coffre {
    private const val FERMETURE = 60_000L
    /** Le choix de fichiers se fait dans une autre application : on laisse le temps. */
    private const val FERMETURE_CHOIX = 300_000L

    private val ctx: Context get() = NgubaApp.instance
    private val dossier get() = File(ctx.filesDir, "coffre")
    private val sauvegarde get() = File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS), "Nguba-coffre")
    private val clair get() = File(ctx.cacheDir, "coffre").apply { mkdirs() }

    @Volatile var ouvert = false
        private set
    /** Originaux ajoutés au coffre, à supprimer si l'utilisateur le demande. */
    private var originaux = listOf<Uri>()
    private val horloge = Handler(Looper.getMainLooper())

    fun etat(): JSONObject = JSONObject().put("ouvert", ouvert).put("existe", Noyau.lire(Noyau.coffreExiste(dossier.path)))
        .put("sauvegarde", Analyse.accesFichiers() && Noyau.lire(Noyau.coffreExiste(sauvegarde.path)) == true)
        .put("elements", if (ouvert) Noyau.liste(Noyau.coffreListe()) else JSONArray())
        .put("originaux", originaux.size)

    @Synchronized fun ouvrir(motDePasse: String, creer: Boolean) {
        vider()
        try {
            Noyau.lire(Noyau.coffreOuvrir(dossier.path, motDePasse, creer))
        } catch (e: IOException) {
            // Ralentit celui qui essaie des mots de passe à la main.
            if (!creer) Thread.sleep(1500)
            throw e
        }
        ouvert = true
        Memoire.journal("info", if (creer) "Coffre créé" else "Coffre ouvert")
    }

    @Synchronized fun fermer() {
        if (ouvert) Noyau.lire(Noyau.coffreFermer())
        ouvert = false
        originaux = emptyList()
        vider()
    }

    /** Restes en clair d'une opération interrompue. */
    fun vider() {
        clair.listFiles()?.forEach { it.delete() }
    }

    /** L'écran de Nguba n'est plus visible : le coffre se referme bientôt. */
    fun quitter(choix: Boolean) {
        if (ouvert) horloge.postDelayed({ Thread(::fermer).start() }, if (choix) FERMETURE_CHOIX else FERMETURE)
    }

    fun revenir() = horloge.removeCallbacksAndMessages(null)

    /** Chiffre les fichiers choisis ; chacun est relu en entier par le noyau avant d'être compté. */
    @Synchronized fun ajouter(uris: List<Uri>, avancer: (Int) -> Unit): String {
        if (!ouvert) throw IOException("Le coffre est fermé")
        val cr = ctx.contentResolver
        val faits = mutableListOf<Uri>()
        var echec: String? = null
        for ((i, u) in uris.withIndex()) {
            avancer(i)
            val copie = File.createTempFile("ajout", null, clair)
            try {
                if (u.scheme != "content") throw IOException("fichier refusé")
                val nom = cr.query(u, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { if (it.moveToFirst()) it.getString(0) else null } ?: "document"
                (cr.openInputStream(u) ?: throw IOException("fichier illisible")).use { e -> copie.outputStream().use { e.copyTo(it) } }
                Noyau.objet(Noyau.coffreAjouter(copie.path, nom, cr.getType(u) ?: "", System.currentTimeMillis() / 1000))
                faits.add(u)
            } catch (e: Exception) {
                echec = e.message ?: "fichier illisible"
            } finally {
                copie.delete()
            }
        }
        originaux = faits.filter(::supprimable)
        if (faits.isNotEmpty()) Memoire.journal("ok", "${faits.size} ajouté(s) au coffre")
        return if (echec == null) "${faits.size} ajouté(s) au coffre" else "${faits.size} sur ${uris.size} ajouté(s) : $echec"
    }

    private fun supprimable(u: Uri) = runCatching {
        ctx.contentResolver.query(u, arrayOf(DocumentsContract.Document.COLUMN_FLAGS), null, null, null)
            ?.use { it.moveToFirst() && it.getInt(0) and DocumentsContract.Document.FLAG_SUPPORTS_DELETE != 0 } == true
    }.getOrDefault(false)

    @Synchronized fun supprimerOriginaux(): String {
        val n = originaux.count { runCatching { DocumentsContract.deleteDocument(ctx.contentResolver, it) }.getOrDefault(false) }
        val total = originaux.size
        originaux = emptyList()
        Memoire.journal("info", "$n original(aux) supprimé(s) après leur mise au coffre")
        return if (n == total) "Originaux supprimés" else "$n sur $total supprimé(s) : supprimez les autres à la main"
    }

    @Synchronized fun garderOriginaux() { originaux = emptyList() }

    /** Copie en clair dans Téléchargements ; l'élément reste dans le coffre. */
    @Synchronized fun sortir(id: String, nom: String): String {
        if (!Analyse.accesFichiers()) throw IOException("Autorisez d'abord l'accès aux fichiers dans Réglages")
        val propre = nom.replace(Regex("[\\\\/:*?\"<>|\\p{Cntrl}]"), "_").trimStart('.').ifEmpty { "document" }
        val base = propre.substringBeforeLast('.')
        val fin = propre.substringAfterLast('.', "").let { if (it.isEmpty()) "" else ".$it" }
        val d = Analyse.dossierTelechargements().apply { mkdirs() }
        val cible = generateSequence(0) { it + 1 }.map { File(d, if (it == 0) propre else "$base ($it)$fin") }.first { !it.exists() }
        Noyau.lire(Noyau.coffreExtraire(id, cible.path))
        return "Copie dans Téléchargements : ${cible.name}"
    }

    @Synchronized fun supprimer(id: String) {
        Noyau.lire(Noyau.coffreSupprimer(id))
        Memoire.journal("info", "Élément supprimé du coffre")
    }

    /** Copie les fichiers chiffrés dans Documents : ils survivent à une désinstallation et restent illisibles sans le mot de passe. */
    @Synchronized fun sauvegarder(): String {
        if (!Analyse.accesFichiers()) throw IOException("Autorisez d'abord l'accès aux fichiers dans Réglages")
        if (Noyau.lire(Noyau.coffreExiste(sauvegarde.path)) == true && !memeCoffre()) throw IOException("Documents/Nguba-coffre contient déjà un autre coffre : déplacez-le d'abord")
        val n = copier(dossier, sauvegarde)
        Memoire.journal("ok", "Coffre sauvegardé", "Documents/Nguba-coffre")
        return if (n == 0) "La sauvegarde était déjà à jour" else "Sauvegarde faite dans Documents/Nguba-coffre"
    }

    private fun memeCoffre() = runCatching { File(dossier, CLE).readBytes().contentEquals(File(sauvegarde, CLE).readBytes()) }.getOrDefault(false)

    @Synchronized fun reprendre() {
        if (Noyau.lire(Noyau.coffreExiste(dossier.path)) == true) throw IOException("Un coffre existe déjà")
        copier(sauvegarde, dossier)
    }

    /** Ajoute ce qui manque, sans jamais rien effacer. */
    private fun copier(de: File, vers: File): Int {
        if (!vers.isDirectory && !vers.mkdirs()) throw IOException("dossier impossible à créer")
        var n = 0
        for (f in de.listFiles() ?: throw IOException("dossier illisible")) {
            val c = File(vers, f.name)
            if (f.extension != "nguba" && f.name != CLE || c.length() == f.length()) continue
            val t = File(vers, f.name + ".tmp")
            f.copyTo(t, overwrite = true)
            if (!t.renameTo(c)) throw IOException("copie impossible")
            n++
        }
        return n
    }

    private const val CLE = "cle.nguba-coffre"

    /** Pages à montrer : une image, ou les premières pages d'un PDF. */
    @Synchronized fun pages(id: String, mime: String, largeur: Int): List<Bitmap> {
        val f = File.createTempFile("vue", null, clair)
        try {
            Noyau.lire(Noyau.coffreExtraire(id, f.path))
            if (mime == "application/pdf") ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY).use { fd ->
                PdfRenderer(fd).use { pdf ->
                    return (0 until minOf(pdf.pageCount, 10)).map { i ->
                        pdf.openPage(i).use { p ->
                            val b = Bitmap.createBitmap(largeur, (largeur.toLong() * p.height / p.width).toInt().coerceIn(1, 4 * largeur), Bitmap.Config.ARGB_8888)
                            b.eraseColor(Color.WHITE)
                            p.render(b, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                            // Deux fois moins de mémoire, sans différence visible sur du texte.
                            b.copy(Bitmap.Config.RGB_565, false).also { b.recycle() }
                        }
                    }
                }
            }
            val o = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            BitmapFactory.decodeFile(f.path, o)
            if (o.outWidth <= 0) throw IOException("Nguba ne sait pas afficher ce fichier : sortez-en une copie")
            o.inSampleSize = generateSequence(1) { it * 2 }.first { maxOf(o.outWidth, o.outHeight) / it <= 2400 }
            o.inJustDecodeBounds = false
            val b = BitmapFactory.decodeFile(f.path, o) ?: throw IOException("image abîmée")
            val angle = when (runCatching { ExifInterface(f.path).getAttributeInt(ExifInterface.TAG_ORIENTATION, 1) }.getOrDefault(1)) { 3 -> 180f; 6 -> 90f; 8 -> 270f; else -> 0f }
            return listOf(if (angle == 0f) b else Bitmap.createBitmap(b, 0, 0, b.width, b.height, Matrix().apply { postRotate(angle) }, true))
        } finally {
            f.delete()
        }
    }

    /** Affiche dans Nguba, sans passer par une autre application et sans capture d'écran possible. */
    fun montrer(a: Activity, pages: List<Bitmap>) {
        val colonne = LinearLayout(a).apply { orientation = LinearLayout.VERTICAL }
        for (p in pages) colonne.addView(ImageView(a).apply { setImageBitmap(p); adjustViewBounds = true; setPadding(0, 0, 0, 12) })
        Dialog(a, android.R.style.Theme_Black_NoTitleBar).apply {
            window?.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
            setContentView(ScrollView(a).apply {
                isFillViewport = true
                if (pages.size == 1) colonne.gravity = android.view.Gravity.CENTER
                addView(colonne, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            })
            colonne.setOnClickListener { dismiss() }
            show()
        }
    }
}
