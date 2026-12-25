package com.umutumlab.nguba

import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

/**
 * Une seule archive avec tous les coffres et les mots de passe, déjà chiffrés : l'utilisateur la range où il veut
 * (Google Drive, ordinateur, clé USB). L'endroit choisi ne peut pas la lire.
 */
object Sauvegarde {
    private val PERMIS = Regex("""(coffre(-[2-5])?/([0-9a-f]{32}\.nguba|cle\.nguba-coffre)|mots/mots\.nguba-mots)""")
    private const val NOTE = """Sauvegarde de Nguba

Ces fichiers sont chiffrés. Sans vos mots de passe, personne ne peut les lire, ni Nguba, ni nous.
Pour les reprendre : dans Nguba, « Sauvegarde », « Reprendre une sauvegarde », puis choisissez ce fichier.
"""

    private fun aGarder() = (Coffre.dossiers() + Mots.fichier.parentFile!!).flatMap { d -> d.listFiles().orEmpty().map { "${d.name}/${it.name}" to it } }.filter { PERMIS.matches(it.first) }

    val vide get() = aGarder().isEmpty()

    /** Écrit l'archive et rend le nombre de fichiers. */
    fun ecrire(sortie: OutputStream): Int = synchronized(Mots) {
        val l = aGarder()
        if (l.isEmpty()) throw IOException("Rien à sauvegarder : créez d'abord un coffre ou un compte")
        ZipOutputStream(sortie.buffered()).use { z ->
            // Un contenu chiffré ne se comprime pas.
            z.setLevel(Deflater.NO_COMPRESSION)
            z.putNextEntry(ZipEntry("LISEZ-MOI.txt"))
            z.write(NOTE.toByteArray())
            z.closeEntry()
            for ((nom, f) in l) {
                z.putNextEntry(ZipEntry(nom))
                f.inputStream().use { it.copyTo(z) }
                z.closeEntry()
            }
        }
        l.size
    }

    /** Relit toute l'archive : chaque fichier porte une somme de contrôle. */
    fun compter(entree: InputStream): Int = ZipInputStream(entree.buffered()).use { z ->
        val rebut = ByteArray(65536)
        generateSequence { z.nextEntry }.count { e ->
            while (z.read(rebut) >= 0) Unit
            PERMIS.matches(e.name)
        }
    }

    /** Ajoute ce qui manque ici, sans rien effacer ni remplacer. */
    fun reprendre(entree: InputStream): String {
        val d = File(NgubaApp.instance.cacheDir, "reprise").apply { deleteRecursively() }
        try {
            ZipInputStream(entree.buffered()).use { z ->
                for (e in generateSequence { z.nextEntry }) {
                    // Seulement nos noms de fichiers : une archive piégée ne peut rien écrire ailleurs.
                    if (!PERMIS.matches(e.name)) continue
                    val f = File(d, e.name).apply { parentFile!!.mkdirs() }
                    f.outputStream().use { z.copyTo(it) }
                }
            }
            val dossiers = d.listFiles().orEmpty().sortedBy { it.name }
            if (dossiers.isEmpty()) throw IOException("Ce fichier n'est pas une sauvegarde de Nguba")
            val dit = mutableListOf<String>()
            val coffres = dossiers.filter { it.name.startsWith("coffre") }
            val n = coffres.sumOf(Coffre::integrer)
            if (coffres.isNotEmpty()) dit += if (n == 0) "Coffre : tout était déjà là" else "Coffre : $n fichier(s) repris"
            dossiers.firstOrNull { it.name == "mots" }?.let { dit += mots(File(it, Mots.fichier.name)) }
            Memoire.journal("ok", "Sauvegarde reprise", dit.joinToString(". "))
            return dit.joinToString(". ")
        } finally {
            d.deleteRecursively()
        }
    }

    private fun mots(f: File): String = synchronized(Mots) {
        if (Noyau.lire(Noyau.motsExiste(f.path)) != true) throw IOException("Les mots de passe de cette sauvegarde sont illisibles")
        if (!Mots.fichier.exists()) {
            Mots.fichier.parentFile!!.mkdirs()
            val t = File(Mots.fichier.path + ".reprise")
            f.copyTo(t, overwrite = true)
            if (!t.renameTo(Mots.fichier)) throw IOException("copie impossible")
            // La clé gardée derrière l'empreinte était celle d'un autre fichier.
            Empreinte.oublier()
            return "Mots de passe repris : ouvrez-les avec leur mot de passe principal"
        }
        if (!Mots.ouvert) return "Vos mots de passe actuels sont gardés. Pour y ajouter ceux de la sauvegarde, ouvrez-les puis recommencez"
        val n = try {
            Noyau.lire(Noyau.motsFusionner(f.path)) as Int
        } catch (e: IOException) {
            return "Mots de passe : ${e.message}. Les vôtres n'ont pas changé"
        }
        if (n == 0) "Mots de passe : tout était déjà là" else "Mots de passe : $n compte(s) repris ou mis à jour"
    }
}
