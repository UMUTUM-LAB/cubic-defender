package com.umutumlab.nguba

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import java.io.File
import java.io.FileNotFoundException

/** Applications remises à l'installateur d'Android : « Nguba SMS », joint à Nguba, et l'APK que l'utilisateur vient de vérifier. */
class ModuleJoint : ContentProvider() {
    override fun onCreate() = true

    override fun openFile(u: Uri, mode: String): ParcelFileDescriptor {
        if (mode != "r") throw FileNotFoundException()
        return ParcelFileDescriptor.open(fichier(context!!, u), ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun getType(u: Uri) = TYPE

    override fun query(u: Uri, p: Array<String>?, s: String?, a: Array<String>?, o: String?): Cursor =
        MatrixCursor(arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)).apply { fichier(context!!, u).let { addRow(arrayOf<Any>(it.name, it.length())) } }

    override fun insert(u: Uri, v: ContentValues?) = null
    override fun delete(u: Uri, s: String?, a: Array<String>?) = 0
    override fun update(u: Uri, v: ContentValues?, s: String?, a: Array<String>?) = 0

    companion object {
        private const val NOM = "nguba-sms.apk"
        private const val VERIFIEE = "apk-verifiee.apk"
        private const val TYPE = "application/vnd.android.package-archive"
        private fun adresse(nom: String) = Uri.parse("content://com.umutumlab.nguba.module/$nom")

        /** Jamais un autre fichier que ces deux-là. */
        private fun fichier(c: Context, u: Uri) = File(c.cacheDir, listOf(NOM, VERIFIEE).firstOrNull { adresse(it) == u } ?: throw FileNotFoundException())

        /** Copie de la dernière APK vérifiée par l'utilisateur. */
        fun verifiee(c: Context) = File(c.cacheDir, VERIFIEE)

        /** Prépare le fichier, puis rend l'écran d'installation d'Android à ouvrir. */
        fun installer(c: Context): Intent {
            c.assets.open(NOM).use { e -> File(c.cacheDir, NOM).outputStream().use(e::copyTo) }
            return demande(c, NOM)
        }

        fun installerVerifiee(c: Context) = demande(c, VERIFIEE)

        private fun demande(c: Context, nom: String): Intent {
            val i = Intent(Intent.ACTION_VIEW).setDataAndType(adresse(nom), TYPE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            // Nguba sait aussi ouvrir une APK : on vise l'installateur d'Android, sans passer par un choix.
            @Suppress("DEPRECATION")
            val installateur = c.packageManager.resolveActivity(Intent(Intent.ACTION_INSTALL_PACKAGE).setDataAndType(adresse(nom), TYPE), 0)
            return i.setPackage(installateur?.activityInfo?.packageName?.takeIf { it != "android" })
        }
    }
}
