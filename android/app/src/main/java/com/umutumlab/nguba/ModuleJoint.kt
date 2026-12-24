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

/** « Nguba SMS », joint à l'application. L'installation passe par l'écran habituel d'Android. */
class ModuleJoint : ContentProvider() {
    override fun onCreate() = true

    override fun openFile(u: Uri, mode: String): ParcelFileDescriptor {
        if (u != ADRESSE || mode != "r") throw FileNotFoundException()
        return ParcelFileDescriptor.open(fichier(context!!), ParcelFileDescriptor.MODE_READ_ONLY)
    }

    override fun getType(u: Uri) = TYPE

    override fun query(u: Uri, p: Array<String>?, s: String?, a: Array<String>?, o: String?): Cursor =
        MatrixCursor(arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)).apply { if (u == ADRESSE) addRow(arrayOf<Any>(NOM, fichier(context!!).length())) }

    override fun insert(u: Uri, v: ContentValues?) = null
    override fun delete(u: Uri, s: String?, a: Array<String>?) = 0
    override fun update(u: Uri, v: ContentValues?, s: String?, a: Array<String>?) = 0

    companion object {
        private const val NOM = "nguba-sms.apk"
        private const val TYPE = "application/vnd.android.package-archive"
        private val ADRESSE = Uri.parse("content://com.umutumlab.nguba.module/$NOM")
        private fun fichier(c: Context) = File(c.cacheDir, NOM)

        /** Prépare le fichier, puis rend l'écran d'installation d'Android à ouvrir. */
        fun installer(c: Context): Intent {
            c.assets.open(NOM).use { e -> fichier(c).outputStream().use(e::copyTo) }
            return Intent(Intent.ACTION_VIEW).setDataAndType(ADRESSE, TYPE).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }
}
