package com.umutumlab.nguba

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/** Nguba se contrôle elle-même : l'APK installée est-elle celle qui a été publiée ? */
object Controle {
    fun faire(c: Context): JSONObject {
        val pm = c.packageManager
        @Suppress("DEPRECATION")
        val certificats = if (Build.VERSION.SDK_INT >= 28) pm.getPackageInfo(c.packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo?.apkContentsSigners
        else pm.getPackageInfo(c.packageName, PackageManager.GET_SIGNATURES).signatures
        val empreintes = certificats.orEmpty().map { s -> MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) } }
        return Noyau.objet(Noyau.controle(JSONObject().put("path", c.applicationInfo.sourceDir).put("certs", JSONArray(empreintes))
            .put("debuggable", c.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0).toString()))
    }

    /** Chaque jour : ne prévient que si quelque chose ne va pas. */
    fun verifier(c: Context) {
        val v = faire(c)
        if (v.getString("level") != "danger" || !Memoire.nouvelleAlerte("controle", 86_400_000L)) return
        Memoire.journal("danger", v.getString("title"), v.getString("detail"))
        Alertes.prevenir(c, "controle", v.getString("title"), v.getString("detail"), "reglages")
    }
}
