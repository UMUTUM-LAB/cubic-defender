package com.umutumlab.nguba

import android.annotation.TargetApi
import android.app.Activity
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Ouvre les mots de passe par l'empreinte (Android 10 ou plus récent). La clé du fichier est chiffrée par une clé
 * que le composant de sécurité du téléphone n'utilise qu'après une empreinte reconnue. Une empreinte ajoutée
 * ensuite l'annule : il faut alors le mot de passe principal.
 */
object Empreinte {
    private const val ALIAS = "mots"
    private const val REGLAGE = "cleMots"
    private const val MODE = "AES/GCM/NoPadding"
    private val prefs get() = NgubaApp.instance.getSharedPreferences("empreinte", Context.MODE_PRIVATE)

    val active get() = prefs.contains(REGLAGE)

    fun etat() = if (Build.VERSION.SDK_INT < 29 || !possible()) "absente" else if (active) "active" else "possible"

    @TargetApi(29)
    private fun possible(): Boolean {
        val m = NgubaApp.instance.getSystemService(BiometricManager::class.java) ?: return false
        val r = if (Build.VERSION.SDK_INT >= 30) m.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) else @Suppress("DEPRECATION") m.canAuthenticate()
        return r == BiometricManager.BIOMETRIC_SUCCESS
    }

    fun oublier() {
        prefs.edit().clear().apply()
        runCatching { magasin().deleteEntry(ALIAS) }
    }

    private fun magasin() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun nouvelleCle(): SecretKey {
        val b = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256)
            .setUserAuthenticationRequired(true).setInvalidatedByBiometricEnrollment(true)
        if (Build.VERSION.SDK_INT >= 30) b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(b.build()) }.generateKey()
    }

    /** Active l'ouverture par empreinte. [cle] : clé des mots de passe ouverts. */
    fun activer(a: Activity, cle: String, fin: (String?) -> Unit) {
        if (Build.VERSION.SDK_INT < 29) return fin("L'empreinte demande Android 10")
        try {
            val c = Cipher.getInstance(MODE).apply { init(Cipher.ENCRYPT_MODE, nouvelleCle()) }
            demander(a, c, "Activer l'ouverture par empreinte") { chiffreur, erreur ->
                if (chiffreur == null) return@demander fin(erreur)
                val s = chiffreur.doFinal(cle.toByteArray())
                prefs.edit().putString(REGLAGE, listOf(chiffreur.iv, s).joinToString(".") { Base64.encodeToString(it, Base64.NO_WRAP) }).apply()
                fin(null)
            }
        } catch (e: Exception) {
            fin("Ce téléphone ne permet pas l'ouverture par empreinte")
        }
    }

    /** Demande l'empreinte, puis ouvre les mots de passe. */
    fun ouvrir(a: Activity, fin: (String?) -> Unit) {
        val garde = prefs.getString(REGLAGE, null)
        if (Build.VERSION.SDK_INT < 29 || garde == null) return fin("L'ouverture par empreinte n'est pas activée")
        try {
            val (iv, s) = garde.split('.').map { Base64.decode(it, Base64.NO_WRAP) }
            val c = Cipher.getInstance(MODE).apply { init(Cipher.DECRYPT_MODE, magasin().getKey(ALIAS, null) as SecretKey, GCMParameterSpec(128, iv)) }
            demander(a, c, "Ouvrir vos mots de passe") { chiffreur, erreur ->
                fin(if (chiffreur == null) erreur else runCatching { Mots.ouvrirCle(String(chiffreur.doFinal(s))) }.exceptionOrNull()?.let { it.message ?: "Ouverture impossible" })
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            oublier()
            fin("Les empreintes du téléphone ont changé : utilisez le mot de passe principal")
        } catch (e: Exception) {
            oublier()
            fin("Utilisez le mot de passe principal, puis activez de nouveau l'empreinte")
        }
    }

    /** [suite] reçoit le chiffreur débloqué, ou une erreur ; ni l'un ni l'autre si l'utilisateur annule. */
    @TargetApi(29)
    private fun demander(a: Activity, c: Cipher, titre: String, suite: (Cipher?, String?) -> Unit) {
        val b = BiometricPrompt.Builder(a).setTitle(Langue.dire(titre)).setNegativeButton(Langue.dire("Mot de passe principal"), a.mainExecutor) { _, _ -> suite(null, null) }.setConfirmationRequired(false)
        if (Build.VERSION.SDK_INT >= 30) b.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        b.build().authenticate(BiometricPrompt.CryptoObject(c), CancellationSignal(), a.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) = suite(r.cryptoObject?.cipher, null)
            override fun onAuthenticationError(code: Int, message: CharSequence) =
                suite(null, if (code == BiometricPrompt.BIOMETRIC_ERROR_USER_CANCELED || code == BiometricPrompt.BIOMETRIC_ERROR_CANCELED) null else message.toString())
        })
    }
}
