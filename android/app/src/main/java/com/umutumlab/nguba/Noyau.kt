package com.umutumlab.nguba

import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.io.IOException

/** Le noyau Rust de Nguba (crates/nguba-mobile). Toutes les réponses sont en JSON. */
object Noyau {
    init {
        System.loadLibrary("nguba_mobile")
    }

    @JvmStatic external fun demarrer(dossier: String): String
    @JvmStatic external fun analyserApplication(chemins: String, contexte: String): String
    @JvmStatic external fun analyserFichier(chemin: String): String
    @JvmStatic external fun analyserDossiers(chemins: String, fils: Int): String
    @JvmStatic external fun analyserApk(chemin: String, nom: String): String
    @JvmStatic external fun nouvelleVersion(contenu: ByteArray, signature: String): String
    @JvmStatic external fun avancement(): Int
    @JvmStatic external fun annuler()
    @JvmStatic external fun bilan(etat: String): String
    @JvmStatic external fun comportement(genre: String, faits: String): String
    @JvmStatic external fun controle(faits: String): String
    @JvmStatic external fun banques(applications: String): String
    @JvmStatic external fun guetteurs(droits: String): String
    @JvmStatic external fun banqueOuverte(banque: String, guetteurs: String): String
    @JvmStatic external fun ecoute(faits: String): String
    @JvmStatic external fun liaison(faits: String): String
    @JvmStatic external fun dnsLire(paquet: ByteArray): String
    @JvmStatic external fun dnsRefuser(paquet: ByteArray, code: Int): ByteArray?
    @JvmStatic external fun dnsRepondre(paquet: ByteArray, reponse: ByteArray): ByteArray?
    @JvmStatic external fun tcpRefuser(paquet: ByteArray): ByteArray?
    @JvmStatic external fun installerRegles(contenu: ByteArray, signature: String): String
    @JvmStatic external fun installerIndicateurs(contenu: ByteArray, signature: String): String
    @JvmStatic external fun installerSites(contenu: ByteArray, signature: String): String
    @JvmStatic external fun message(texte: String): String
    @JvmStatic external fun appel(faits: String): String
    @JvmStatic external fun ordre(texte: String, secret: String): String
    @JvmStatic external fun bonSecret(secret: String): String
    @JvmStatic external fun smsSuspect(texte: String): String
    @JvmStatic external fun comptes(applications: String): String
    @JvmStatic external fun qrLire(gris: ByteArray, largeur: Int, hauteur: Int, pas: Int): String
    @JvmStatic external fun qrVerifier(contenu: String): String
    @JvmStatic external fun coffreExiste(dossier: String): String
    @JvmStatic external fun coffreOuvrir(dossier: String, motDePasse: String, creer: Boolean): String
    @JvmStatic external fun coffreFermer(): String
    @JvmStatic external fun coffreListe(): String
    @JvmStatic external fun coffreAjouter(chemin: String, nom: String, type: String, date: Long, groupe: String): String
    @JvmStatic external fun coffreExtraire(id: String, cible: String): String
    @JvmStatic external fun coffreSupprimer(id: String): String
    @JvmStatic external fun journalAnonyme(titres: String): String
    @JvmStatic external fun motsExiste(chemin: String): String
    @JvmStatic external fun motsOuvrir(chemin: String, motDePasse: String, creer: Boolean): String
    @JvmStatic external fun motsOuvrirCle(chemin: String, cle: String): String
    @JvmStatic external fun motsCle(): String
    @JvmStatic external fun motsFermer(): String
    @JvmStatic external fun motsListe(): String
    @JvmStatic external fun motsPour(cible: String): String
    @JvmStatic external fun motsLire(id: String): String
    @JvmStatic external fun motsEcrire(compte: String, date: Long): String
    @JvmStatic external fun motsLier(id: String, application: String, date: Long): String
    @JvmStatic external fun motsSupprimer(id: String, date: Long): String
    @JvmStatic external fun motsChanger(ancien: String, nouveau: String): String
    @JvmStatic external fun motsFusionner(chemin: String): String
    @JvmStatic external fun motsSolidite(motDePasse: String, aPropos: String): String
    @JvmStatic external fun motsGenerer(longueur: Int, signes: Boolean): String
    @JvmStatic external fun quarantaineAjouter(chemin: String, motif: String): String
    @JvmStatic external fun quarantaineListe(): String
    @JvmStatic external fun quarantaineRestaurer(id: String): String
    @JvmStatic external fun quarantaineSupprimer(id: String): String

    /** Lit une réponse du noyau ; lève une exception si c'est une erreur. */
    fun lire(reponse: String): Any? {
        val v = JSONTokener(reponse).nextValue()
        if (v is JSONObject && v.has("erreur")) throw IOException(v.getString("erreur"))
        return if (v == JSONObject.NULL) null else v
    }

    fun objet(reponse: String) = lire(reponse) as JSONObject
    fun liste(reponse: String) = lire(reponse) as JSONArray
}
