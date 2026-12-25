package com.umutumlab.nguba

import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.os.Build
import android.text.StaticLayout
import android.text.TextPaint
import org.json.JSONArray
import org.json.JSONObject
import java.io.OutputStream
import java.text.DateFormat
import java.util.Date

/** Rapport d'analyse en PDF, fait sur le téléphone et écrit là où l'utilisateur le choisit. */
class Rapport {
    private val doc = PdfDocument()
    private var page: PdfDocument.Page? = null
    private var numero = 0
    private var y = 0f

    private fun encre(taille: Float, gras: Boolean = false, couleur: Int = 0xFF111827.toInt()) = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
        textSize = taille
        color = couleur
        if (gras) typeface = Typeface.DEFAULT_BOLD
    }

    private fun nouvellePage() {
        fermerPage()
        page = doc.startPage(PdfDocument.PageInfo.Builder(LARGEUR, HAUTEUR, ++numero).create())
        y = MARGE
    }

    private fun fermerPage() {
        val p = page ?: return
        p.canvas.drawText("Nguba · page $numero", MARGE, HAUTEUR - 28f, encre(8.5f, couleur = GRIS))
        doc.finishPage(p)
        page = null
    }

    private fun texte(francais: String, e: TextPaint = encre(10.5f), retrait: Float = 0f, apres: Float = 4f) {
        val t = Langue.dire(francais)
        val l = StaticLayout.Builder.obtain(t, 0, t.length, e, (LARGEUR - 2 * MARGE - retrait).toInt()).setLineSpacing(0f, 1.15f).build()
        // Un texte plus long qu'une page est coupé ligne par ligne.
        for (i in 0 until l.lineCount) {
            val h = l.getLineBottom(i) - l.getLineTop(i)
            if (page == null || y + h > HAUTEUR - 48) nouvellePage()
            page!!.canvas.drawText(t, l.getLineStart(i), l.getLineVisibleEnd(i), MARGE + retrait, y + l.getLineBaseline(i) - l.getLineTop(i), e)
            y += h
        }
        y += apres
    }

    private fun titre(t: String) {
        // Jamais un titre seul en bas de page.
        if (page != null && y > HAUTEUR - 110) nouvellePage()
        y += 10
        texte(t, encre(14f, gras = true, couleur = BLEU), apres = 6f)
    }

    private fun point(nom: String, etat: String, detail: String) {
        texte("$nom ($etat)", encre(10.5f, gras = true), apres = 1f)
        if (detail.isNotEmpty()) texte(detail, encre(10f, couleur = GRIS), retrait = 10f)
    }

    fun ecrire(sortie: OutputStream) {
        val date = DateFormat.getDateTimeInstance(DateFormat.LONG, DateFormat.SHORT, Langue.locale)
        val noyau = NgubaApp.noyau()
        texte("Rapport de sécurité Nguba", encre(22f, gras = true), apres = 6f)
        texte("Fait le ${date.format(Date())} sur ${Build.MANUFACTURER} ${Build.MODEL}, Android ${Build.VERSION.RELEASE}, correctifs du ${Build.VERSION.SECURITY_PATCH}.", encre(10.5f, couleur = GRIS))
        val c = NgubaApp.instance
        texte("Nguba ${c.packageManager.getPackageInfo(c.packageName, 0).versionName} · ${noyau.getInt("rules")} règles · ${noyau.getInt("families")} familles d'applications malveillantes.", encre(10.5f, couleur = GRIS))

        titre("Dernière analyse")
        val a = Memoire.derniereAnalyse.ifEmpty { null }?.let(::JSONObject)
        texte(if (a == null) "Aucune analyse pour le moment." else
            "${if (a.getBoolean("complete")) "Complète" else "Rapide"}${if (a.getBoolean("arretee")) ", arrêtée avant la fin" else ""}, le ${date.format(Date(a.getLong("date")))} : ${a.getInt("applications")} applications et ${a.getInt("fichiers")} fichiers.")

        val confiance = Memoire.confiance
        val rapports = Memoire.rapports().filter { it.getString("level") != "sain" }.sortedByDescending { it.getInt("score") }
        val (connues, aVoir) = rapports.partition { it.getString("package") in confiance }
        titre("Applications à vérifier (${aVoir.size})")
        if (aVoir.isEmpty()) texte("Aucune.")
        for (r in aVoir) point(r.getString("label"), Analyse.mot(r.getString("level")), (details(r.getJSONArray("threats"), "detail") + details(r.getJSONArray("reasons"), "text")).joinToString(" ; ") + "\n" + r.getString("package"))
        if (connues.isNotEmpty()) texte("Signalées, mais connues de vous : ${connues.joinToString { it.getString("label") }}.", encre(10f, couleur = GRIS))

        val fichiers = Memoire.fichiersSignales()
        titre("Fichiers signalés (${fichiers.length()})")
        if (fichiers.length() == 0) texte("Aucun.")
        for (i in 0 until fichiers.length()) fichiers.getJSONObject(i).let { f ->
            val d = f.getJSONArray("details")
            point(f.getString("name"), if (f.getString("level") == "malveillant") "dangereux" else "suspect", (0 until d.length()).joinToString(" ; ") { d.getString(it) } + "\n" + f.getString("path"))
        }

        val b = Telephone.bilan()
        titre("Réglages du téléphone : ${b.getString("grade")}, ${b.getInt("score")} sur 100")
        val points = b.getJSONArray("checks")
        for (i in 0 until points.length()) points.getJSONObject(i).let { p ->
            point(p.getString("title"), when (p.getString("state")) { "ok" -> "bon"; "inconnu" -> "non vérifié"; else -> "à corriger" }, p.getString("advice"))
        }

        titre("Ce que ce rapport ne dit pas")
        texte("Il montre ce que Nguba a trouvé à cette date, avec les menaces connues à ce moment. Une menace nouvelle ou très avancée peut lui échapper. Il contient les noms de certaines de vos applications et de vos fichiers : partagez-le seulement avec une personne de confiance.")
        fermerPage()
        doc.writeTo(sortie)
        doc.close()
    }

    private fun details(l: JSONArray, cle: String) = (0 until l.length()).map { l.getJSONObject(it) }.filter { it.optInt("points", 1) > 0 }.map { it.getString(cle) }

    private companion object {
        /** A4, en points. */
        const val LARGEUR = 595
        const val HAUTEUR = 842
        const val MARGE = 44f
        const val GRIS = 0xFF566074.toInt()
        const val BLEU = 0xFF2F55D4.toInt()
    }
}
