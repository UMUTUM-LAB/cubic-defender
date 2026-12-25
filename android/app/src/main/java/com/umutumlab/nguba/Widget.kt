package com.umutumlab.nguba

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.widget.RemoteViews
import java.util.concurrent.atomic.AtomicBoolean

/** Widget de l'écran d'accueil : l'état du téléphone, et trois raccourcis. Aucun nom d'application n'y paraît. */
class Widget : AppWidgetProvider() {
    override fun onUpdate(c: Context, m: AppWidgetManager, ids: IntArray) = actualiser(c)

    companion object {
        private val prevu = AtomicBoolean()

        /** Regroupe les demandes rapprochées. Sans effet s'il n'y a pas de widget. */
        fun actualiser(c: Context) {
            if (!prevu.compareAndSet(false, true)) return
            Thread {
                Thread.sleep(500)
                prevu.set(false)
                runCatching {
                    val m = AppWidgetManager.getInstance(c) ?: return@runCatching
                    val moi = ComponentName(c, Widget::class.java)
                    if (m.getAppWidgetIds(moi).isNotEmpty()) m.updateAppWidget(moi, vue(c))
                }
            }.start()
        }

        private fun vue(c: Context): RemoteViews {
            val alertes = Analyse.alertes()
            val (texte, couleur) = when {
                Memoire.urgence != 0L -> "Internet est coupé par Nguba" to ROUGE
                alertes > 0 -> (if (alertes > 1) "$alertes éléments à vérifier" else "1 élément à vérifier") to ROUGE
                !Memoire.garde -> "Surveillance arrêtée" to JAUNE
                Memoire.derniereAnalyse.isEmpty() -> "Première analyse à faire" to JAUNE
                else -> "Surveillance en marche" to VERT
            }
            return RemoteViews(c.packageName, R.layout.widget).apply {
                setTextViewText(R.id.etat, Langue.dire(texte))
                setTextColor(R.id.etat, couleur)
                setOnClickPendingIntent(R.id.haut, ouvrir(c, "accueil"))
                for ((id, nom, vue) in listOf(Triple(R.id.analyser, "Analyser", "analyser"), Triple(R.id.message, "Message", "message"), Triple(R.id.urgence, "Urgence", "urgence"))) {
                    setTextViewText(id, Langue.dire(nom))
                    setOnClickPendingIntent(id, ouvrir(c, vue))
                }
            }
        }

        /** Pour les essais : les textes du widget, une fois dessiné par Android. */
        fun textes(c: Context): String {
            val v = vue(c).apply(c, android.widget.FrameLayout(c)) as android.view.ViewGroup
            val l = mutableListOf<String>()
            fun lire(g: android.view.ViewGroup) { for (i in 0 until g.childCount) g.getChildAt(i).let { if (it is android.view.ViewGroup) lire(it) else if (it is android.widget.TextView) l += it.text.toString() } }
            lire(v)
            return l.joinToString(" | ")
        }

        private fun ouvrir(c: Context, vue: String) = PendingIntent.getActivity(
            c, "widget $vue".hashCode(), Intent(c, MainActivity::class.java).putExtra("vue", vue).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        private const val VERT = 0xFF34D399.toInt()
        private const val JAUNE = 0xFFFBBF24.toInt()
        private const val ROUGE = 0xFFF87171.toInt()
    }
}
