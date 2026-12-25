package com.umutumlab.nguba

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import org.json.JSONObject
import java.io.DataInputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * Protection réseau : un VPN qui ne quitte jamais le téléphone.
 *
 * Seules les questions DNS (« quelle est l'adresse de ce serveur ? ») y passent :
 * Nguba note qui les pose, refuse celles qui visent un serveur d'espion ou de virus
 * et transmet les autres au réseau habituel. Le contenu des connexions n'y entre pas.
 *
 * En urgence, tout le trafic y entre et rien n'en sort : Internet est coupé.
 */
class GardeReseau : VpnService() {
    /**
     * Ce que fait le tunnel : couper Internet, ou filtrer sauf pour les applications [libres].
     * Un changement de [reglages] le rouvre : Android oublie alors les adresses déjà données.
     */
    private data class Plan(val coupure: Boolean, val libres: Set<String> = emptySet(), val reglages: List<Any> = emptyList())

    private var tunnel: ParcelFileDescriptor? = null
    /** Écrire dans ce tube réveille et arrête la lecture. */
    private var arret: ParcelFileDescriptor? = null
    private var lecture: Thread? = null
    private var travaux: ThreadPoolExecutor? = null
    private val principal by lazy { Handler(mainLooper) }
    private val cm by lazy { getSystemService(ConnectivityManager::class.java) }

    override fun onCreate() {
        super.onCreate()
        service = this
    }

    override fun onStartCommand(i: Intent?, drapeaux: Int, id: Int): Int {
        // Lancé par Android lui-même (« VPN permanent ») : l'utilisateur le veut.
        if (i?.action == SERVICE_INTERFACE) Memoire.reseau = true
        val p = voulu(this)
        if (p == null) {
            terminer()
        } else if (p != plan) {
            runCatching { ouvrir(p) }.onFailure {
                Memoire.journal("attention", if (p.coupure) "Internet n'a pas pu être coupé" else "Protection réseau non démarrée", it.message ?: "")
                terminer()
            }
        }
        return START_STICKY
    }

    /** L'utilisateur a choisi un autre VPN, ou a coupé celui-ci dans les réglages d'Android. */
    override fun onRevoke() {
        if (Memoire.urgence != 0L) Urgence.finir(this)
        Memoire.reseau = false
        Memoire.journal("attention", "Protection réseau arrêtée", "Un autre VPN a pris sa place, ou elle a été coupée dans les réglages d'Android.")
        Alertes.prevenir(this, "reseau", "Protection réseau arrêtée", "Un autre VPN a pris sa place, ou elle a été coupée dans les réglages d'Android. Touchez pour la réactiver.", "reseau", Alertes.VERIFIER)
        terminer()
    }

    private fun terminer() {
        fermer()
        stopSelf()
    }

    override fun onDestroy() {
        service = null
        fermer()
        super.onDestroy()
    }

    private fun ouvrir(voulu: Plan) {
        val b = Builder().setSession("Nguba").addAddress(ICI, 32).setMtu(TAILLE)
            // Nos propres questions partent par le vrai réseau.
            .addDisallowedApplication(packageName)
        if (voulu.coupure) {
            // Sans adresse IPv6 dans le tunnel, Android refuse de lui-même tout le trafic IPv6.
            // Le serveur de noms est dans le tunnel : sans lui, Android poserait encore les questions dehors.
            b.addRoute("0.0.0.0", 0).addDnsServer(SERVEUR)
        } else {
            b.addDnsServer(SERVEUR).addRoute(SERVEUR, 32)
                // Tout le reste, IPv6 compris, garde son chemin normal.
                .allowFamily(OsConstants.AF_INET).allowFamily(OsConstants.AF_INET6).allowBypass()
            // Une application désinstallée depuis n'empêche pas les autres d'être protégées.
            voulu.libres.forEach { runCatching { b.addDisallowedApplication(it) } }
        }
        if (Build.VERSION.SDK_INT >= 29) b.setMetered(false)
        // Le nouveau tunnel remplace l'ancien sans laisser passer de trafic entre les deux.
        val t = b.establish() ?: throw IllegalStateException("Android n'a pas accordé le VPN")
        fermer()
        val (reveil, signal) = ParcelFileDescriptor.createPipe()
        tunnel = t
        arret = signal
        val p = ThreadPoolExecutor(FILS, FILS, 30, TimeUnit.SECONDS, ArrayBlockingQueue(ATTENTE), ThreadPoolExecutor.DiscardOldestPolicy())
        p.allowCoreThreadTimeOut(true)
        travaux = p
        lecture = Thread({ lire(t, reveil, p, voulu.coupure) }, "nguba-vpn").apply { start() }
        plan = voulu
    }

    private fun fermer() {
        plan = null
        runCatching { arret?.close() }
        arret = null
        lecture?.join(2000)
        lecture = null
        travaux?.shutdownNow()
        travaux = null
        runCatching { tunnel?.close() }
        tunnel = null
        Reseau.enregistrer()
    }

    private fun lire(t: ParcelFileDescriptor, reveil: ParcelFileDescriptor, p: ThreadPoolExecutor, coupure: Boolean) = reveil.use {
        val paquet = ByteArray(TAILLE)
        val attendus = arrayOf(t, reveil).map { d -> StructPollfd().apply { fd = d.fileDescriptor; events = OsConstants.POLLIN.toShort() } }.toTypedArray()
        try {
            while (true) {
                attendus.forEach { it.revents = 0 }
                Os.poll(attendus, -1)
                if (attendus[1].revents.toInt() != 0) break
                if (attendus[0].revents.toInt() and OsConstants.POLLIN == 0) {
                    if (attendus[0].revents.toInt() != 0) break
                    continue
                }
                val n = Os.read(t.fileDescriptor, paquet, 0, paquet.size)
                // Coupure : les questions DNS sont refusées tout de suite, pour ne pas laisser les applications attendre ; le reste se perd.
                if (n > 0) paquet.copyOf(n).let { q -> p.execute { runCatching { if (coupure) rendre(Noyau.dnsRefuser(q, REESSAYER)) else traiter(q) } } }
            }
        } catch (e: Exception) {
            Memoire.journal("attention", "Protection réseau interrompue", e.message ?: "")
        }
        // Lecture finie sans qu'on l'ait demandé : rendre aussitôt Internet au téléphone.
        if (plan != null) principal.post {
            if (tunnel === t) terminer()
        }
    }

    private fun rendre(paquet: ByteArray?) {
        val t = tunnel ?: return
        // Un paquet par écriture : le tunnel n'en mélange jamais deux.
        if (paquet != null) runCatching { Os.write(t.fileDescriptor, ByteBuffer.wrap(paquet)) }
    }

    private fun traiter(paquet: ByteArray) {
        val q = Noyau.lire(Noyau.dnsLire(paquet)) as JSONObject? ?: return rendre(Noyau.tcpRefuser(paquet))
        // Tant que l'application attend sa réponse, Android sait encore qui a posé la question.
        val qui = proprietaires(q.getInt("port"))
        val nom = q.getString("name")
        val motif = when {
            qui.any(Reseau::coupee) -> "coupure"
            // Rouvert par l'utilisateur, sous-domaines compris.
            Memoire.sitesAutorises.any { nom == it || nom.endsWith(".$it") } -> { q.put("autorise", true); "" }
            q.getBoolean("block") -> q.getJSONObject("known").getString("kind")
            q.getBoolean("ad") && Memoire.pubs -> "publicite"
            // Outil de suivi honnête : coupé seulement en sécurité maximale.
            q.has("known") && Memoire.maximale.isNotEmpty() -> q.getJSONObject("known").getString("kind")
            else -> ""
        }
        q.put("motif", motif)
        if (motif.isNotEmpty()) rendre(Noyau.dnsRefuser(paquet, NOM_INCONNU)) else transmettre(paquet, q)
        Reseau.noter(qui.firstOrNull(), q)
    }

    /** Application qui a posé la question depuis ce port, plusieurs si elles partagent leur identité ; aucune si Android ne le dit pas. */
    private fun proprietaires(port: Int): List<String> {
        val uid = if (Build.VERSION.SDK_INT >= 29) runCatching {
            cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP, InetSocketAddress(ICI, port), InetSocketAddress(SERVEUR, 53))
        }.getOrDefault(-1) else ancien(port)
        if (uid < android.os.Process.FIRST_APPLICATION_UID) return emptyList()
        return packageManager.getPackagesForUid(uid)?.toList().orEmpty()
    }

    /** Android 8 et 9 : tables du système, lisibles par tous. */
    private fun ancien(port: Int): Int {
        val fin = ":%04X".format(port)
        for (table in listOf("/proc/net/udp", "/proc/net/udp6")) runCatching {
            File(table).useLines { l ->
                l.drop(1).map { it.trim().split(Regex("\\s+")) }.firstOrNull { it.size > 7 && it[1].endsWith(fin) }?.let { return it[7].toInt() }
            }
        }
        return -1
    }

    private fun transmettre(paquet: ByteArray, q: JSONObject) {
        val question = paquet.copyOfRange(q.getInt("start"), q.getInt("end"))
        val reseau = Reseau.reseauReel() ?: return rendre(Noyau.dnsRefuser(paquet, REESSAYER))
        if (Build.VERSION.SDK_INT >= 29) {
            // Le résolveur d'Android garde le DNS chiffré du réseau quand il existe.
            DnsResolver.getInstance().rawQuery(reseau, question, DnsResolver.FLAG_EMPTY, { it.run() }, null, object : DnsResolver.Callback<ByteArray> {
                override fun onAnswer(reponse: ByteArray, code: Int) = rendre(Noyau.dnsRepondre(paquet, reponse) ?: Noyau.dnsRefuser(paquet, REESSAYER))
                override fun onError(e: DnsResolver.DnsException) = rendre(Noyau.dnsRefuser(paquet, REESSAYER))
            })
            return
        }
        for (s in cm.getLinkProperties(reseau)?.dnsServers.orEmpty().take(3)) {
            val r = runCatching { demander(reseau, s, question) }.getOrNull() ?: continue
            return rendre(Noyau.dnsRepondre(paquet, r))
        }
        rendre(Noyau.dnsRefuser(paquet, REESSAYER))
    }

    private fun demander(reseau: android.net.Network, serveur: InetAddress, question: ByteArray): ByteArray? {
        DatagramSocket().use { s ->
            reseau.bindSocket(s)
            // N'accepte que les paquets de ce serveur.
            s.connect(serveur, 53)
            s.soTimeout = 3000
            s.send(DatagramPacket(question, question.size))
            val d = DatagramPacket(ByteArray(TAILLE), TAILLE)
            s.receive(d)
            val r = d.data.copyOf(d.length)
            if (r.size < 12 || r[0] != question[0] || r[1] != question[1]) return null
            // Bit « tronqué » : la réponse complète se demande en TCP.
            if (r[2].toInt() and 2 == 0) return r
        }
        Socket().use { s ->
            reseau.bindSocket(s)
            s.connect(InetSocketAddress(serveur, 53), 3000)
            s.soTimeout = 3000
            s.getOutputStream().write(byteArrayOf((question.size shr 8).toByte(), question.size.toByte()) + question)
            val e = DataInputStream(s.getInputStream())
            return ByteArray(e.readUnsignedShort()).also(e::readFully)
        }
    }

    companion object {
        private const val ICI = "10.111.222.1"
        private const val SERVEUR = "10.111.222.2"
        private const val TAILLE = 8192
        private const val FILS = 8
        private const val ATTENTE = 256
        /** Codes de réponse DNS. */
        private const val REESSAYER = 2
        private const val NOM_INCONNU = 3

        /** Travail du tunnel ouvert ; `null` : aucun. */
        @Volatile private var plan: Plan? = null
        /** Les connexions sont filtrées. */
        val active get() = plan?.coupure == false
        /** Internet est coupé par le bouton « Urgence ». */
        val coupure get() = plan?.coupure == true

        private var service: GardeReseau? = null

        private fun voulu(c: Context): Plan? = when {
            prepare(c) != null -> null
            // Rien à lire dans le tunnel : ni le noyau ni le réglage du DNS ne comptent.
            Memoire.urgence != 0L -> Plan(true)
            // Sans noyau, aucune question n'aurait de réponse : le tunnel attend son chargement.
            NgubaApp.noyauPret && Memoire.reseau && Memoire.garde && Reseau.obstacle() == null -> Plan(
                false, Memoire.appsLibres.toSet(), listOf(Memoire.pubs, Memoire.maximale.isNotEmpty(), Memoire.appsCoupees.toSet(), Memoire.sitesAutorises.toSet()))
            else -> null
        }

        /** Applique le réglage : démarre ou arrête le VPN local. */
        @SuppressLint("VpnServicePolicy")
        fun appliquer(c: Context) {
            val v = voulu(c)
            if (v == plan) return
            // Le service de surveillance est au premier plan : ce démarrage est permis.
            if (v != null) runCatching { c.startService(Intent(c, GardeReseau::class.java)) }
            else service?.let { s -> s.principal.post(s::terminer) }
        }
    }
}
