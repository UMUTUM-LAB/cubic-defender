// Données inventées pour voir l'interface Android dans un navigateur ordinaire.
const P = (label, group) => ({ label, group });
const app = (label, pkg, level, score, origin, o = {}) => ({ path: '', sha256: 'c0ffee'.repeat(10) + 'abcd', size: 48e6, package: pkg, label, version: '4.2.1', target_sdk: 34, signers: ['5B2265CD0F004A70A0DE7483A5DD450A051F4108'], level, score, threats: [], reasons: [], permissions: [], origin, scanned: 37, confiance: false, installee: Date.now() - 4e9, maj: Date.now() - pkg.length * 9e7, ...o, size: o.size || 9e6 * pkg.length % 14e7 });
const T = Date.now();
const donnees = {
  applications: [
    app('Mise à jour système', 'com.exemple.maj', 'suspect', 90, 'externe', { size: 6e6, target_sdk: 28, reasons: [
      { points: 30, text: 'peut lire l\'écran et appuyer à votre place (service d\'accessibilité), la méthode des chevaux de Troie bancaires' },
      { points: 20, text: 'peut en plus afficher de faux écrans par-dessus vos applications (vol de mots de passe)' },
      { points: 20, text: 'peut lire vos SMS et les envoyer sur Internet (codes de banque et de mobile money)' },
      { points: 10, text: 'peut envoyer des SMS, éventuellement surtaxés' }, { points: 10, text: 'ne vient pas d\'un magasin d\'applications reconnu' }],
      permissions: [P('lire vos SMS', 'messages'), P('recevoir vos SMS à leur arrivée', 'messages'), P('envoyer des SMS (peut coûter de l\'argent)', 'messages'), P('s\'afficher par-dessus les autres applications', 'controle'), P('lire l\'écran et agir à votre place (accessibilité)', 'controle')] }),
    app('Sync Services', 'com.exemple.espion', 'malveillant', 100, 'externe', { threats: [{ name: 'Exemple d\'espion', kind: 'espion', detail: 'signée avec le certificat d\'un logiciel espion connu' }], reasons: [{ points: 20, text: 'n\'a pas d\'icône : elle reste invisible parmi vos applications' }] }),
    app('Météo', 'com.exemple.meteo', 'sain', 0, 'magasin'), app('Notes', 'com.exemple.notes', 'sain', 0, 'magasin'), app('Radio', 'com.exemple.radio', 'sain', 10, 'externe'),
    app('Appareil photo', 'com.exemple.camera', 'sain', 0, 'systeme'),
  ],
  journal: [
    { date: T - 9e6, gravite: 'ok', titre: 'Signatures mises à jour', detail: '1 240 règles chargées' },
    { date: T - 4e6, gravite: 'ok', titre: 'Radio installée', detail: 'Application analysée, rien à signaler' },
    { date: T - 2e6, gravite: 'danger', titre: 'Sync Services : application malveillante', detail: 'signée avec le certificat d\'un logiciel espion connu' },
    { date: T - 2e5, gravite: 'attention', titre: 'Analyse rapide terminée', detail: '6 applications et 41 fichiers analysés, 3 à vérifier' }],
  fichiers: [{ path: '/storage/emulated/0/Download/facture.pdf.exe', name: 'facture.pdf.exe', size: 412e3, level: 'suspect', title: 'Programme Windows suspect', details: ['Programme Windows : sans effet sur ce téléphone, dangereux sur un ordinateur.', 'double extension trompeuse (.pdf.exe) : se fait passer pour un document'] }],
  quarantaine: [{ id: 'a', original_path: '/storage/emulated/0/Download/eicar.com', rules: ['EICAR_Test_File'], size: 68, quarantined_at: T / 1000 - 9000 }],
  comportements: { identifiable: true, envois: [{ package: 'com.exemple.radio', label: 'Radio', bytes: 18e6 }], releves: [
    { genre: 'camera', level: 'info', date: T - 8e6, duree: 42e3, title: 'Appareil photo utilise la caméra', detail: 'L\'application est ouverte à l\'écran.', packages: ['com.exemple.camera'] },
    { genre: 'droits', level: 'attention', date: T - 5e6, title: 'Mise à jour système peut maintenant lire l\'écran et agir à votre place', detail: 'Si ce n\'est pas vous qui l\'avez accordé, retirez ce droit ou désinstallez l\'application.', packages: ['com.exemple.maj'] },
    { genre: 'micro', level: 'info', date: T - 3e6, fois: 3, duree: 95e3, title: 'Micro utilisé par un assistant vocal', detail: '', packages: [] },
    { genre: 'micro', level: 'danger', date: T - 3e5, duree: 754e3, title: 'Sync Services utilise le micro en cachette', detail: 'Application jugée dangereuse ou suspecte par Nguba, active sans être à l\'écran.', packages: ['com.exemple.espion'] }] },
  reseau: { active: true, identifiable: true, obstacle: null, autorisee: true, liaison: { level: 'attention', title: 'Wi-Fi ouvert, sans mot de passe', detail: 'Ce réseau n\'a pas de mot de passe : une personne proche peut voir quels sites vous visitez, ou imiter ce réseau. Pour la banque et le mobile money, préférez les données mobiles.' }, applications: [
    { package: 'com.exemple.espion', label: 'Sync Services', date: T - 6e4, serveurs: [{ nom: 'panel.espion.example', fois: 14, date: T - 6e4, bloque: true, famille: { family: 'Exemple', kind: 'espion', du: 'du logiciel espion Exemple' } }, { nom: 'cdn.exemple.net', fois: 2, date: T - 9e5, bloque: false }] },
    { package: 'com.exemple.meteo', label: 'Météo', date: T - 3e5, serveurs: ['api.meteo.example', 'images.meteo.example', 'pub.exemple.net'].map((nom, i) => ({ nom, fois: 9 - i, date: T - 3e5, bloque: i === 2, pub: i === 2 })) },
    { package: '', label: '', date: T - 5e5, serveurs: [{ nom: 'heure.exemple.net', fois: 1, date: T - 5e5, bloque: false }] }] },
  message: { level: 'danger', title: 'Très probablement une arnaque', advice: 'N\'ouvrez pas le lien, ne répondez pas et supprimez le message. Si vous avez déjà donné un code, prévenez tout de suite votre banque ou votre opérateur.', hosts: ['orange-money-promo.example'], reasons: [
    { level: 'danger', text: 'orange-money-promo.example est un site d\'arnaque connu.' }, { level: 'attention', text: 'Il annonce un gain. On ne gagne pas à un jeu auquel on n\'a pas joué.' }] },
  comptes: [
    { package: 'com.exemple.maj', label: 'Mise à jour système', level: 'danger', why: 'Nguba la juge dangereuse ou suspecte. Retirez-lui ces droits, puis désinstallez-la.', rights: [{ id: 'accessibilite', text: 'Lit tout l\'écran et peut appuyer à votre place' }, { id: 'sms', text: 'Lit vos SMS, codes de banque compris' }, { id: 'superposition', text: 'Peut afficher un faux écran par-dessus votre banque' }] },
    { package: 'com.exemple.radio', label: 'Montre', level: 'info', why: 'Normal si vous avez choisi cette application pour cela.', rights: [{ id: 'notifications', text: 'Lit vos notifications, codes de banque compris' }] }],
  ecoute: { level: 'danger', title: 'Ce téléphone est peut-être surveillé', summary: 'Regardez les points en rouge. Avant de supprimer quoi que ce soit, pensez à votre sécurité : la personne qui surveille peut s\'en rendre compte.', date: T - 2e5, checks: [
    { id: 'applications', state: 'danger', title: 'Logiciel espion reconnu : Sync Services', detail: 'Il peut lire vos messages, écouter le micro ou suivre votre position.' },
    { id: 'micro', state: 'danger', title: 'Micro ou caméra utilisés en cachette', detail: 'Sync Services utilise le micro en cachette' },
    { id: 'reseau', state: 'attention', title: 'Un serveur d\'espion ou de virus a été contacté', detail: 'Par : Sync Services. Serveur : panel.espion.example. Connexion bloquée. Un lien ouvert par erreur peut l\'expliquer.' },
    { id: 'controle', state: 'info', title: 'Applications qui peuvent lire l\'écran ou les notifications', detail: 'Montre. Normal pour une montre connectée, un lanceur ou un gestionnaire de mots de passe que vous avez choisi.' },
    { id: 'invisibles', state: 'ok', title: 'Aucune application invisible n\'a droit au micro', detail: '' }, { id: 'systeme', state: 'ok', title: 'Aucune porte ouverte dans les réglages', detail: 'Ni root, ni pilotage à distance, ni certificat ajouté.' }] },
  bilan: { score: 70, grade: 'C', checks: [
    { id: 'correctifs', state: 'attention', title: 'Correctifs de sécurité vieux de 9 mois', advice: 'Cherchez une mise à jour du système. Si le fabricant n\'en propose plus, évitez les applications hors magasin.' },
    { id: 'adb', state: 'attention', title: 'Débogage USB activé', advice: 'Désactivez-le dans les options pour les développeurs : un ordinateur branché pourrait installer des applications.' },
    { id: 'play_protect', state: 'inconnu', title: 'Google Play Protect activé : non vérifiable sur ce téléphone', advice: '' },
    { id: 'ecran', state: 'ok', title: 'Écran verrouillé par un code', advice: '' }, { id: 'root', state: 'ok', title: 'Système d\'origine, non débridé', advice: '' }, { id: 'chiffrement', state: 'ok', title: 'Données chiffrées', advice: '' }] },
};
const q = new URLSearchParams(location.search);
const cas = q.get('cas') || 'ok';
if (cas === 'ok') { donnees.applications = donnees.applications.filter(a => a.level === 'sain'); donnees.journal = donnees.journal.filter(j => j.gravite === 'ok'); }
if (cas === 'ok') {
  donnees.comptes = [];
  Object.assign(donnees.reseau, { active: false, applications: [], liaison: { level: 'ok', title: 'Wi-Fi protégé par un mot de passe', detail: '' } });
  Object.assign(donnees.ecoute, { level: 'ok', title: 'Aucun signe d\'écoute sur ce téléphone', summary: 'Aucun logiciel espion connu dans vos applications. Un point n\'a pas pu être vérifié.', checks: [
    { id: 'applications', state: 'ok', title: 'Aucun logiciel espion connu', detail: 'Toutes vos applications ont été comparées aux familles connues.' },
    { id: 'micro', state: 'ok', title: 'Aucune utilisation cachée du micro ni de la caméra', detail: 'Sur les 7 derniers jours, tant que la surveillance était active.' },
    { id: 'reseau', state: 'inconnu', title: 'Connexions non vérifiées', detail: 'Activez la protection réseau pour voir qui contacte quel serveur.' }, ...donnees.ecoute.checks.slice(4)] });
}
const visage = 'data:image/svg+xml;utf8,' + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 90 120"><rect width="90" height="120" fill="#28324d"/><circle cx="45" cy="48" r="20" fill="#7d8cb0"/><path d="M10 120c0-30 15-42 35-42s35 12 35 42z" fill="#7d8cb0"/></svg>');
donnees.alarme = { phase: cas === 'alerte' ? 'armee' : '', verrouillage: cas !== 'ok', photo: cas === 'analyse', photos: cas === 'analyse' ? [{ date: T - 6e5, image: visage }, { date: T - 603e3, image: visage }] : [] };
donnees.sms = { installe: cas !== 'ok', aJour: true, recevoir: cas === 'alerte', envoyer: cas === 'alerte', position: cas === 'alerte', alertes: true, secret: cas === 'alerte' };
donnees.appels = { possible: cas !== 'analyse', actif: cas === 'alerte', regles: { unknown: false, hidden: cas === 'alerte', foreign: false, blocked: cas === 'alerte' ? ['677 00 00 00'] : [], prefixes: cas === 'alerte' ? ['+999'] : [], allowed: [] },
  refuses: cas === 'alerte' ? [{ date: T - 4e6, numero: '+999 555 01 00', raison: 'Début de numéro bloqué' }, { date: T - 2e5, numero: '', raison: 'Numéro masqué' }] : [] };
donnees.coffre = { ouvert: cas === 'alerte', existe: cas !== 'ok', sauvegarde: false, originaux: 2, elements: [
  { id: '1', name: 'Carte nationale d\'identité.jpg', mime: 'image/jpeg', size: 2.4e6, added: T / 1e3 - 60 }, { id: '2', name: 'Contrat de bail.pdf', mime: 'application/pdf', size: 840e3, added: T / 1e3 - 9e4 }] };
donnees.coffre.place = true;
donnees.coffre.elements[1].group = '2';
donnees.coffre.elements.push({ id: '3', group: '2', name: 'Contrat de bail.pdf', mime: 'application/pdf', size: 790e3, added: T / 1e3 - 9e6 });
const compteFictif = (id, title, user, site, issues = [], apps = []) => ({ id, title, user, site, issues, apps, changed: T / 1e3 - 9e5 });
donnees.mots = { ouvert: cas === 'alerte', existe: cas !== 'ok', empreinte: cas === 'ok' ? 'absente' : cas === 'alerte' ? 'possible' : 'active', remplissage: 'possible', sauvegarde: cas === 'alerte' ? T - 3e8 : 0, comptes: cas !== 'alerte' ? [] : [
  compteFictif('a', 'Banque', '677 00 00 00', 'banque.example', [], [{ package: 'com.exemple.banque', label: 'Ma banque' }]), compteFictif('b', 'E-mail', 'moi@exemple.org', 'exemple.org', ['reutilise']),
  compteFictif('c', 'Forum', 'moi', 'forum.example', ['faible', 'reutilise']), compteFictif('d', 'Impôts', '0123456', 'impots.example')] };
donnees.motsLire = { id: 'a', title: 'Banque', user: '677 00 00 00', password: 'Kx7!vuT2pqLm=4Rs', site: 'banque.example', notes: '', apps: [], history: [{ password: 'ancien-Mot-2024', until: T / 1e3 - 9e5 }] };
donnees.motsSolidite = { score: 4, advice: '' };
donnees.motsGenerer = 'mR8+tqZ4vW?n2Hsd';
donnees.historique = [
  { package: 'com.exemple.radio', label: 'Radio', genre: 'installee', version: '4.2.1', origine: 'Fichiers', date: T - 4e8 },
  { package: 'com.exemple.jeu', label: 'Jeu gratuit', genre: 'supprimee', version: '1.0', origine: '', date: T - 2e8 },
  { package: 'com.exemple.meteo', label: 'Météo', genre: 'maj', version: '7.3', origine: '', date: T - 8e6 }];
donnees.bilan.courbe = cas === 'ok' ? [52, 52, 60, 60, 60, 75, 75, 70, 70, 70].map((score, i) => ({ jour: new Date(T - (9 - i) * 864e5).toISOString().slice(0, 10), score })) : [];
const parJour = i => ({ jour: new Date(T - (12 - i) * 864e5).toISOString().slice(0, 10), contacts: 340 + i * 37 % 210, motifs: { publicite: 40 + i * 53 % 120, arnaque: i % 5 ? 0 : 2, espion: i > 9 ? 6 : 0, coupure: i > 7 ? 11 : 0 },
  applications: [{ package: 'com.exemple.jeu', label: 'Jeu gratuit', contacts: 120, bloques: 30 + i * 41 % 90 }, { package: 'com.exemple.meteo', label: 'Météo', contacts: 80, bloques: 14 }, { package: 'com.exemple.espion', label: 'Sync Services', contacts: 20, bloques: i > 9 ? 6 : 0 }, { package: '', label: '', contacts: 60, bloques: 0 }] });
Object.assign(donnees.reseau, { coupure: false, jours: cas === 'ok' ? [] : Array.from({ length: 13 }, (_, i) => parJour(i)),
  reglees: cas === 'alerte' ? [{ package: 'com.exemple.jeu', label: 'Jeu gratuit', acces: 'coupe' }, { package: 'com.exemple.radio', label: 'Radio', acces: 'libre' }] : [] });
donnees.acces = { acces: cas === 'alerte' ? 'coupe' : 'protege', active: true, possible: cas !== 'ok' };
donnees.urgence = { depuis: etatUrgence(), coupure: true, etapes: ['banque'] };
function etatUrgence() { return cas === 'ok' ? 0 : T - 2e5; }
donnees.sos = { message: 'J\'ai besoin d\'aide. Appelez-moi, et prévenez les secours si je ne réponds pas.', position: true, max: 5, direct: cas === 'alerte', envoi: false, reste: cas === 'acces' ? 4200 : 0, module: { position: cas === 'alerte' },
  proches: cas === 'ok' ? [] : [{ nom: 'Maman', numero: '+237699000000' }, { nom: '', numero: '+237677000000' }], resultats: cas === 'alerte' ? [{ nom: 'Maman', numero: '+237699000000', envoye: true, detail: '' }, { nom: '', numero: '+237677000000', envoye: false, detail: 'Pas de réseau mobile' }] : [] };
donnees.banque = { active: true, acces: cas === 'alerte', surveillance: true, banques: cas === 'alerte' ? ['Ma banque', 'Mobile Money'] : [] };
donnees.controle = cas === 'alerte' ? { level: 'danger', title: 'Cette Nguba n\'est pas l\'originale', detail: 'Elle est signée par quelqu\'un d\'autre : elle a pu être modifiée. Désinstallez-la, puis reprenez l\'APK auprès de sa vraie source.', sha256: 'c0ffee'.repeat(10) + 'abcd', cert: 'ab12'.repeat(16) }
  : { level: 'ok', title: 'Nguba est intacte', detail: 'Cette application est signée par la clé de Nguba. Android refuse d\'installer une copie modifiée qui garderait cette signature.', sha256: 'c0ffee'.repeat(10) + 'abcd', cert: '203d72275074fa6c1be0a3a95d73443142112fb4361cf70ed493adab278d982e' };
donnees.diagnostic = cas === 'ok' ? { level: 'ok', points: 0, checks: [{ id: 'noyau', state: 'ok', title: 'Le moteur d\'analyse marche', detail: '1261 règles chargées.', geste: '' }, { id: 'essai', state: 'ok', title: 'Un faux virus d\'essai est bien reconnu', detail: '', geste: '' }] }
  : { level: 'danger', points: 2, checks: [{ id: 'noyau', state: 'ok', title: 'Le moteur d\'analyse marche', detail: '1261 règles chargées.', geste: '' },
    { id: 'garde', state: 'danger', title: 'La surveillance a été coupée par le téléphone', detail: 'Autorisez Nguba à fonctionner sans restriction de batterie, puis rouvrez-la.', geste: 'batterie' },
    { id: 'signatures', state: 'attention', title: 'Listes de menaces non vérifiées depuis plus de 4 jours', detail: 'Il suffit d\'une connexion à Internet.', geste: 'maj' }, { id: 'batterie', state: 'info', title: 'Le téléphone peut couper Nguba pour économiser la batterie', detail: '', geste: 'batterie' }] };
donnees.rapportAnonyme = 'Rapport de Nguba, sans données personnelles\nFait le 25/12/2026 10:00\n\nNguba 1.0.0\nAndroid 15 (API 35), 2026-11-05\nOnePlus CPH0000, arm64-v8a, RAM 7800 Mo\n\nDiagnostic\n  [ok] Le moteur d\'analyse marche\n\nJournal\n  25/12/2026 09:41 [ok] Listes de menaces mises à jour\n  25/12/2026 09:50 [danger] [masqué] : application malveillante\n';
const etatFictif = {
  visite: cas !== 'debut', accueil: { ordre: ['reseau', 'mots'], caches: ['quarantaine'] }, langue: q.get('langue') || 'fr', theme: q.get('theme') || 'cobalt', echelle: Number(q.get('echelle')) || 100, leger: false,
  nouvelleVersion: cas === 'acces' ? { version: '1.1.0', url: 'https://github.com/UMUTUM-LAB/cubic-defender-updates', notes: 'Protection réseau et bouton d\'urgence.' } : null,
  noyau: { rules: 1261, rules_version: 2026122401, families: 181, families_version: 2026122402, sites: 379746, sites_version: 2026122401, ads: 24090 }, version: '1.0.0', derniereMaj: T - 9e6, gardeActive: true, reseauActif: cas === 'alerte',
  avancement: cas === 'analyse' ? { enCours: true, etape: 'Messagerie', fait: 34, total: 81 } : { enCours: false, etape: '', fait: 0, total: 0 },
  derniereAnalyse: { date: T - 2e5, complete: true, arretee: false, duree: 74e3, inchanges: 389, alertes: cas === 'alerte' ? 3 : 0, applications: 81, fichiers: 412 }, alertes: cas === 'alerte' ? 3 : 0, alertesFichiers: cas === 'alerte' ? 1 : 0,
  urgence: cas === 'analyse' ? T - 2e5 : 0, maximale: cas === 'alerte', sosPret: cas !== 'ok',
  reglages: { pubs: cas === 'alerte', alerteBanque: true, garde: true, telechargements: true, comportements: true, nuit: true, economie: true, reseau: cas === 'alerte', majAuto: true, theme: q.get('theme') || 'cobalt', langue: 'auto', taille: 100, simple: cas === 'simple' }, autorisations: { fichiers: cas !== 'acces', utilisation: cas === 'alerte', notifications: true, batterie: false },
};
window.Pont = { appeler(id, nom, args) {
  const a = JSON.parse(args);
  if (nom === 'regler') etatFictif.reglages[a.cle] = a.valeur;
  if (nom === 'regler' && (a.cle === 'langue' || a.cle === 'theme')) etatFictif[a.cle] = a.valeur;
  if (nom === 'accueil') etatFictif.accueil = a;
  const r = nom === 'etat' ? etatFictif : donnees[nom] ?? null;
  setTimeout(() => window.nguba.retour(id, JSON.stringify({ ok: r })), 5);
} };
