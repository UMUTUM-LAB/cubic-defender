// Données inventées pour voir l'interface Android dans un navigateur ordinaire.
const P = (label, group) => ({ label, group });
const app = (label, pkg, level, score, origin, o = {}) => ({ path: '', sha256: 'c0ffee'.repeat(10) + 'abcd', size: 48e6, package: pkg, label, version: '4.2.1', target_sdk: 34, signers: ['5B2265CD0F004A70A0DE7483A5DD450A051F4108'], level, score, threats: [], reasons: [], permissions: [], origin, scanned: 37, confiance: false, ...o });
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
  bilan: { score: 70, grade: 'C', checks: [
    { id: 'correctifs', state: 'attention', title: 'Correctifs de sécurité vieux de 9 mois', advice: 'Cherchez une mise à jour du système. Si le fabricant n\'en propose plus, évitez les applications hors magasin.' },
    { id: 'adb', state: 'attention', title: 'Débogage USB activé', advice: 'Désactivez-le dans les options pour les développeurs : un ordinateur branché pourrait installer des applications.' },
    { id: 'play_protect', state: 'inconnu', title: 'Google Play Protect activé : non vérifiable sur ce téléphone', advice: '' },
    { id: 'ecran', state: 'ok', title: 'Écran verrouillé par un code', advice: '' }, { id: 'root', state: 'ok', title: 'Système d\'origine, non débridé', advice: '' }, { id: 'chiffrement', state: 'ok', title: 'Données chiffrées', advice: '' }] },
};
const q = new URLSearchParams(location.search);
const cas = q.get('cas') || 'ok';
if (cas === 'ok') { donnees.applications = donnees.applications.filter(a => a.level === 'sain'); donnees.journal = donnees.journal.filter(j => j.gravite === 'ok'); }
const etatFictif = {
  noyau: { rules: 1240, rules_version: 2026120401, spy_families: 149, spy_version: 2026122401 }, version: '0.25.0', derniereMaj: T - 9e6, gardeActive: true,
  avancement: cas === 'analyse' ? { enCours: true, etape: 'Messagerie', fait: 34, total: 81 } : { enCours: false, etape: '', fait: 0, total: 0 },
  derniereAnalyse: { date: T - 2e5, applications: 81, fichiers: 412 }, alertes: cas === 'alerte' ? 3 : 0, alertesFichiers: cas === 'alerte' ? 1 : 0,
  reglages: { garde: true, telechargements: true, majAuto: true, theme: q.get('theme') || 'cobalt' }, autorisations: { fichiers: cas !== 'acces', notifications: true, batterie: false },
};
window.Pont = { appeler(id, nom, args) {
  const a = JSON.parse(args);
  if (nom === 'regler') etatFictif.reglages[a.cle] = a.valeur;
  const r = nom === 'etat' ? etatFictif : donnees[nom] ?? null;
  setTimeout(() => window.nguba.retour(id, JSON.stringify({ ok: r })), 5);
} };
