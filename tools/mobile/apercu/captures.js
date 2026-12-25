// Captures de l'interface Android avec des données inventées.
// Usage : node captures.js DOSSIER_DE_SORTIE [MOTIF]   (motif : seulement les captures dont le nom correspond)
const { chromium } = require('playwright');
const path = require('path');
const ui = path.resolve(__dirname, '../../../android/app/src/main/assets/ui/index.html');
const sortie = path.resolve(process.argv[2]);
const APK = { package: 'com.exemple.radio', label: 'Radio', version: '2.0', size: 18e6, sha256: 'c0ffee'.repeat(10) + 'abcd', signers: ['5B2265CD0F004A70A0DE7483A5DD450A051F4108'], threats: [],
  reasons: [{ points: 20, text: 'peut lire vos SMS et les envoyer sur Internet (codes de banque et de mobile money)' }], permissions: [{ label: 'lire vos SMS', group: 'messages' }, { label: 'installer d\'autres applications', group: 'controle' }] };
const VUES = [
  ['1-accueil', 'ok', 'cobalt', 'accueil'], ['2-analyse-en-cours', 'analyse', 'cobalt', 'accueil'], ['3-alertes', 'alerte', 'cobalt', 'accueil'],
  ['4-applications', 'alerte', 'cobalt', 'applications'], ['5-detail-application', 'alerte', 'cobalt', 'application', 'com.exemple.maj'],
  ['6-fichiers', 'alerte', 'cobalt', 'fichiers'], ['7-bilan-du-telephone', 'ok', 'cobalt', 'telephone'], ['8-reglages', 'ok', 'violet', 'reglages'],
  ['9-accueil-clair', 'ok', 'clair', 'accueil'], ['10-quarantaine', 'ok', 'clair', 'quarantaine'], ['11-logiciel-espion', 'alerte', 'clair', 'application', 'com.exemple.espion'],
  ['12-comportements', 'alerte', 'cobalt', 'comportements'], ['13-comportements-sans-acces', 'ok', 'clair', 'comportements'],
  ['14-reseau', 'alerte', 'cobalt', 'reseau'], ['15-reseau-arrete', 'ok', 'clair', 'reseau'], ['16-serveurs', 'alerte', 'violet', 'serveurs', 'com.exemple.espion'],
  ['17-ecoute-danger', 'alerte', 'cobalt', 'ecoute'], ['18-ecoute-ok', 'ok', 'cobalt', 'ecoute'], ['19-ecoute-en-cours', 'analyse', 'clair', 'ecoute'],
  ['20-message', 'alerte', 'cobalt', 'message', 'Orange Money : félicitations, vous avez gagné 50 000 F ! http://orange-money-promo.example'], ['21-comptes', 'alerte', 'cobalt', 'comptes'], ['22-comptes-ok', 'ok', 'clair', 'comptes'],
  ['23-serveur', 'alerte', 'violet', 'serveur', { nom: 'orange-money-promo.example', du: "d'un site d'arnaque connu" }],
  ['24-qr', 'ok', 'cobalt', 'qr'], ['25-qr-danger', 'alerte', 'cobalt', 'qr', { level: 'danger', title: 'QR code dangereux', advice: 'Ne l\'ouvrez pas. S\'il est collé dans un lieu public ou sur une facture, prévenez le responsable : les escrocs recouvrent les vrais codes.', hosts: ['orange-money-promo.example'], reasons: [{ level: 'danger', text: 'orange-money-promo.example est un site d\'arnaque connu.' }], text: 'http://orange-money-promo.example/gagner', kind: 'site' }],
  ['26-qr-ok', 'ok', 'clair', 'qr', { level: 'info', title: 'Rien de suspect trouvé', advice: 'Cela ne prouve pas que le code est sûr. Lisez l\'adresse avant d\'ouvrir.', hosts: ['exemple.org'], reasons: [], text: 'https://exemple.org/menu', open: 'https://exemple.org/menu', kind: 'site' }],
  ['27-coffre-nouveau', 'ok', 'cobalt', 'coffre'], ['28-coffre-ferme', 'analyse', 'cobalt', 'coffre'], ['29-coffre-ouvert', 'alerte', 'cobalt', 'coffre'],
  ['30-coffre-element', 'alerte', 'violet', 'element', { id: '2', name: 'Contrat de bail.pdf', mime: 'application/pdf', size: 840e3, added: 1766500000 }],
  ['31-alarme', 'ok', 'cobalt', 'alarme'], ['32-alarme-armee', 'alerte', 'cobalt', 'alarme'],
  ['33-alarme-photos', 'analyse', 'cobalt', 'alarme'], ['34-sms-module-absent', 'ok', 'cobalt', 'sms'], ['35-sms-actif', 'alerte', 'cobalt', 'sms'], ['36-sms-a-autoriser', 'analyse', 'clair', 'sms'],
  ['37-appels', 'alerte', 'cobalt', 'appels'], ['38-appels-arretes', 'ok', 'clair', 'appels'], ['39-appels-ancien-android', 'analyse', 'violet', 'appels'],
  ['40-derniere-analyse', 'alerte', 'cobalt', 'analyse'], ['41-historique', 'ok', 'cobalt', 'historique'], ['42-nouvelle-version', 'acces', 'cobalt', 'accueil'],
  ['43-apk-saine', 'ok', 'cobalt', 'apk', { ...APK, level: 'sain', score: 5, reasons: [], installee: { version: '1.0', nom: 'Radio', autreSignature: false } }],
  ['44-apk-dangereuse', 'alerte', 'clair', 'apk', { ...APK, path: '/storage/emulated/0/Download/radio.apk', level: 'malveillant', score: 100, threats: [{ name: 'Cheval de Troie bancaire', kind: 'maliciel', detail: 'code d\'un virus connu' }], installee: { version: '1.0', nom: 'Radio', autreSignature: true } }],
  ['45-plusieurs', 'alerte', 'cobalt', 'applications', undefined, () => { filtre = 'installees'; tri = 'taille'; choisies = new Set(['com.exemple.maj']); dessiner(); }],
  ['48-mots-nouveau', 'ok', 'cobalt', 'mots'], ['49-mots-fermes', 'analyse', 'cobalt', 'mots'], ['50-mots', 'alerte', 'cobalt', 'mots'],
  ['51-mot', 'alerte', 'cobalt', 'mot', 'a', () => document.querySelectorAll('.carte .btn')[0].click()], ['52-mot-faible', 'alerte', 'clair', 'mot', 'c'], ['53-compte', 'alerte', 'cobalt', 'compte', 'a'],
  ['54-principal', 'alerte', 'violet', 'principal'], ['55-sauvegarde', 'alerte', 'cobalt', 'sauvegarde'], ['56-coffre-autre', 'alerte', 'cobalt', 'coffre-autre'],
  ['57-element-versions', 'alerte', 'cobalt', 'element', { id: '2', group: '2', name: 'Contrat de bail.pdf', mime: 'application/pdf', size: 840e3, added: 1766500000 }],
  ['58-urgence', 'ok', 'cobalt', 'urgence'], ['59-urgence-etapes', 'analyse', 'cobalt', 'urgence'], ['60-securite-maximale', 'ok', 'cobalt', 'maximale'], ['61-securite-maximale-active', 'alerte', 'clair', 'maximale'],
  ['62-chiffres', 'alerte', 'cobalt', 'chiffres', undefined, () => document.querySelectorAll('.zone')[4].dispatchEvent(new MouseEvent('click'))], ['63-chiffres-30-jours', 'alerte', 'clair', 'chiffres', undefined, () => { periode = 30; dessiner(); }],
  ['64-acces-internet', 'alerte', 'cobalt', 'internet', { package: 'com.exemple.jeu', label: 'Jeu gratuit' }], ['65-acces-ancien-android', 'ok', 'clair', 'internet', { package: 'com.exemple.jeu', label: 'Jeu gratuit' }],
  ['66-sos-a-preparer', 'ok', 'cobalt', 'sos'], ['67-sos-envoye', 'alerte', 'cobalt', 'sos'], ['68-sos-compte', 'acces', 'violet', 'sos'], ['69-sos-numero', 'ok', 'cobalt', 'sos-numero'],
  ['70-controle', 'ok', 'cobalt', 'controle'], ['71-controle-danger', 'alerte', 'cobalt', 'controle'], ['72-serveur-publicite', 'alerte', 'cobalt', 'serveur', { nom: 'pub.exemple.net', pub: true }], ['73-serveurs-meteo', 'alerte', 'cobalt', 'serveurs', 'com.exemple.meteo'],
  ['74-visite', 'debut', 'cobalt', 'visite'], ['75-visite-autorisations', 'debut', 'clair', 'visite', undefined, () => { pas = 1; dessiner(); }], ['76-visite-probleme', 'debut', 'cobalt', 'visite', undefined, () => { pas = 4; dessiner(); }],
  ['77-aide', 'ok', 'cobalt', 'aide'], ['78-aide-question', 'ok', 'clair', 'aide', undefined, () => { const c = document.querySelector('input'); c.value = 'virus'; c.dispatchEvent(new Event('input')); document.querySelectorAll('.pli button')[0].click(); }],
  ['79-guide', 'ok', 'cobalt', 'guide', 'ecran'], ['80-vie-privee', 'ok', 'clair', 'confidentialite'], ['81-diagnostic', 'ok', 'cobalt', 'diagnostic'], ['82-diagnostic-a-corriger', 'alerte', 'cobalt', 'diagnostic'],
  ['83-rapport-anonyme', 'ok', 'cobalt', 'exporter'], ['84-personnaliser', 'ok', 'cobalt', 'personnaliser'], ['85-accueil-simple', 'simple', 'cobalt', 'accueil'], ['86-contraste', 'alerte', 'contraste', 'accueil'],
  ['87-reglages-affichage', 'ok', 'cobalt', 'reglages', undefined, () => { document.querySelector('.choix').scrollIntoView(); }],
  ['88-tablette', 'ok', 'cobalt', 'accueil', undefined, undefined, { largeur: 1100, hauteur: 800 }], ['89-pliable', 'alerte', 'clair', 'accueil', undefined, undefined, { largeur: 720, hauteur: 800 }],
  ['90-grandes-lettres', 'ok', 'cobalt', 'accueil', undefined, undefined, { echelle: 200 }], ['91-grandes-lettres-applications', 'alerte', 'cobalt', 'applications', undefined, undefined, { echelle: 200 }], ['92-grandes-lettres-reglages', 'ok', 'clair', 'reglages', undefined, undefined, { echelle: 200 }],
  ['93-anglais', 'ok', 'cobalt', 'accueil', undefined, undefined, { langue: 'en' }], ['94-anglais-aide', 'ok', 'clair', 'aide', undefined, undefined, { langue: 'en' }], ['95-anglais-alertes', 'alerte', 'cobalt', 'application', 'com.exemple.maj', undefined, { langue: 'en' }],
  ['46-note-claire', 'ok', 'clair', 'telephone'], ['47-reglages-haut', 'ok', 'cobalt', 'reglages'],
];
function agrandir(z) {
  for (const r of Array.from(document.styleSheets[0].cssRules)) for (const x of r.cssRules && r.cssRules.length ? Array.from(r.cssRules) : [r]) {
    const t = x.style && x.style.fontSize;
    if (t && t.endsWith('px')) x.style.fontSize = parseFloat(t) * z + 'px';
    else if (t && t.startsWith('var')) x.style.fontSize = `calc(${t} * ${z})`;
  }
}
(async () => {
  const b = await chromium.launch({ args: ['--allow-file-access-from-files'] });
  const c = await b.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, locale: 'fr-FR' });
  await c.addInitScript({ path: path.join(__dirname, 'faux-pont.js') });
  for (const [nom, cas, theme, vue, param, ensuite, o = {}] of VUES.filter(v => new RegExp(process.argv[3] || '').test(v[0]))) {
    const p = await c.newPage();
    if (o.largeur) await p.setViewportSize({ width: o.largeur, height: o.hauteur });
    p.on('pageerror', e => { console.error(nom, e.message); process.exitCode = 1; });
    p.on('console', m => { if (m.type() === 'error') { console.error(nom, m.text()); process.exitCode = 1; } });
    await p.goto(`file://${ui}?cas=${cas}&theme=${theme}&langue=${o.langue || process.env.LANGUE || 'fr'}&echelle=${o.echelle || process.env.ECHELLE || 100}`);
    // Comme Android : chaque taille de texte est multipliée.
    const zoom = (o.echelle || Number(process.env.ECHELLE) || 100) / 100;
    await p.waitForSelector('#onglets button');
    if (zoom !== 1) await p.evaluate(agrandir, zoom);
    await p.evaluate(([v, x]) => aller(v, x), [vue, param]);
    if (ensuite) await p.waitForTimeout(300);
    if (ensuite) await p.evaluate(ensuite);
    await p.waitForTimeout(500);
    const large = await p.evaluate(() => document.getElementById('contenu').scrollWidth > innerWidth);
    if (large) { console.error(nom, 'déborde en largeur'); process.exitCode = 1; }
    // En anglais, un mot français oublié se voit ici (les données inventées restent en français).
    if (process.env.RESTES) for (const t of await p.evaluate(() => {
      const l = Array.from(document.querySelectorAll('[aria-label], [placeholder]')).map(e => e.getAttribute('aria-label') || e.placeholder), w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      while (w.nextNode()) if (!w.currentNode.parentNode.closest('bdi, pre, script')) l.push(w.currentNode.data);
      return l;
    })) if (/[à-ÿ]|\b(le|la|les|des|une?|vous|votre|est|pour|dans|sur|avec|pas|du|en|de)\b/i.test(t)) console.log(nom + '\t' + t);
    await p.screenshot({ path: path.join(sortie, nom + '.png'), fullPage: false });
    await p.close();
  }
  await b.close();
})();
