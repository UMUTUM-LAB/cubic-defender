// Captures de l'interface Android avec des données inventées.
// Usage : node captures.js DOSSIER_DE_SORTIE
const { chromium } = require('playwright');
const path = require('path');
const ui = path.resolve(__dirname, '../../../android/app/src/main/assets/ui/index.html');
const sortie = path.resolve(process.argv[2]);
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
];
(async () => {
  const b = await chromium.launch();
  const c = await b.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, locale: 'fr-FR' });
  await c.addInitScript({ path: path.join(__dirname, 'faux-pont.js') });
  for (const [nom, cas, theme, vue, param] of VUES) {
    const p = await c.newPage();
    p.on('pageerror', e => { console.error(nom, e.message); process.exitCode = 1; });
    p.on('console', m => { if (m.type() === 'error') { console.error(nom, m.text()); process.exitCode = 1; } });
    await p.goto(`file://${ui}?cas=${cas}&theme=${theme}`);
    await p.waitForSelector('.heros');
    await p.evaluate(([v, x]) => aller(v, x), [vue, param]);
    await p.waitForTimeout(500);
    const large = await p.evaluate(() => document.getElementById('contenu').scrollWidth > innerWidth);
    if (large) { console.error(nom, 'déborde en largeur'); process.exitCode = 1; }
    await p.screenshot({ path: path.join(sortie, nom + '.png') });
    await p.close();
  }
  await b.close();
})();
