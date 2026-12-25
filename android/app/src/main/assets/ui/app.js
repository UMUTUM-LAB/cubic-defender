'use strict';
/* Interface de Nguba pour Android. Les noms d'applications et de fichiers
   viennent de l'extérieur : ils sont toujours posés comme texte, jamais comme HTML.

   Des téléphones gardent un moteur Web de 2017 (Chrome 58) : pas de « ?. », de
   « ?? », de replaceChildren ni de flat ici, et pas de « gap » sur flex en CSS. */

const nguba = {};
const attentes = new Map();
let suivant = 0;

/** Appelle l'application Android ; renvoie une promesse. */
function appel(nom, args = {}) {
  return new Promise((ok, non) => {
    const id = String(++suivant);
    attentes.set(id, { ok, non });
    Pont.appeler(id, nom, JSON.stringify(args));
  });
}
nguba.retour = (id, json) => {
  const a = attentes.get(id);
  attentes.delete(id);
  const r = JSON.parse(json);
  if (r.erreur !== undefined) a.non(new Error(r.erreur)); else a.ok(r.ok);
};

/* ---------- petits outils ---------- */
const $ = id => document.getElementById(id);
/** Aplatit d'un niveau et retire les vides. */
/* ---------- français ou anglais ----------
   Tout est écrit en français, ici comme dans l'application Android et le noyau, puis traduit au
   moment d'être affiché avec en.js. Même méthode que Langue.kt : sans traduction, le français reste. */
const TROU = /\{(\d+)\}/g;
let modeles = null;
const dejaDits = new Map();
const anglais = () => etat !== null && etat.langue === 'en';
const lieu = () => anglais() ? 'en-GB' : 'fr-FR';
function dire(t) {
  if (!anglais() || !t) return t;
  let r = dejaDits.get(t);
  if (r === undefined) {
    if (dejaDits.size > 2000) dejaDits.clear();
    const [, avant, coeur, apres] = /^(\s*)([^]*?)(\s*)$/.exec(t);
    dejaDits.set(t, r = avant + traduire(coeur, 0) + apres);
  }
  return r;
}
function traduire(t, niveau) {
  if (Object.prototype.hasOwnProperty.call(ANGLAIS.textes, t)) return ANGLAIS.textes[t];
  if (niveau > 4 || !/[a-zà-ÿ]/i.test(t)) return t;
  if (!modeles) modeles = [ANGLAIS.modeles, ANGLAIS.faibles].map(l => l.map(([fr, en]) => {
    const fixes = fr.split(/\{\d+\}/);
    return { repere: fixes.reduce((a, b) => b.length > a.length ? b : a), en, forme: new RegExp('^' + fixes.map(x => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('([^]*?)') + '$') };
  }));
  const couper = coupe => t.split(coupe).map((x, i, m) => coupe === '. ' && i < m.length - 1 ? traduire(x + '.', niveau + 1).replace(/\.$/, '') : traduire(x, niveau + 1)).join(coupe);
  const suivre = l => {
    for (const m of l) {
      const r = t.indexOf(m.repere) >= 0 && m.forme.exec(t);
      if (r) return m.en.replace(TROU, (_, i) => traduire(r[i], niveau + 1));
    }
  };
  for (const c of ['\n', ' · ']) if (t.indexOf(c) >= 0) return couper(c);
  const net = suivre(modeles[0]);
  if (net !== undefined) return net;
  const compte = /^([\d\s,.\u00a0\u202f]+) ([^]+)$/.exec(t);
  if (compte) return compte[1] + ' ' + traduire(compte[2], niveau + 1);
  for (const c of ['. ', ' ; ']) if (t.indexOf(c) >= 0) return couper(c);
  const vague = suivre(modeles[1]);
  return vague !== undefined ? vague : /[^.]\.$/.test(t) ? traduire(t.slice(0, -1), niveau + 1) + '.' : t.indexOf(', ') >= 0 ? couper(', ') : t;
}
const ecrire = (e, t) => { e.textContent = dire(t); };
/** Attributs lus à voix haute ou affichés. */
const PARLES = ['aria-label', 'placeholder', 'alt'];
/** Texte venu de l'utilisateur ou d'une application : jamais traduit. */
const brut = t => h('bdi', { brut: true }, t);

const aplatir = l => [].concat(...l).filter(x => x !== null && x !== undefined && x !== false);
function remplacer(e, ...enfants) {
  while (e.firstChild) e.removeChild(e.firstChild);
  e.append(...enfants);
}
function h(balise, attrs = {}, ...enfants) {
  const svg = balise === 'svg';
  const e = svg ? document.createElementNS('http://www.w3.org/2000/svg', 'svg') : document.createElement(balise);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'clic') e.addEventListener('click', v);
    else if (k === 'brut') continue;
    else if (PARLES.indexOf(k) >= 0 && typeof v === 'string') e.setAttribute(k, dire(v));
    else if (v !== undefined && v !== false) e.setAttribute(k, v === true ? '' : v);
  }
  // Espace insécable avant « : », « ? » et « ! » : jamais seuls en début de ligne.
  e.append(...aplatir(enfants).map(x => typeof x !== 'string' ? x : attrs.brut ? x : dire(x).replace(/ ([:;?!»])/g, '\u00a0$1').replace(/« /g, '«\u00a0')));
  return e;
}
function icone(nom) {
  const s = h('svg', { 'aria-hidden': 'true' });
  const u = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  u.setAttribute('href', '#i-' + nom);
  s.append(u);
  return s;
}
const nombre = n => Number(n).toLocaleString(lieu());
const pluriel = (n, un, des = un + 's') => `${nombre(n)} ${n > 1 ? des : un}`;
function taille(o) {
  if (o >= 1e9) return anglais() ? (o / 1e9).toFixed(1) + ' GB' : (o / 1e9).toFixed(1).replace('.', ',') + ' Go';
  if (o >= 1e6) return Math.round(o / 1e6) + (anglais() ? ' MB' : ' Mo');
  return Math.max(1, Math.round(o / 1e3)) + (anglais() ? ' kB' : ' Ko');
}
function quand(ms) {
  const s = (Date.now() - ms) / 1000;
  if (s < 60) return "à l'instant";
  if (s < 3600) return `il y a ${Math.floor(s / 60)} min`;
  const d = new Date(ms), auj = new Date();
  const heure = d.toLocaleTimeString(lieu(), { hour: '2-digit', minute: '2-digit' });
  if (d.toDateString() === auj.toDateString()) return `aujourd'hui à ${heure}`;
  auj.setDate(auj.getDate() - 1);
  if (d.toDateString() === auj.toDateString()) return `hier à ${heure}`;
  return `le ${d.toLocaleDateString(lieu())} à ${heure}`;
}
const versionDate = v => { const s = String(v); return `${s.slice(6, 8)}/${s.slice(4, 6)}/${s.slice(0, 4)}`; };
let minuterie;
function bulle(texte) {
  ecrire($('bulle'), texte);
  $('bulle').classList.add('visible');
  clearTimeout(minuterie);
  minuterie = setTimeout(() => $('bulle').classList.remove('visible'), 3500);
}
const echec = e => bulle(e.message);

const NIVEAUX = { sain: 'Saine', attention: 'À surveiller', suspect: 'Suspecte', malveillant: 'Dangereuse' };
const RANG = { malveillant: 3, suspect: 2, attention: 1, sain: 0 };
const ORIGINES = { magasin: "Magasin d'applications", externe: 'Hors magasin', systeme: 'Système du téléphone', fichier: 'Fichier' };

/* ---------- navigation ---------- */
const ONGLETS = [['accueil', 'Accueil'], ['applications', 'Applications'], ['fichiers', 'Fichiers'], ['telephone', 'Téléphone'], ['reglages', 'Réglages']];
let pile = [{ vue: 'accueil' }];
let etat = null;
let passage = 0;
/** Vrai sur l'écran du coffre : Android interdit alors les captures d'écran. */
let discret = false;
const page = () => pile[pile.length - 1];

/** Texte plus gros choisi dans Nguba, en plus de celui du téléphone. */
const TAILLES = [[100, 'Normal'], [125, 'Grand'], [150, 'Très grand']];
const choix = (liste, actif, faire) => h('div', { class: 'choix' }, liste.map(([id, nom]) => h('button', { 'aria-pressed': String(actif === id), clic: () => faire(id) }, nom)));
const regler = async (cle, valeur) => { await appel('regler', { cle, valeur }).catch(echec); await rafraichir(); };

function aller(vue, param) {
  if (ONGLETS.some(o => o[0] === vue)) pile = vue === 'accueil' ? [{ vue }] : [{ vue: 'accueil' }, { vue }];
  else pile.push({ vue, param });
  choisies = null;
  dessiner(true);
}
nguba.reculer = () => {
  if (pile.length < 2) return false;
  pile.pop();
  dessiner(true);
  return true;
};

function dessinerOnglets() {
  const base = pile.map(p => p.vue).filter(v => ONGLETS.some(o => o[0] === v)).pop();
  remplacer($('onglets'), ...ONGLETS.map(([id, nom]) => h('button', { 'aria-current': id === base ? 'page' : undefined, clic: () => aller(id) },
    icone(id), nom, alertesDe(id) > 0 && h('span', { class: 'pastille', 'aria-label': pluriel(alertesDe(id), 'alerte') }, alertesDe(id)))));
}
const alertesDe = onglet => !etat ? 0 : onglet === 'fichiers' ? etat.alertesFichiers : onglet === 'applications' ? etat.alertes - etat.alertesFichiers : 0;

const touchables = c => Array.from(c.querySelectorAll('button, input, textarea, [tabindex]'));
/** Thème, langue, grandes lettres et petits téléphones. */
function apparence() {
  const r = document.documentElement;
  r.dataset.theme = etat.theme;
  r.lang = etat.langue;
  r.classList.toggle('lettres', etat.echelle >= 130);
  r.classList.toggle('leger', etat.leger);
  // Les cinq noms d'onglets doivent tenir côte à côte, même en très grand.
  r.style.setProperty('--onglet', 11.5 * Math.min(1, 115 / etat.echelle) + 'px');
}
/** Affiche la page courante. Une page lente ne remplace jamais une plus récente. */
async function dessiner(nouvelle = false) {
  const n = ++passage;
  let blocs;
  try {
    if (!etat) etat = await appel('etat');
    apparence();
    dessinerOnglets();
    blocs = await VUES[page().vue](page().param);
  } catch (e) {
    blocs = [h('div', { class: 'carte avis danger' }, h('h2', {}, icone('alerte'), 'Impossible d\'afficher cette page'), h('p', {}, e.message), h('button', { class: 'btn', clic: () => dessiner() }, 'Réessayer'))];
  }
  if (n !== passage) return;
  const c = $('contenu');
  const haut = c.scrollTop;
  // Le lecteur d'écran garde sa place quand la page se redessine.
  const surTitre = document.activeElement.tagName === 'H1';
  const place = nouvelle ? -1 : touchables(c).indexOf(document.activeElement);
  remplacer(c, ...aplatir(blocs));
  c.scrollTop = nouvelle ? 0 : haut;
  const cacher = ['coffre', 'element', 'coffre-autre', 'mots', 'mot', 'compte', 'principal'].includes(page().vue);
  if (discret !== cacher) appel('discret', { oui: discret = cacher }).catch(echec);
  if (nouvelle || surTitre) {
    if (nouvelle) for (const b of c.children) b.classList.add('entree');
    // Le titre reçoit la place : un lecteur d'écran annonce ainsi la nouvelle page.
    const t = c.querySelector('h1');
    if (t && passage > 1) { t.tabIndex = -1; t.focus(); c.scrollTop = nouvelle ? 0 : haut; }
  } else if (place >= 0) {
    const m = touchables(c)[place];
    if (m) m.focus();
    c.scrollTop = haut;
  }
}

const titre = (texte, retour = true) => h('div', { class: 'tete' },
  retour && h('button', { class: 'rond', 'aria-label': 'Retour', clic: nguba.reculer }, icone('retour')), h('h1', {}, texte));
const ligne = (o) => h(o.clic ? 'button' : 'div', { class: 'ligne', clic: o.clic },
  o.vignette || (o.icone && h('span', { class: 'vignette ' + (o.ton || '') }, icone(o.icone))),
  h('span', { class: 'texte' }, h('div', { class: 'nom' }, o.nom), o.detail && h('div', { class: o.court ? 'muet court' : 'muet' }, o.detail)),
  o.puce && h('span', { class: 'puce ' + (o.tonPuce || '') }, o.puce), o.clic && icone('suite'));
const vide = (nomIcone, t, d) => h('div', { class: 'carte vide' }, icone(nomIcone), h('h2', {}, t), h('p', { class: 'muet' }, d));

/* icônes des applications, chargées à la demande */
const icones = new Map();
function vignetteApplication(paquet, nom) {
  const v = h('span', { class: 'vignette' }, (nom || paquet).slice(0, 1).toUpperCase());
  const poser = src => { if (src) remplacer(v, h('img', { src, alt: '' })); };
  if (icones.has(paquet)) poser(icones.get(paquet));
  else new IntersectionObserver((vus, o) => {
    if (!vus[0].isIntersecting) return;
    o.disconnect();
    appel('icone', { paquet }).then(src => { icones.set(paquet, src); poser(src); }, () => {});
  }).observe(v);
  return v;
}

/* ---------- pages ---------- */
const VUES = {};

const boutonArreter = () => h('button', { class: 'btn', clic: () => { appel('arreter'); bulle('Arrêt de l\'analyse'); } }, 'Arrêter l\'analyse');
function heros() {
  const a = etat.avancement;
  const pret = etat.noyau !== null;
  const jamais = !etat.derniereAnalyse;
  const [e, t, d] = a.enCours
    ? ['travail', 'Analyse en cours', a.total ? `${a.etape} · ${a.fait} sur ${a.total} applications` : a.fait ? `${pluriel(a.fait, 'fichier vérifié', 'fichiers vérifiés')}` : a.etape]
    : !pret ? ['travail', 'Préparation de Nguba', 'Chargement des listes de menaces. Cela prend plus de temps la première fois.']
    : etat.alertes > 0 ? ['danger', `${pluriel(etat.alertes, 'élément')} à vérifier`, 'Regardez ce que Nguba a trouvé et décidez quoi en faire.']
    : !etat.reglages.garde ? ['attention', 'Surveillance désactivée', 'Les nouvelles applications ne sont pas vérifiées à leur installation.']
    : jamais ? ['attention', 'Première analyse à faire', 'Lancez-la maintenant pour vérifier toutes vos applications.']
    : ['ok', 'Votre téléphone est protégé', `${nombre(etat.noyau.rules)} règles et ${etat.noyau.families} familles d\'applications malveillantes surveillées.`];
  const signe = { ok: 'M38 51 L47 60 L63 42', attention: 'M50 38 V54 M50 64 V64.5', danger: 'M50 38 V54 M50 64 V64.5' }[e];
  const r = h('div', { class: 'radar', 'aria-hidden': 'true' });
  // Dessin fixe, sans aucune donnée extérieure.
  r.innerHTML = `<svg viewBox="0 0 100 100"><circle class="halo" cx="50" cy="50" r="48"/><circle class="anneau" cx="50" cy="50" r="48"/><circle class="anneau" cx="50" cy="50" r="38"/>
    <g class="balayage"><path class="trait" d="M50 2 A48 48 0 0 1 91.6 26"/><circle cx="91.6" cy="26" r="1.6" fill="currentColor"/></g></svg>
    <svg viewBox="-14 -14 128 128"><path class="forme" d="M50 14 L78 24 V47 C78 66 66 79 50 86 C34 79 22 66 22 47 V24 Z"/>${signe ? `<path class="signe" d="${signe}"/>` : ''}</svg>`;
  if (e === 'travail' && a.total) r.append(h('span', { class: 'pourcent' }, Math.floor(a.fait * 100 / a.total) + ' %'));
  return h('section', { class: 'heros', id: 'heros', 'data-etat': e }, r, h('h1', {}, t), h('p', { class: 'muet' }, d));
}

/** Ce que l'accueil peut montrer. L'analyse, l'urgence et le SOS n'en font pas partie : ils restent toujours là. */
const tuiles = der => [
  { id: 'maximale', icone: 'cadenas', ton: etat.maximale ? 'ok' : '', nom: 'Sécurité maximale', detail: etat.maximale ? 'Toutes les protections sont en marche' : 'Tout activer d\'un coup, le temps d\'un voyage ou d\'un doute', clic: () => aller('maximale') },
  { id: 'garde', icone: 'oeil', ton: etat.gardeActive ? 'ok' : 'attention', nom: 'Surveillance', detail: etat.gardeActive ? 'Chaque nouvelle application est analysée' : 'Arrêtée', clic: () => aller('reglages') },
  { id: 'comportements', icone: 'camera', ton: etat.gardeActive && etat.reglages.comportements ? 'ok' : 'attention', nom: 'Comportements', detail: etat.reglages.comportements ? 'Caméra, micro et droits sensibles' : 'Surveillance arrêtée', clic: () => aller('comportements') },
  { id: 'qr', icone: 'qr', nom: 'QR code', detail: 'Voir où il mène avant de l\'ouvrir', clic: () => aller('qr') },
  { id: 'coffre', icone: 'cadenas', ton: etat.coffreOuvert ? 'attention' : '', nom: 'Coffre', detail: etat.coffreOuvert ? 'Ouvert' : 'Photos et documents chiffrés', clic: () => aller('coffre') },
  { id: 'mots', icone: 'cle', ton: etat.motsOuverts ? 'attention' : '', nom: 'Mots de passe', detail: etat.motsOuverts ? 'Ouverts' : 'Gardés, créés et remplis pour vous', clic: () => aller('mots') },
  { id: 'alarme', icone: 'cloche', ton: etat.alarme ? 'ok' : '', nom: 'Alarme antivol', detail: etat.alarme ? 'En marche' : 'Sonne si on prend votre téléphone', clic: () => aller('alarme') },
  { id: 'sms', icone: 'message', nom: 'SMS et téléphone perdu', detail: 'Alerte sur les SMS suspects, ordres par SMS secret', clic: () => aller('sms') },
  { id: 'appels', icone: 'appel', nom: 'Appels', detail: 'Refuser les numéros indésirables', clic: () => aller('appels') },
  { id: 'comptes', icone: 'oeil', nom: 'Mes comptes', detail: 'Qui peut lire vos codes, vos SMS ou votre écran', clic: () => aller('comptes') },
  { id: 'reseau', icone: 'reseau', ton: etat.reseauActif ? 'ok' : '', nom: 'Réseau', detail: etat.reseauActif ? 'Espions, virus et sites d\'arnaque bloqués' : 'Bloquer les espions et les sites d\'arnaque', clic: () => aller('reseau') },
  { id: 'listes', icone: 'base', nom: 'Listes de menaces', detail: etat.noyau ? `Version du ${versionDate(etat.noyau.rules_version)}` : 'Chargement', clic: () => aller('reglages') },
  { id: 'analyse', icone: 'applications', nom: 'Dernière analyse', detail: der ? `${quand(der.date)} · ${pluriel(der.applications, 'application')}, ${pluriel(der.fichiers, 'fichier')}` : 'Aucune pour le moment', clic: () => aller('analyse') },
  { id: 'quarantaine', icone: 'coffre', nom: 'Quarantaine', detail: 'Fichiers dangereux mis de côté', clic: () => aller('quarantaine') },
  { id: 'aide', icone: 'aide', nom: 'Aide', detail: 'Questions, mots difficiles et marches à suivre', clic: () => aller('aide') },
];
function tuilesRangees() {
  const ordre = etat.accueil.ordre || [];
  const rang = t => { const i = ordre.indexOf(t.id); return i < 0 ? 99 : i; };
  return tuiles(etat.derniereAnalyse).map((t, i) => [rang(t), i, t]).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(x => x[2]);
}
const cachees = () => etat.accueil.caches || [];
const tuilesChoisies = () => tuilesRangees().filter(t => cachees().indexOf(t.id) < 0);

VUES.accueil = async () => {
  if (etat.reglages.simple) return accueilSimple();
  const a = etat.avancement, aut = etat.autorisations;
  const journal = (await appel('journal')).slice(-4).reverse();
  const manque = !aut.fichiers
    ? ['fichiers', 'Autorisez l\'accès aux fichiers', 'Sans lui, Nguba vérifie vos applications mais pas vos téléchargements ni vos documents.']
    : !aut.notifications ? ['notifications', 'Autorisez les notifications', 'Nguba s\'en sert seulement pour vous prévenir d\'un danger.'] : null;
  return [
    h('div', { class: 'tete' }, h('div', { class: 'marque' }, h('img', { src: 'logo.svg', alt: '' }), 'NGUBA')),
    heros(),
    a.enCours
      ? boutonArreter()
      : h('div', { class: 'boutons' },
        etat.alertes > 0
          ? h('button', { class: 'btn fort', clic: () => { filtre = 'verifier'; aller(alertesDe('applications') ? 'applications' : 'fichiers'); } }, 'Voir les alertes')
          : h('button', { class: 'btn fort', disabled: !etat.noyau, clic: () => analyser(false) }, 'Analyse rapide'),
        h('button', { class: 'btn', disabled: !etat.noyau, clic: () => analyser(true) }, 'Analyse complète')),
    etat.urgence > 0
      ? h('section', { class: 'carte avis danger' }, h('h2', {}, icone('alerte'), 'Internet est coupé par Nguba'), h('p', {}, 'Suivez les étapes, puis rétablissez Internet.'), h('button', { class: 'btn', clic: () => aller('urgence') }, 'Voir les étapes'))
      : h('div', { class: 'boutons' },
        h('button', { class: 'btn danger', clic: () => aller('urgence') }, icone('alerte'), h('span', {}, 'Urgence')),
        h('button', { class: 'btn danger', clic: () => aller('sos') }, icone('message'), h('span', {}, etat.sosPret ? 'SOS' : 'Préparer un SOS'))),
    etat.nouvelleVersion && h('section', { class: 'carte' }, h('h2', {}, `Nguba ${etat.nouvelleVersion.version} est disponible`), etat.nouvelleVersion.notes && h('p', {}, etat.nouvelleVersion.notes),
      h('button', { class: 'btn', clic: () => appel('ouvrirLien', { adresse: etat.nouvelleVersion.url }).catch(echec) }, 'Voir la page de téléchargement')),
    manque && h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), manque[1]), h('p', {}, manque[2]),
      h('button', { class: 'btn', clic: () => appel('autoriser', { quoi: manque[0] }).catch(echec) }, 'Autoriser')),
    h('div', { class: 'boutons' },
      h('button', { class: 'btn', disabled: !etat.noyau, clic: () => aller('message') }, icone('lien'), h('span', {}, 'Vérifier un message')),
      h('button', { class: 'btn', disabled: !etat.noyau, clic: () => aller('ecoute') }, icone('oreille'), h('span', {}, 'Suis-je sur écoute ?'))),
    h('section', { class: 'liste tuiles' }, tuilesChoisies().map(t => ligne(t))),
    journal.length > 0 && h('h2', {}, 'Activité récente'),
    journal.length > 0 && h('section', { class: 'liste' }, journal.map(ligneJournal),
      h('button', { class: 'ligne', clic: () => aller('journal') }, h('span', { class: 'texte nom' }, 'Tout le journal'), icone('suite'))),
  ];
};

async function analyser(complete) {
  if (complete && !etat.autorisations.fichiers) bulle('Sans l\'accès aux fichiers, seules les applications seront vérifiées');
  await appel('analyser', { complete }).catch(echec);
  await rafraichir();
}

VUES.analyse = async () => {
  const d = etat.derniereAnalyse;
  if (!d) return [titre('Dernière analyse'), vide('applications', 'Pas encore d\'analyse', 'Lancez-en une depuis l\'accueil.')];
  const s = Math.max(1, Math.round(d.duree / 1000));
  return [
    titre('Dernière analyse'),
    h('section', { class: 'carte' }, h('h2', {}, `Analyse ${d.complete ? 'complète' : 'rapide'}${d.arretee ? ', arrêtée avant la fin' : ''}`),
      h('p', {}, `${pluriel(d.applications, 'application')} et ${pluriel(d.fichiers, 'fichier')}, ${d.alertes ? pluriel(d.alertes, 'élément') + ' à vérifier' : 'rien à vérifier'}.`),
      h('p', { class: 'muet' }, `${quand(d.date)}, en ${s < 60 ? s + ' s' : Math.round(s / 60) + ' min'}.`),
      d.inchanges > 0 && h('p', { class: 'muet' }, `${pluriel(d.inchanges, 'fichier inchangé', 'fichiers inchangés')} depuis la fois précédente, donc pas ${d.inchanges > 1 ? 'relus' : 'relu'}. Tout est relu après une mise à jour des listes de menaces, et au moins une fois par mois.`)),
    h('button', { class: 'btn fort', disabled: !etat.noyau, clic: () => appel('rapportPdf').catch(echec) }, 'Enregistrer un rapport en PDF'),
    h('p', { class: 'muet' }, 'Le rapport reste sur votre téléphone. Il réunit l\'analyse, les alertes et les réglages à corriger, pour le montrer à une personne de confiance.'),
    h('section', { class: 'liste' },
      ligne({ icone: 'applications', nom: 'Applications', detail: alertesDe('applications') ? pluriel(alertesDe('applications'), 'alerte') : 'Aucune alerte', clic: () => aller('applications') }),
      ligne({ icone: 'fichiers', nom: 'Fichiers', detail: alertesDe('fichiers') ? pluriel(alertesDe('fichiers'), 'alerte') : 'Aucune alerte', clic: () => aller('fichiers') })),
  ];
};

const TONS = { ok: ['ok', 'ok'], info: ['info', ''], attention: ['alerte', 'attention'], danger: ['alerte', 'danger'] };
const ligneJournal = j => ligne({ icone: TONS[j.gravite][0], ton: TONS[j.gravite][1], nom: j.titre, detail: [j.detail, quand(j.date)].filter(Boolean).join(' · ') });

VUES.journal = async () => {
  const l = (await appel('journal')).reverse();
  return [titre('Journal'),
    h('button', { class: 'btn', clic: () => aller('exporter') }, icone('envoi'), h('span', {}, 'Exporter sans données personnelles')),
    l.length ? h('section', { class: 'liste' }, l.map(ligneJournal)) : vide('ok', 'Rien pour le moment', 'Les analyses et les alertes apparaîtront ici.')];
};

const GENRES = { camera: 'camera', micro: 'micro', droits: 'reglages', envoi: 'envoi', reseau: 'reseau' };
const duree = ms => ms < 60e3 ? Math.max(1, Math.round(ms / 1e3)) + ' s' : ms < 3600e3 ? Math.round(ms / 60e3) + ' min' : Math.floor(ms / 3600e3) + ' h ' + Math.round(ms % 3600e3 / 60e3);
let seulementAlertes = false;
VUES.comportements = async () => {
  const r = await appel('comportements');
  const utilisation = etat.autorisations.utilisation;
  const tous = r.releves.reverse();
  const alertes = tous.filter(c => c.level !== 'info');
  const l = seulementAlertes ? alertes : tous;
  const filtrer = (oui, nom, n) => h('button', { 'aria-pressed': String(seulementAlertes === oui), clic: () => { seulementAlertes = oui; dessiner(); } }, `${nom} (${n})`);
  return [
    titre('Comportements'),
    !etat.reglages.comportements && h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Surveillance arrêtée'), h('p', {}, 'Nguba ne regarde plus qui utilise la caméra et le micro.'),
      h('button', { class: 'btn', clic: async () => { await appel('regler', { cle: 'comportements', valeur: true }).catch(echec); await rafraichir(); } }, 'Activer')),
    !utilisation && h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Autorisez l\'accès aux données d\'utilisation'),
      h('p', {}, 'Nguba voit que la caméra ou le micro s\'allume, mais il lui faut cet accès pour dire quelle application s\'en sert.'),
      h('p', { class: 'muet' }, 'Si Android affiche « Paramètre restreint », ouvrez la fiche de Nguba, touchez les trois points en haut, puis « Autoriser les paramètres restreints ».'),
      h('div', { class: 'boutons' }, h('button', { class: 'btn', clic: () => appel('autoriser', { quoi: 'utilisation' }).catch(echec) }, 'Autoriser'),
        h('button', { class: 'btn', clic: () => appel('autoriser', { quoi: 'restriction' }).catch(echec) }, 'Fiche de Nguba'))),
    tous.length > 0 && h('div', { class: 'filtres' }, filtrer(false, 'Tout', tous.length), filtrer(true, 'Alertes', alertes.length)),
    l.length ? h('section', { class: 'liste' }, l.slice(0, 100).map(c => ligne({
      icone: GENRES[c.genre], ton: c.level === 'info' ? '' : c.level, nom: c.title,
      detail: [quand(c.date), c.fois > 1 && c.fois + ' fois', c.duree && duree(c.duree), c.level !== 'info' && c.detail].filter(Boolean).join(' · '),
      clic: c.packages.length === 1 ? () => aller('application', c.packages[0]) : undefined,
    }))) : vide('ok', seulementAlertes ? 'Aucune alerte' : 'Rien pour le moment', 'Chaque utilisation de la caméra ou du micro apparaîtra ici.'),
    r.envois.length > 0 && h('h2', {}, 'Envois en arrière-plan, 24 heures'),
    r.envois.length > 0 && h('section', { class: 'liste' }, r.envois.map(x => ligne({ vignette: vignetteApplication(x.package, x.label), nom: brut(x.label), detail: taille(x.bytes) + ' envoyés sans être à l\'écran' }))),
    h('section', { class: 'carte' }, h('h2', {}, 'Ce que Nguba ne peut pas voir'),
      h('p', { class: 'muet' }, (r.identifiable ? '' : 'Sur cette version d\'Android, une application cachée qui utilise la caméra ou le micro est signalée sans son nom. ') +
        'Android ne laisse aucun antivirus voir quand une application lit votre position, vos SMS ou votre presse-papiers. Nguba vous dit donc qui en a le droit. Le téléphone garde son propre historique.'),
      h('button', { class: 'btn', clic: () => appel('ouvrirReglage', { id: 'confidentialite' }).catch(echec) }, 'Historique d\'Android')),
  ];
};

/* ---------- réseau ---------- */
const nomDe = a => a.label || 'Système ou application inconnue';
const vignetteDe = a => a.package ? vignetteApplication(a.package, a.label) : h('span', { class: 'vignette' }, icone('telephone'));
const ACCES = { libre: ['Hors protection', 'attention'], coupe: ['Internet coupé', 'danger'], suspecte: ['Internet coupé', 'danger'] };
const puceAcces = a => ACCES[a] ? { puce: ACCES[a][0], tonPuce: ACCES[a][1] } : {};
async function reglerReseau(oui) {
  await appel('regler', { cle: 'reseau', valeur: oui }).catch(echec);
  setTimeout(() => rafraichir().catch(echec), 800);
}
/** Motifs de blocage : nom affiché, du plus grave au moins grave. */
const MOTIFS = [['espion', 'Logiciels espions'], ['maliciel', 'Virus'], ['arnaque', 'Arnaques'], ['suivi', 'Outils de suivi'], ['publicite', 'Publicités et traqueurs'], ['coupure', 'Applications privées d\'Internet']];
const somme = (l, f) => l.reduce((n, x) => n + f(x), 0);
const bloques = j => somme(MOTIFS, m => j.motifs[m[0]] || 0);
const DNS_PRIVE = 'Votre téléphone utilise un « DNS privé » choisi à la main, qui passe à côté de Nguba. Dans Réglages, Réseau et Internet, DNS privé, choisissez « Automatique ».';
let filtreReseau = 'applications';
function testerReseau(r) {
  const b = h('button', { class: 'btn', clic: async () => {
    b.disabled = true;
    ecrire(b, 'Test en cours');
    try {
      const v = await appel('testerReseau');
      bulle(['attention', 'danger'].includes(v.level) ? v.title : 'Rien d\'anormal : vos connexions arrivent intactes');
    } catch (e) { bulle(e.message); }
    await dessiner();
  } }, r.teste ? 'Tester encore ce réseau' : 'Ce réseau est-il piégé ?');
  return h('div', {}, b, h('p', { class: 'muet note-bouton' }, r.teste
    ? 'Réseau testé : Nguba a vérifié si quelqu\'un ouvre ou détourne vos connexions. Une simple écoute des noms de sites ne laisse pas de trace.'
    : 'Nguba se relie à GitHub et à Google pour voir si quelqu\'un ouvre ou détourne vos connexions. Rien de personnel n\'est envoyé.'));
}

VUES.reseau = async () => {
  const r = await appel('reseau');
  const voulu = etat.reglages.reseau;
  const total = r.applications.reduce((n, a) => n + a.serveurs.length, 0);
  const connus = aplatir(r.applications.map(a => a.serveurs.filter(s => s.famille).map(s => Object.assign({ app: a }, s))));
  const TON = { ok: 'ok', info: '', attention: 'attention', danger: 'danger' };
  const filtrer = (id, nom) => h('button', { 'aria-pressed': String(filtreReseau === id), clic: () => { filtreReseau = id; dessiner(); } }, nom);
  const jour = r.jours[r.jours.length - 1];
  return [
    titre('Réseau'),
    r.coupure && h('section', { class: 'carte avis danger' }, h('h2', {}, icone('alerte'), 'Internet est coupé'), h('p', {}, 'Le bouton « Urgence » a coupé toutes les connexions.'), h('button', { class: 'btn', clic: () => aller('urgence') }, 'Voir les étapes')),
    r.active ? h('section', { class: 'carte' },
      h('div', { class: 'cote' }, h('span', { class: 'vignette ok' }, icone('ok')), h('div', {}, h('h2', {}, 'Protection réseau active'), h('p', { class: 'muet' }, 'Les espions, les virus, les sites d\'arnaque connus et les faux sites de banques et d\'opérateurs sont bloqués.'))),
      h('button', { class: 'btn', clic: () => reglerReseau(false) }, 'Désactiver'))
    : voulu && r.obstacle ? h('section', { class: 'carte avis' }, h('h2', {}, icone('alerte'), 'Protection réseau en pause'), h('p', {}, DNS_PRIVE),
      h('button', { class: 'btn', clic: () => appel('ouvrirReglage', { id: 'reseau' }).catch(echec) }, 'Ouvrir les réglages'))
    : voulu && r.autorisee && etat.reglages.garde ? h('section', { class: 'carte' }, h('h2', {}, 'Démarrage de la protection réseau'), h('p', { class: 'muet' }, 'Quelques secondes suffisent.'))
    : h('section', { class: 'carte' }, h('h2', {}, 'Voir et bloquer les connexions'),
      h('p', {}, 'Nguba note quelle application contacte quel serveur et bloque ceux des espions, des virus et des arnaques connus.'),
      h('p', { class: 'muet' }, 'Android va afficher une « demande de connexion » VPN et une clé en haut de l\'écran. Ce VPN reste dans votre téléphone : rien n\'est envoyé ailleurs. Vous ne pourrez pas utiliser un autre VPN en même temps.'),
      r.obstacle && h('p', {}, DNS_PRIVE),
      h('button', { class: 'btn fort', disabled: !!r.obstacle, clic: () => reglerReseau(true) }, 'Activer')),
    h('section', { class: 'liste' },
      bascule(etat.reglages.pubs, 'Bloquer les publicités et les traqueurs', `${etat.noyau ? nombre(etat.noyau.ads) : 'Des milliers de'} serveurs connus. Un site ou un jeu qui en a besoin peut moins bien marcher`, async oui => { await appel('regler', { cle: 'pubs', valeur: oui }); }),
      jour && ligne({ icone: 'base', nom: 'Chiffres et graphiques', detail: `Dernier jour : ${pluriel(jour.contacts, 'connexion')}, ${pluriel(bloques(jour), 'bloquée')}`, clic: () => aller('chiffres') })),
    r.reglees.length > 0 && h('h2', {}, 'Vos exceptions'),
    r.reglees.length > 0 && h('section', { class: 'liste' }, r.reglees.map(a => ligne(Object.assign({ vignette: vignetteDe(a), nom: nomDe(a), detail: a.acces === 'libre' ? 'Nguba ne regarde plus ses connexions' : 'Ses connexions sont refusées', clic: () => aller('internet', a) }, puceAcces(a.acces))))),
    h('h2', {}, 'Connexion utilisée'),
    h('section', { class: 'liste' }, ligne({ icone: r.liaison.level === 'ok' || r.liaison.level === 'info' ? 'wifi' : 'alerte', ton: TON[r.liaison.level], nom: r.liaison.title, detail: r.liaison.detail,
      clic: () => appel('ouvrirReglage', { id: 'wifi' }).catch(echec) })),
    testerReseau(r),
    total > 0 && h('h2', {}, 'Qui contacte quoi, 7 derniers jours'),
    total > 0 && h('div', { class: 'filtres' }, filtrer('applications', `Applications (${r.applications.length})`), filtrer('connus', `Serveurs signalés (${connus.length})`)),
    total > 0 && (filtreReseau === 'applications'
      ? h('section', { class: 'liste' }, r.applications.map(a => {
        const mal = a.serveurs.filter(s => s.famille).length;
        return ligne(Object.assign({ vignette: vignetteDe(a), nom: nomDe(a), detail: `${pluriel(a.serveurs.length, 'serveur')} · ${quand(a.date)}`,
          puce: mal ? pluriel(mal, 'signalé') : undefined, tonPuce: 'attention', clic: () => aller('serveurs', a.package) }, puceAcces(a.acces)));
      }))
      : connus.length ? h('section', { class: 'liste' }, connus.map(s => ligne({ icone: 'alerte', ton: s.bloque ? 'danger' : 'attention', nom: s.nom,
        detail: `Serveur ${s.famille.du} · ${nomDe(s.app)} · ${quand(s.date)}`, puce: s.autorise ? 'Rouvert' : s.bloque ? 'Bloqué' : 'Signalé', tonPuce: s.bloque && !s.autorise ? 'ok' : 'attention',
        clic: s.famille.kind === 'suivi' ? undefined : () => aller('serveur', { nom: s.nom, du: s.famille.du, autorise: s.autorise }) })))
        : vide('ok', 'Aucun serveur dangereux connu', 'Aucune application n\'a contacté un serveur d\'espion, de virus ou d\'arnaque connu.')),
    r.active && !total && vide('reseau', 'Rien pour le moment', 'Les connexions apparaîtront ici au fur et à mesure.'),
    total > 0 && confirmer('Effacer cet historique', 'Confirmer l\'effacement', () => appel('effacerReseau'), 'Historique effacé'),
    h('section', { class: 'carte' }, h('h2', {}, 'Ce que Nguba ne peut pas voir'),
      h('p', { class: 'muet' }, (r.identifiable ? '' : 'Sur Android 8 et 9, le téléphone ne dit pas quelle application contacte un serveur : le blocage marche, mais sans son nom. ') + 'Nguba voit le nom des serveurs, jamais le contenu échangé. Une application qui utilise directement une adresse chiffrée ou son propre annuaire de noms peut lui échapper, et un espion tout récent n\'est pas encore dans la liste.')),
  ];
};

/** Barres d'une seule couleur, un jour par barre ; un appui donne les chiffres du jour. */
function barres(jours) {
  const L = 320, H = 150, G = 34, HAUT = 18, BAS = 20;
  const max = Math.max(1, ...jours.map(bloques));
  const pas = (L - G) / jours.length, large = Math.min(24, pas - 2);
  const date = j => new Date(j.jour + 'T12:00:00').toLocaleDateString(lieu(), { day: 'numeric', month: 'short' });
  const el = (nom, attrs, texte) => {
    const e = document.createElementNS('http://www.w3.org/2000/svg', nom);
    for (const k of Object.keys(attrs)) e.setAttribute(k, attrs[k]);
    if (texte !== undefined) ecrire(e, String(texte));
    return e;
  };
  const py = v => H - BAS - v / max * (H - HAUT - BAS);
  const svg = h('svg', { viewBox: `0 0 ${L} ${H}`, class: 'courbe barres', role: 'img', 'aria-label': `Connexions bloquées par jour, du ${date(jours[0])} au ${date(jours[jours.length - 1])}, ${nombre(max)} au plus` });
  for (const v of max > 1 ? [0, max] : [0]) svg.append(el('line', { class: 'repere', x1: G, x2: L, y1: py(v), y2: py(v) }), el('text', { x: G - 6, y: py(v) + 3.5, 'text-anchor': 'end' }, nombre(v)));
  const lecture = h('p', { class: 'muet' }, 'Touchez une barre pour lire un jour.');
  jours.forEach((j, i) => {
    const v = bloques(j), x = G + i * pas + (pas - large) / 2, y = Math.min(py(v), H - BAS - 2), r = Math.min(4, large / 2, H - BAS - y);
    const b = v ? el('path', { class: 'barre', d: `M${x} ${H - BAS}V${y + r}q0 ${-r} ${r} ${-r}h${large - 2 * r}q${r} 0 ${r} ${r}V${H - BAS}z` }) : null;
    if (b) svg.append(b);
    // La zone à toucher est plus large que la barre.
    const zone = el('rect', { class: 'zone', x: G + i * pas, y: 0, width: pas, height: H });
    zone.addEventListener('click', () => {
      for (const x of svg.querySelectorAll('.barre')) x.classList.toggle('pale', x !== b);
      ecrire(lecture, `${date(j)} : ${pluriel(v, 'connexion bloquée', 'connexions bloquées')} sur ${nombre(j.contacts)}`);
    });
    svg.append(zone);
  });
  svg.append(el('text', { x: G, y: H - 5 }, date(jours[0])), el('text', { x: L, y: H - 5, 'text-anchor': 'end' }, date(jours[jours.length - 1])));
  return h('div', {}, svg, lecture);
}

/** Classement en barres horizontales, la plus longue en tête. */
function classement(l) {
  const max = Math.max(1, ...l.map(x => x.n));
  return h('div', { class: 'classement' }, l.map(x => {
    const i = h('i', {});
    i.style.width = Math.max(1.5, x.n / max * 100) + '%';
    return h('div', {}, h('div', { class: 'cote' }, h('span', {}, x.nom), h('b', {}, nombre(x.n))), h('div', { class: 'jauge' }, i));
  }));
}

let periode = 7;
VUES.chiffres = async () => {
  const r = await appel('reseau');
  const connus = {};
  for (const j of r.jours) connus[j.jour] = j;
  // Un jour sans relevé compte pour zéro : il garde sa place sur l'axe.
  const jours = [];
  for (let i = periode - 1; i >= 0; i--) {
    const d = new Date(Date.now() - i * 864e5), cle = [d.getFullYear(), d.getMonth() + 1, d.getDate()].map(x => String(x).padStart(2, '0')).join('-');
    jours.push(connus[cle] || { jour: cle, contacts: 0, motifs: {}, applications: [] });
  }
  const motifs = MOTIFS.map(m => ({ nom: m[1], n: somme(jours, j => j.motifs[m[0]] || 0) })).filter(x => x.n).sort((a, b) => b.n - a.n);
  const parApp = {};
  for (const j of jours) for (const a of j.applications) {
    const x = parApp[a.package] = parApp[a.package] || { nom: nomDe(a), contacts: 0, bloques: 0 };
    x.contacts += a.contacts;
    x.bloques += a.bloques;
  }
  const top = cle => Object.values(parApp).map(a => ({ nom: a.nom, n: a[cle] })).filter(x => x.n).sort((a, b) => b.n - a.n).slice(0, 8);
  const choix = (n, nom) => h('button', { 'aria-pressed': String(periode === n), clic: () => { periode = n; dessiner(); } }, nom);
  const total = somme(jours, bloques), contacts = somme(jours, j => j.contacts);
  const carte = (nom, l, rien) => h('section', { class: 'carte' }, h('h2', {}, nom), l.length ? classement(l) : h('p', { class: 'muet' }, rien));
  return [
    titre('Chiffres du réseau'),
    h('div', { class: 'filtres' }, choix(7, '7 jours'), choix(30, '30 jours')),
    h('section', { class: 'carte' }, h('h2', {}, 'Connexions bloquées par jour'), h('p', {}, h('b', { class: 'grand' }, nombre(total)), ` sur ${pluriel(contacts, 'connexion')}`), barres(jours)),
    carte('Par menace', motifs, 'Rien n\'a été bloqué sur cette période.'),
    carte('Applications les plus bloquées', top('bloques'), 'Aucune application n\'a été bloquée.'),
    carte('Applications qui se connectent le plus', top('contacts'), 'Aucune connexion relevée.'),
    h('p', { class: 'muet' }, 'Une application qui redemande sans cesse le même serveur compte pour une connexion toutes les 30 secondes. Ces chiffres restent sur votre téléphone, 30 jours au plus.'),
  ];
};

/** Ce qu'une application a le droit de faire d'Internet. */
VUES.internet = async a => {
  const s = await appel('acces', { paquet: a.package });
  const choix = (id, nom, detail) => h('button', { class: 'ligne', role: 'radio', 'aria-checked': String(s.acces === id || id === 'protege' && s.acces === 'suspecte'), disabled: id === 'coupe' && !s.possible, clic: async () => {
    await appel('reglerAcces', { paquet: a.package, acces: id }).catch(echec);
    await rafraichir();
  } }, h('span', { class: 'case' }, icone('ok')), h('span', { class: 'texte' }, h('div', { class: 'nom' }, nom), h('div', { class: 'muet' }, detail)));
  return [
    titre('Accès à Internet'),
    h('div', { class: 'cote' }, vignetteDe(a), h('h2', {}, nomDe(a))),
    s.acces === 'suspecte' && h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Privée d\'Internet en ce moment'), h('p', {}, 'La sécurité maximale coupe les applications suspectes. Si vous la connaissez, dites-le dans sa fiche.'), h('button', { class: 'btn', clic: () => aller('application', a.package) }, 'Voir sa fiche')),
    h('section', { class: 'liste', role: 'radiogroup' },
      choix('protege', 'Protégée', 'Nguba filtre ses connexions, comme pour les autres'),
      choix('coupe', 'Internet coupé', s.possible ? 'Nguba refuse ses connexions' : 'Il faut Android 10 : avant, le téléphone ne dit pas quelle application se connecte'),
      choix('libre', 'Hors protection', 'Pour une application que Nguba gêne : plus rien n\'est bloqué ni relevé pour elle')),
    !s.active && h('p', { class: 'muet' }, 'Ces choix servent quand la protection réseau est active.'),
    h('section', { class: 'carte' }, h('h2', {}, 'Limite de la coupure'),
      h('p', { class: 'muet' }, 'Nguba empêche l\'application de trouver ses serveurs. Une application qui connaît déjà leur adresse, comme WhatsApp ou Telegram, peut passer quand même, et une connexion déjà ouverte continue un moment. Pour les données mobiles, le réglage d\'Android est plus sûr.'),
      h('button', { class: 'btn', clic: () => appel('reglagesApplication', { paquet: a.package }).catch(echec) }, 'Réglage d\'Android')),
  ];
};

VUES.serveur = async s => [
  titre('Serveur bloqué'),
  s.pub ? h('section', { class: 'carte' }, h('h2', {}, s.nom), h('p', {}, 'Serveur de publicité ou de suivi.'), h('p', { class: 'muet' }, 'Si un site ou une application ne marche plus depuis que les publicités sont bloquées, rouvrez ce serveur.'))
  : h('section', { class: 'carte avis' }, h('h2', {}, icone('alerte'), s.nom), h('p', {}, `Serveur ${s.du}.`),
    h('p', { class: 'muet' }, 'Il arrive qu\'un vrai site soit dans la liste parce qu\'il a été piraté. Rouvrez-le seulement si vous le connaissez, et n\'y donnez aucun code.')),
  s.autorise
    ? h('button', { class: 'btn fort', clic: async () => { await appel('autoriserSite', { nom: s.nom, oui: false }).catch(echec); bulle('Bloqué de nouveau'); nguba.reculer(); } }, 'Bloquer de nouveau')
    : confirmer(s.pub ? 'Rouvrir ce serveur' : 'Rouvrir ce site', s.pub ? 'Confirmer' : 'Oui, je le connais', async () => { await appel('autoriserSite', { nom: s.nom, oui: true }); s.autorise = true; }, 'Site rouvert : réessayez dans une minute'),
];

/* ---------- lien ou message reçu ---------- */
VUES.message = async recu => {
  const zone = h('div', {});
  const champ = h('textarea', { placeholder: 'Collez ici le message ou le lien', 'aria-label': 'Message ou lien à vérifier' });
  champ.value = page().texte || recu || '';
  const verifier = async () => {
    page().texte = champ.value;
    if (!champ.value.trim()) return bulle('Collez d\'abord un message ou un lien');
    try {
      const r = await appel('message', { texte: champ.value });
      remplacer(zone, avisMessage(r));
    } catch (e) { echec(e); }
  };
  if (champ.value) await verifier();
  return [
    titre('Vérifier un message'), champ,
    h('button', { class: 'btn fort', clic: verifier }, 'Vérifier'), zone,
    h('section', { class: 'carte' }, h('h2', {}, 'Plus rapide'),
      h('p', { class: 'muet' }, 'Dans vos SMS, WhatsApp ou votre navigateur, touchez « Partager » puis « Nguba ». Le message n\'est ni ouvert, ni envoyé, ni gardé.')),
  ];
};

const avisMessage = r => h('section', { class: 'carte' + (r.level === 'danger' ? ' avis danger' : r.level === 'attention' ? ' avis' : '') },
  h('div', { class: 'cote' }, h('span', { class: 'vignette ' + ({ danger: 'danger', attention: 'attention' }[r.level] || '') }, icone(r.level === 'info' ? 'info' : 'alerte')), h('h2', {}, r.title)),
  r.reasons.map(x => h('p', {}, x.text)), h('p', { class: 'muet' }, r.advice),
  r.hosts.length > 0 && h('p', { class: 'muet' }, 'Mène à : ' + r.hosts.slice(0, 5).join(', ')));

/* ---------- QR codes ---------- */
VUES.qr = async r => [
  titre('QR code'),
  r ? [avisMessage(r),
    h('section', { class: 'carte' }, h('h2', {}, 'Ce qu\'il contient'), h('p', { class: 'technique' }, brut(r.text))),
    r.open && (r.level === 'info' ? h('button', { class: 'btn fort', clic: () => appel('ouvrirLien', { adresse: r.open }).catch(echec) }, 'Ouvrir dans le navigateur')
      : confirmer('Ouvrir quand même', 'Oui, je connais ce site', () => appel('ouvrirLien', { adresse: r.open }), 'Ouvert dans le navigateur'))]
    : vide('qr', 'Vérifier avant d\'ouvrir', 'Des escrocs collent leurs QR codes par-dessus les vrais, sur des affiches, des factures ou des parcmètres. Nguba montre où mène le code et n\'ouvre rien tout seul.'),
  h('button', { class: r ? 'btn' : 'btn fort', clic: () => appel('scannerQr').catch(echec) }, icone('camera'), h('span', {}, r ? 'Scanner un autre code' : 'Scanner')),
  h('button', { class: 'btn', clic: () => appel('imageQr').catch(echec) }, 'Choisir une image'),
];

/* ---------- coffre ---------- */
const champSecret = nom => h('input', { type: 'password', placeholder: nom, 'aria-label': nom, autocomplete: 'off' });

/** Bouton qui attend la fin de l'action avant de redevenir utilisable. */
function patient(texte, pendant, action, ton = '') {
  const b = h('button', { class: 'btn ' + ton, clic: async () => {
    b.disabled = true;
    ecrire(b, pendant);
    try { const m = await action(); if (typeof m === 'string') bulle(m); } catch (e) {
      bulle(e.message);
      b.disabled = false;
      ecrire(b, texte);
      return;
    }
    await rafraichir().catch(echec);
  } }, texte);
  return b;
}

VUES.coffre = async () => {
  const c = await appel('coffre');
  if (!c.ouvert) {
    const mot = champSecret('Mot de passe'), encore = champSecret('Le même, encore une fois');
    if (c.existe) return [titre('Coffre'), vide('cadenas', 'Coffre fermé', 'Il se referme tout seul une minute après avoir quitté Nguba.'),
      h('div', { class: 'champs' }, mot, patient('Ouvrir', 'Ouverture', () => appel('coffreOuvrir', { motDePasse: mot.value, creer: false }), 'fort'))];
    return [titre('Coffre'),
      c.sauvegarde && h('section', { class: 'carte' }, h('h2', {}, 'Une sauvegarde existe'), h('p', { class: 'muet' }, 'Un coffre a été trouvé dans Documents. Il s\'ouvrira avec son ancien mot de passe.'),
        patient('Reprendre cette sauvegarde', 'Copie en cours', () => appel('coffreReprendre'), 'fort')),
      vide('cadenas', 'Créer votre coffre', 'Vos photos et documents y sont chiffrés. Sans votre mot de passe, personne ne peut les lire, même avec le téléphone en main.'),
      h('section', { class: 'carte avis' }, h('h2', {}, icone('alerte'), 'Un mot de passe oublié est perdu'), h('p', {}, 'Personne ne pourra ouvrir le coffre à votre place, ni Nguba, ni nous. Notez-le en lieu sûr.')),
      h('div', { class: 'champs' }, mot, encore, patient('Créer le coffre', 'Création', async () => {
        if (mot.value.length < 6) throw new Error('Choisissez au moins 6 caractères');
        if (mot.value !== encore.value) throw new Error('Les deux mots de passe sont différents');
        await appel('coffreOuvrir', { motDePasse: mot.value, creer: true });
      }, 'fort'))];
  }
  return [
    titre('Coffre'),
    c.originaux > 0 && h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Supprimer les originaux ?'),
      h('p', {}, `${pluriel(c.originaux, 'fichier est encore visible', 'fichiers sont encore visibles')} hors du coffre. Leur copie chiffrée a été relue et elle est intacte.`),
      h('div', { class: 'boutons' }, h('button', { class: 'btn', clic: () => appel('coffreOriginaux', { supprimer: false }).then(() => dessiner(), echec) }, 'Les garder'),
        confirmer('Supprimer', 'Confirmer', () => appel('coffreOriginaux', { supprimer: true }), 'Originaux supprimés', 'danger'))),
    h('div', { class: 'boutons' }, h('button', { class: 'btn fort', clic: () => appel('coffreAjouter').catch(echec) }, 'Ajouter'),
      h('button', { class: 'btn', clic: () => appel('coffreFermer').then(rafraichir).catch(echec) }, 'Fermer le coffre')),
    c.elements.length ? h('section', { class: 'liste' }, documents(c.elements).map(l => ligne({ icone: l[0].mime.indexOf('image/') === 0 ? 'camera' : 'fichiers', nom: l[0].name, detail: `${taille(l[0].size)} · ${quand(l[0].added * 1000)}${l.length > 1 ? ' · ' + pluriel(l.length, 'version') : ''}`, clic: () => aller('element', l[0]) })))
      : vide('cadenas', 'Le coffre est vide', 'Touchez « Ajouter » et choisissez des photos ou des documents.'),
    c.elements.length > 0 && h('section', { class: 'carte' }, h('h2', {}, 'Ne pas perdre le coffre'),
      h('p', { class: 'muet' }, 'Le coffre est dans la mémoire privée de Nguba. Une copie chiffrée dans Documents survit si Nguba est désinstallé. Copiez aussi ce dossier sur un ordinateur : le téléphone peut être perdu.'),
      patient('Sauvegarder dans Documents', 'Copie en cours', () => appel('coffreSauvegarder')),
      h('button', { class: 'btn', clic: () => aller('sauvegarde') }, 'Google Drive ou un autre endroit')),
    c.place && h('button', { class: 'btn', clic: () => aller('coffre-autre') }, 'Créer un autre coffre'),
  ];
};

/** Versions d'un même document réunies, la plus récente devant. */
function documents(elements) {
  const m = new Map();
  for (const x of elements) { const g = x.group || x.id; if (m.has(g)) m.get(g).push(x); else m.set(g, [x]); }
  return Array.from(m.values());
}

VUES['coffre-autre'] = async () => {
  const mot = champSecret('Mot de passe du nouveau coffre'), encore = champSecret('Le même, encore une fois');
  return [titre('Un autre coffre'),
    h('p', {}, 'Chaque coffre a son propre mot de passe. À l\'ouverture, c\'est le mot de passe tapé qui choisit le coffre.'),
    h('p', { class: 'muet' }, 'Une personne à qui vous ouvrez un coffre ne voit pas le contenu des autres, mais elle peut deviner qu\'ils existent. Cinq coffres au plus.'),
    h('div', { class: 'champs' }, mot, encore, patient('Créer ce coffre', 'Création', async () => {
      if (mot.value.length < 6) throw new Error('Choisissez au moins 6 caractères');
      if (mot.value !== encore.value) throw new Error('Les deux mots de passe sont différents');
      await appel('coffreOuvrir', { motDePasse: mot.value, creer: true });
      pile.pop();
      return 'Nouveau coffre créé et ouvert';
    }, 'fort'))];
};

VUES.element = async x => {
  const c = await appel('coffre');
  const g = x.group || x.id, autres = c.elements.filter(y => (y.group || y.id) === g && y.id !== x.id);
  return element(x, g, autres);
};

const element = (x, g, autres) => [
  titre(brut(x.name)),
  h('p', { class: 'muet' }, `${taille(x.size)} · ajouté ${quand(x.added * 1000)}`),
  (x.mime.indexOf('image/') === 0 || x.mime === 'application/pdf')
    ? patient('Voir', 'Ouverture', () => appel('coffreVoir', { id: x.id, type: x.mime }), 'fort')
    : h('p', {}, 'Nguba n\'affiche que les images et les PDF. Pour ce fichier, sortez une copie.'),
  confirmer('Sortir une copie', 'La copie sera lisible par tous', () => appel('coffreSortir', { id: x.id, nom: x.name }), 'Copie faite'),
  confirmer('Supprimer du coffre', 'Supprimer définitivement', async () => { await appel('coffreSupprimer', { id: x.id }); pile.pop(); }, 'Supprimé du coffre', 'danger'),
  h('button', { class: 'btn', clic: () => appel('coffreAjouter', { groupe: g }).then(() => { pile.pop(); }, echec) }, 'Ajouter une nouvelle version'),
  autres.length > 0 && h('h2', {}, 'Autres versions'),
  autres.length > 0 && h('section', { class: 'liste' }, autres.map(y => ligne({ icone: 'fichiers', nom: y.name, detail: `${taille(y.size)} · ajouté ${quand(y.added * 1000)}`, clic: () => { pile.pop(); aller('element', y); } }))),
];

/* ---------- mots de passe ---------- */
const FORCES = ['Très faible', 'Faible', 'Moyen', 'Solide', 'Très solide'];
const PROBLEMES = { faible: 'Faible', reutilise: 'Réutilisé' };
let cherche = '', soucis = '';

VUES.mots = async () => {
  const m = await appel('mots');
  if (!m.ouvert) {
    const mot = champSecret('Mot de passe principal'), encore = champSecret('Le même, encore une fois');
    if (m.existe) return [titre('Mots de passe'), vide('cle', 'Mots de passe fermés', 'Ils se referment une minute après avoir quitté Nguba, ou quand l\'écran s\'éteint.'),
      h('div', { class: 'champs' }, mot, patient('Ouvrir', 'Ouverture', () => appel('motsOuvrir', { motDePasse: mot.value, creer: false }), 'fort')),
      m.empreinte === 'active' && h('button', { class: 'btn', clic: () => appel('motsEmpreinte').catch(echec) }, 'Utiliser l\'empreinte')];
    const jauge = h('p', { class: 'muet' }, 'Au moins 8 caractères. Trois ou quatre mots sans rapport entre eux, c\'est solide et facile à retenir.');
    mot.addEventListener('input', () => juger(mot.value, '', jauge));
    return [titre('Mots de passe'), vide('cle', 'Un seul mot de passe à retenir', 'Nguba garde tous les autres, chiffrés dans votre téléphone. Il en crée de solides et les écrit à votre place.'),
      h('section', { class: 'carte avis' }, h('h2', {}, icone('alerte'), 'Un mot de passe oublié est perdu'), h('p', {}, 'Personne ne pourra ouvrir vos mots de passe à votre place, ni Nguba, ni nous. Notez le principal sur papier, en lieu sûr.')),
      h('div', { class: 'champs' }, mot, jauge, encore, patient('Commencer', 'Création', async () => {
        if (mot.value !== encore.value) throw new Error('Les deux mots de passe sont différents');
        await appel('motsOuvrir', { motDePasse: mot.value, creer: true });
      }, 'fort')),
      h('button', { class: 'btn', clic: () => aller('sauvegarde') }, 'Reprendre une sauvegarde')];
  }
  const zone = h('div', {});
  const compte = q => m.comptes.filter(c => c.issues.includes(q)).length;
  const champ = h('input', { type: 'search', placeholder: 'Chercher un compte', 'aria-label': 'Chercher un compte', autocomplete: 'off', value: cherche });
  const montrer = () => {
    const q = cherche.toLowerCase();
    const l = m.comptes.filter(c => (!soucis || c.issues.includes(soucis)) && (c.title + ' ' + c.user + ' ' + c.site).toLowerCase().includes(q));
    remplacer(zone, l.length ? h('section', { class: 'liste' }, l.map(c => ligne({ vignette: h('span', { class: 'vignette' }, c.title.slice(0, 1).toUpperCase()), nom: brut(c.title), detail: c.user && brut(c.user), puce: c.issues.length ? PROBLEMES[c.issues[0]] : '', tonPuce: 'attention', clic: () => aller('mot', c.id) })))
      : h('p', { class: 'muet' }, 'Aucun compte trouvé.'));
  };
  champ.addEventListener('input', () => { cherche = champ.value; montrer(); });
  if (soucis && !compte(soucis)) soucis = '';
  montrer();
  return [
    titre('Mots de passe'),
    h('div', { class: 'boutons' }, h('button', { class: 'btn fort', clic: () => aller('compte') }, 'Ajouter'),
      h('button', { class: 'btn', clic: () => appel('motsFermer').then(rafraichir).catch(echec) }, 'Fermer')),
    m.remplissage === 'possible' && h('section', { class: 'carte' }, h('h2', {}, 'Remplissage automatique'),
      h('p', { class: 'muet' }, 'Nguba écrit vos mots de passe dans les applications et les sites, après votre accord à chaque fois. Choisissez Nguba dans l\'écran d\'Android.'),
      h('button', { class: 'btn', clic: () => appel('remplissage').catch(echec) }, 'Choisir Nguba')),
    m.comptes.length ? [
      m.comptes.length > 5 && champ,
      (compte('faible') > 0 || compte('reutilise') > 0) && h('div', { class: 'filtres' }, [['', 'Tous', m.comptes.length], ['faible', 'Faibles', compte('faible')], ['reutilise', 'Réutilisés', compte('reutilise')]].filter(f => f[2]).map(([id, nom, n]) =>
        h('button', { 'aria-pressed': String(soucis === id), clic: () => { soucis = id; dessiner(); } }, `${nom} (${n})`))),
      soucis && h('p', { class: 'muet' }, soucis === 'faible' ? 'Ces mots de passe se devinent vite. Changez-les d\'abord sur le site ou dans l\'application, puis ici.' : 'Si un site se fait voler votre mot de passe, les autres comptes qui ont le même tombent aussi. Donnez-en un différent à chacun.'),
      zone]
      : vide('cle', 'Aucun compte', 'Touchez « Ajouter », ou connectez-vous comme d\'habitude : Android proposera d\'enregistrer dans Nguba.'),
    h('section', { class: 'liste' },
      m.empreinte !== 'absente' && bascule(m.empreinte === 'active', 'Ouvrir par empreinte', 'Une empreinte ajoutée ensuite au téléphone annule ce réglage', oui => appel('motsEmpreinteRegler', { oui })),
      ligne({ icone: 'envoi', nom: 'Sauvegarde', detail: m.sauvegarde ? 'Faite ' + quand(m.sauvegarde) : 'Aucune : un téléphone perdu, et tout est perdu', clic: () => aller('sauvegarde') }),
      ligne({ icone: 'cadenas', nom: 'Changer le mot de passe principal', clic: () => aller('principal') })),
    m.remplissage === 'actif' && h('p', { class: 'muet' }, 'Dans Chrome, il faut aussi : Paramètres, « Services de saisie automatique », puis « Saisie automatique avec un autre service ». Les noms peuvent changer un peu selon la version.'),
  ].reduce((l, x) => l.concat(x), []);
};

async function juger(mot, aPropos, ou) {
  if (!mot) { ou.textContent = ''; return; }
  const f = await appel('motsSolidite', { mot, aPropos }).catch(() => null);
  if (f) ecrire(ou, `${FORCES[f.score]}. ${f.advice}`);
}

const copie = (id, quoi, texte) => h('button', { class: 'btn', clic: () => appel('motsCopier', { id, quoi }).catch(echec) }, texte);

VUES.mot = async id => {
  const m = await appel('mots');
  if (!m.ouvert) { pile.pop(); return VUES.mots(); }
  const c = m.comptes.filter(x => x.id === id)[0];
  if (!c) { pile.pop(); return VUES.mots(); }
  const secret = h('p', { class: 'secret' }, '••••••••••••');
  let e = null;
  const voir = h('button', { class: 'btn', clic: async () => {
    if (e) { e = null; secret.textContent = '••••••••••••'; ecrire(voir, 'Voir'); return; }
    try { e = await appel('motsLire', { id }); secret.textContent = e.password || dire('Aucun mot de passe'); ecrire(voir, 'Cacher'); } catch (x) { echec(x); }
  } }, 'Voir');
  const anciens = h('div', {});
  return [
    titre(brut(c.title)),
    c.issues.length > 0 && h('section', { class: 'carte avis' }, h('h2', {}, icone('alerte'), c.issues.map((i, n) => n ? PROBLEMES[i].toLowerCase() : PROBLEMES[i]).join(' et ')),
      h('p', {}, 'Changez-le d\'abord sur le site ou dans l\'application, puis ici avec « Modifier ».')),
    h('section', { class: 'carte' }, h('h2', {}, 'Mot de passe'), secret, h('div', { class: 'boutons' }, voir, copie(id, 'password', 'Copier'))),
    c.user && h('section', { class: 'carte' }, h('h2', {}, 'Identifiant'), h('p', {}, c.user), copie(id, 'user', 'Copier l\'identifiant')),
    (c.site || c.apps.length > 0) && h('section', { class: 'carte' }, h('h2', {}, 'Rempli seulement ici'),
      c.site && h('p', {}, brut(c.site)), c.apps.map(a => h('p', {}, `Application ${a.label || a.package}`)),
      h('p', { class: 'muet' }, 'Un faux site au nom presque pareil, ou une application copiée, ne recevra pas ce mot de passe sans un avertissement.')),
    h('p', { class: 'muet' }, `Modifié ${quand(c.changed * 1000)}`),
    h('button', { class: 'btn', clic: () => aller('compte', id) }, 'Modifier'),
    h('button', { class: 'btn', clic: async () => {
      try {
        const l = (await appel('motsLire', { id })).history;
        remplacer(anciens, ...(l.length ? l.map(o => h('p', { class: 'secret' }, `${o.password} · remplacé ${quand(o.until * 1000)}`)) : [h('p', { class: 'muet' }, 'Aucun ancien mot de passe.')]));
      } catch (x) { echec(x); }
    } }, 'Anciens mots de passe'), anciens,
    confirmer('Supprimer ce compte', 'Supprimer définitivement', async () => { await appel('motsSupprimer', { id }); pile.pop(); }, 'Compte supprimé', 'danger'),
  ];
};

/** Ajout (sans identifiant) ou modification d'un compte. */
VUES.compte = async id => {
  const e = id ? await appel('motsLire', { id }) : { id: '', title: '', user: '', password: '', site: '', notes: '', apps: [] };
  const champ = (cle, nom, type = 'text') => h('input', { type, placeholder: nom, 'aria-label': nom, autocomplete: 'off', autocapitalize: 'none', spellcheck: 'false', value: e[cle] });
  const nom = champ('title', 'Nom, par exemple « Banque »'), qui = champ('user', 'Identifiant, numéro ou e-mail'), mot = champ('password', 'Mot de passe'), site = champ('site', 'Site, par exemple exemple.cm (facultatif)', 'url');
  const notes = h('textarea', { placeholder: 'Notes (facultatif)', 'aria-label': 'Notes' });
  notes.value = e.notes;
  const jauge = h('p', { class: 'muet' }), jugerMot = () => juger(mot.value, `${nom.value} ${qui.value} ${site.value}`, jauge);
  mot.addEventListener('input', jugerMot);
  let longueur = 16, signes = true;
  const generer = async () => { mot.value = await appel('motsGenerer', { longueur, signes }); jugerMot(); };
  const taillePuces = h('div', { class: 'filtres' });
  const puces = () => remplacer(taillePuces, ...[12, 16, 24].map(n => h('button', { 'aria-pressed': String(n === longueur), clic: () => { longueur = n; puces(); generer().catch(echec); } }, `${n} caractères`)),
    h('button', { 'aria-pressed': String(signes), clic: () => { signes = !signes; puces(); generer().catch(echec); } }, 'Avec signes'));
  puces();
  if (e.password) jugerMot();
  return [
    titre(id ? 'Modifier' : 'Nouveau compte'),
    h('div', { class: 'champs' }, nom, qui, mot, jauge, h('button', { class: 'btn', clic: () => generer().catch(echec) }, 'Proposer un mot de passe solide'), taillePuces, site, notes,
      h('button', { class: 'btn fort', clic: async () => {
        try {
          await appel('motsEcrire', { compte: Object.assign({}, e, { title: nom.value, user: qui.value, password: mot.value, site: site.value, notes: notes.value }) });
          bulle('Compte enregistré');
          nguba.reculer();
        } catch (x) { echec(x); }
      } }, 'Enregistrer')),
  ];
};

VUES.principal = async () => {
  const ancien = champSecret('Mot de passe principal actuel'), mot = champSecret('Nouveau mot de passe principal'), encore = champSecret('Le nouveau, encore une fois'), jauge = h('p', { class: 'muet' });
  mot.addEventListener('input', () => juger(mot.value, '', jauge));
  return [titre('Mot de passe principal'),
    h('p', { class: 'muet' }, 'Les sauvegardes déjà faites gardent l\'ancien mot de passe. Faites-en une nouvelle ensuite.'),
    h('div', { class: 'champs' }, ancien, mot, jauge, encore, patient('Changer', 'Changement', async () => {
      if (mot.value !== encore.value) throw new Error('Les deux nouveaux mots de passe sont différents');
      await appel('motsChanger', { ancien: ancien.value, nouveau: mot.value });
      pile.pop();
      return 'Mot de passe principal changé';
    }, 'fort'))];
};

/* ---------- sauvegarde ---------- */
let reprise = '';
VUES.sauvegarde = async () => {
  const m = await appel('mots');
  const r = reprise;
  reprise = '';
  return [
    titre('Sauvegarde'),
    r && h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Reprise terminée'), h('p', {}, r + '.')),
    h('p', {}, 'Un seul fichier réunit vos coffres et vos mots de passe, déjà chiffrés. Rangez-le hors du téléphone : Google Drive, une clé USB ou un ordinateur.'),
    h('p', { class: 'muet' }, 'Google ou l\'endroit choisi ne peut pas le lire. Vos mots de passe d\'ouverture restent indispensables pour le reprendre.'),
    h('button', { class: 'btn fort', clic: () => appel('archiver').catch(echec) }, 'Faire une sauvegarde'),
    h('p', { class: 'muet' }, m.sauvegarde ? `Dernière sauvegarde ${quand(m.sauvegarde)}. Refaites-en une après chaque changement important.` : 'Aucune sauvegarde pour le moment.'),
    h('section', { class: 'carte' }, h('h2', {}, 'Nouveau téléphone, ou données perdues'),
      h('p', { class: 'muet' }, 'Nguba ajoute ce qui manque ici, sans rien effacer. Pour réunir deux listes de mots de passe, ouvrez d\'abord les vôtres.'),
      h('button', { class: 'btn', clic: () => appel('reprendreArchive').catch(echec) }, 'Reprendre une sauvegarde')),
  ];
};

/* ---------- alarme antivol ---------- */
const PHASES = {
  attente: ['Posez le téléphone', 'L\'alarme s\'arme dans quelques secondes. Éteignez l\'écran et ne le touchez plus.'],
  armee: ['Alarme armée', 'Déverrouillez le téléphone pour l\'arrêter.'],
  alerte: ['Mouvement détecté', 'La sirène démarre dans quelques secondes.'],
  sirene: ['Sirène en cours', 'Touchez « Arrêter » pour la couper.'],
};
VUES.alarme = async () => {
  const a = await appel('alarme');
  const agir = oui => appel('alarmeActiver', { oui }).then(() => setTimeout(() => rafraichir().catch(echec), 400), echec);
  return [
    titre('Alarme antivol'),
    a.phase ? [vide('cloche', PHASES[a.phase][0], PHASES[a.phase][1]), h('button', { class: 'btn fort', clic: () => agir(false) }, 'Arrêter')]
      : [vide('cloche', 'Au café, au marché, en charge', 'Posez votre téléphone : s\'il est déplacé ou débranché, une sirène sonne au maximum.'),
        !a.verrouillage && h('section', { class: 'carte avis' }, h('h2', {}, icone('alerte'), 'Pas de code sur ce téléphone'), h('p', {}, 'Sans code ni empreinte, le voleur peut arrêter l\'alarme lui-même.'),
          h('button', { class: 'btn', clic: () => appel('autoriser', { quoi: 'verrouillage' }).catch(echec) }, 'Choisir un code')),
        h('button', { class: 'btn fort', clic: () => agir(true) }, 'Activer l\'alarme'),
        h('button', { class: 'btn', clic: () => appel('alarmeSimuler').then(() => { bulle('Posez le téléphone 5 secondes, puis prenez-le en main'); setTimeout(() => rafraichir().catch(echec), 400); }, echec) }, 'Essayer sans la sirène')],
    h('section', { class: 'liste' },
      bascule(a.photo, 'Photo du voleur', 'La caméra avant prend trois photos quand la sirène sonne. Elles restent dans Nguba.', oui => appel('photoVoleur', { oui }))),
    a.photos.length > 0 && h('h2', {}, 'Photos prises pendant l\'alarme'),
    a.photos.length > 0 && h('div', { class: 'photos' }, a.photos.map(p => h('figure', {}, h('img', { src: p.image, alt: 'Photo prise par la caméra avant' }), h('figcaption', { class: 'muet' }, quand(p.date))))),
    a.photos.length > 0 && confirmer('Supprimer ces photos', 'Confirmer la suppression', () => appel('photosSupprimer'), 'Photos supprimées', 'danger'),
    h('section', { class: 'carte' }, h('h2', {}, 'À savoir'),
      h('p', { class: 'muet' }, 'Vous avez 10 secondes pour le poser, puis 5 secondes pour le déverrouiller quand vous le reprenez. L\'alarme use un peu plus de batterie et s\'arrête après 12 heures. Un voleur peut encore éteindre le téléphone.')),
  ];
};

/** Interrupteur qui attend la réponse d'Android. */
const bascule = (actif, nom, detail, action) => h('button', { class: 'ligne', role: 'switch', 'aria-checked': String(!!actif), clic: async () => {
  await action(!actif).catch(echec);
  await rafraichir();
} }, h('span', { class: 'texte' }, h('div', { class: 'nom' }, nom), h('div', { class: 'muet' }, detail)), h('span', { class: 'inter' }));

/* ---------- SMS et téléphone perdu ---------- */
VUES.sms = async () => {
  const s = await appel('sms');
  const mot = h('input', { type: 'text', placeholder: 'Votre mot secret', 'aria-label': 'Mot secret', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false' });
  const garder = async m => { await appel('secret', { mot: m }); return m ? 'Mot secret enregistré' : 'Ordres par SMS désactivés'; };
  const ordre = (nom, detail) => h('div', {}, h('p', { class: 'nom' }, nom), h('p', { class: 'muet' }, detail));
  return [
    titre('SMS et téléphone perdu'),
    !s.installe ? h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Installez le module Nguba SMS'),
      h('p', {}, 'Lire les SMS demande un petit module à part, déjà fourni dans Nguba. Il n\'a pas accès à Internet.'),
      h('p', { class: 'muet' }, 'Android vous demandera d\'autoriser Nguba à installer une application, puis de confirmer. Google peut refuser un module qui lit les SMS : tout le reste de Nguba continue alors de marcher.'),
      patient('Installer Nguba SMS', 'Préparation', () => appel('installerModule'), 'fort'))
    : !s.recevoir ? h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Autorisez Nguba SMS'), h('p', {}, 'Le module est installé, mais il ne peut pas encore recevoir les SMS.'),
      h('p', { class: 'muet' }, 'Android refuse souvent au premier essai, car Nguba ne vient pas du Play Store. Nguba SMS vous montre alors comment débloquer ce droit.'),
      h('button', { class: 'btn fort', clic: () => appel('ouvrirModule').catch(echec) }, 'Ouvrir Nguba SMS'))
    : h('section', { class: 'liste' }, bascule(s.alertes, 'Alerter sur les SMS suspects', 'Chaque SMS est vérifié à son arrivée, sans être gardé ni envoyé', oui => appel('smsAlertes', { oui }))),
    s.installe && !s.aJour && h('section', { class: 'carte' }, h('h2', {}, 'Nouvelle version de Nguba SMS'), patient('Mettre à jour le module', 'Préparation', () => appel('installerModule'), 'fort')),
    h('h2', {}, 'Si vous perdez votre téléphone'),
    h('section', { class: 'carte' }, h('h2', {}, 'Mot secret'),
      h('p', {}, s.secret ? 'Un mot secret est enregistré. Envoyez-le depuis un autre téléphone, suivi d\'un ordre :' : 'Choisissez un mot que vous seul connaissez, d\'au moins 8 caractères avec des lettres et des chiffres. Envoyé depuis un autre téléphone, il commande celui-ci :'),
      ordre('Mot secret + alarme', 'La sirène sonne au maximum, même en silencieux, jusqu\'au déverrouillage ou 10 minutes.'),
      ordre('Mot secret + position', s.installe && !s.position ? 'Le droit de lire la position manque dans Nguba SMS.' : 'Le téléphone répond par un SMS avec sa position sur une carte. Cinq réponses par heure au plus.'),
      ordre('Mot secret + stop', 'Arrête la sirène.'),
      h('div', { class: 'champs' }, mot, patient(s.secret ? 'Changer le mot secret' : 'Enregistrer', 'Enregistrement', () => garder(mot.value.trim()), 'fort')),
      s.secret && confirmer('Supprimer le mot secret', 'Confirmer', () => garder(''), 'Ordres par SMS désactivés', 'danger')),
    h('button', { class: 'btn', clic: () => appel('localiser').catch(echec) }, 'Localiser avec Google'),
    s.installe && h('button', { class: 'btn', clic: () => appel('ouvrirModule').catch(echec) }, 'Autorisations de Nguba SMS'),
    h('section', { class: 'carte' }, h('h2', {}, 'À savoir'),
      h('p', { class: 'muet' }, 'Toute personne qui connaît le mot secret peut demander votre position : ne le donnez qu\'à un proche de confiance, et changez-le après usage. Le SMS qui le contient reste visible dans vos messages.'),
      h('p', { class: 'muet' }, 'Ces ordres ne marchent plus si le voleur éteint le téléphone, retire la carte SIM, ou si le téléphone a redémarré sans être déverrouillé. Le service de Google passe par Internet : gardez les deux.')),
  ];
};

/* ---------- appels ---------- */
VUES.appels = async () => {
  const a = await appel('appels'), r = a.regles;
  const lister = (liste, numero, ajouter) => appel('appelsLister', { liste, numero, ajouter });
  const regle = (cle, nom, detail) => bascule(r[cle], nom, detail, oui => appel('appelsRegler', { cle, oui }));
  const carte = (liste, nom, detail, exemple) => {
    const champ = h('input', { type: 'tel', placeholder: exemple, 'aria-label': nom, autocomplete: 'off' });
    return h('section', { class: 'carte' }, h('h2', {}, nom), h('p', { class: 'muet' }, detail),
      r[liste].map(n => h('div', { class: 'cote' }, h('p', {}, n), h('button', { class: 'btn retirer', 'aria-label': `Retirer ${n}`, clic: () => lister(liste, n, false).then(() => dessiner(), echec) }, 'Retirer'))),
      h('div', { class: 'champs' }, champ, patient('Ajouter', 'Ajout', () => lister(liste, champ.value, true))));
  };
  if (!a.possible) return [titre('Appels'), vide('appel', 'Il faut Android 10', 'Avant Android 10, une application ne peut pas filtrer les appels sans remplacer celle du téléphone. Votre application Téléphone permet sans doute de bloquer un numéro : touchez-le dans le journal d\'appels.')];
  return [
    titre('Appels'),
    a.actif ? h('section', { class: 'carte' }, h('div', { class: 'cote' }, h('span', { class: 'vignette ok' }, icone('ok')), h('div', {}, h('h2', {}, 'Filtrage actif'), h('p', { class: 'muet' }, 'Vos contacts passent toujours. Les numéros courts aussi, comme les secours.'))))
      : h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Filtrage arrêté'), h('p', {}, 'Android va vous demander de choisir Nguba pour identifier les appels indésirables. Nguba ne lit ni vos contacts, ni votre journal d\'appels.'),
        h('button', { class: 'btn fort', clic: () => appel('appelsActiver').catch(echec) }, 'Activer')),
    h('h2', {}, 'Refuser'),
    h('section', { class: 'liste' },
      regle('hidden', 'Les numéros masqués', 'Ceux qui cachent leur numéro'),
      regle('foreign', 'Les numéros d\'un autre pays', 'Sauf vos contacts et votre liste blanche'),
      regle('unknown', 'Tous les inconnus', 'Attention : un livreur ou un hôpital absent de vos contacts sera aussi refusé')),
    carte('blocked', 'Liste noire', 'Toujours refusés.', '677 00 00 00'),
    carte('prefixes', 'Débuts de numéro', 'Refuse tous les numéros qui commencent ainsi, par exemple +234 pour un pays.', '+234'),
    carte('allowed', 'Liste blanche', 'Toujours acceptés, même si une autre règle les refuse.', '699 00 00 00'),
    a.refuses.length > 0 && h('h2', {}, 'Derniers appels refusés'),
    a.refuses.length > 0 && h('section', { class: 'liste' }, a.refuses.slice(-20).reverse().map(x => h('div', { class: 'ligne' },
      h('span', { class: 'texte' }, h('div', { class: 'nom' }, x.numero || 'Numéro masqué'), h('div', { class: 'muet' }, `${x.raison} · ${quand(x.date)}`)),
      x.numero && h('button', { class: 'btn retirer', 'aria-label': `Accepter ${x.numero}`, clic: () => lister('allowed', x.numero, true).then(() => { bulle('Ajouté à la liste blanche'); dessiner(); }, echec) }, 'Accepter')))),
    h('section', { class: 'carte' }, h('h2', {}, 'À savoir'), h('p', { class: 'muet' }, 'Un numéro bloqué dans la liste noire mais enregistré dans vos contacts passera : Android ne demande pas l\'avis de Nguba pour un contact. Un escroc peut aussi afficher un faux numéro.')),
  ];
};

/* ---------- qui peut voler mes comptes ---------- */
VUES.comptes = async () => {
  const [l, b] = [await appel('comptes'), await appel('banque')];
  const graves = l.filter(x => x.level !== 'info').length;
  return [
    titre('Mes comptes'),
    h('p', { class: 'muet' }, 'Un voleur de comptes a besoin de lire votre écran, vos SMS ou vos notifications. Voici les applications qui en ont le droit.'),
    !graves && vide('ok', 'Rien d\'inquiétant', l.length ? 'Les applications ci-dessous viennent d\'un magasin et n\'ont pas de droits dangereux réunis.' : 'Aucune application ajoutée n\'a ces droits.'),
    l.map(x => h('section', { class: 'carte' },
      h('div', { class: 'cote' }, vignetteApplication(x.package, x.label), h('div', {}, h('h2', {}, brut(x.label)), x.level !== 'info' && h('span', { class: 'puce ' + x.level }, x.level === 'danger' ? 'Dangereux' : 'À vérifier'))),
      h('p', { class: 'muet' }, x.why),
      x.rights.map(d => h('div', { class: 'cote' }, h('p', {}, d.text), h('button', { class: 'btn retirer', 'aria-label': `Retirer à ${x.label} : ${d.text}`, clic: () => {
        bulle(['superposition', 'sms'].includes(d.id) ? 'Coupez ce droit dans l\'écran qui s\'ouvre' : `Cherchez « ${x.label} » dans la liste et coupez-la`);
        appel('retirerDroit', { droit: d.id, paquet: x.package }).catch(echec);
      } }, 'Retirer'))),
      x.level !== 'info' && h('button', { class: 'btn', clic: () => aller('application', x.package) }, 'Voir cette application'))),
    h('h2', {}, 'Quand votre banque est ouverte'),
    h('section', { class: 'liste' }, bascule(b.active, 'Prévenir si une application douteuse peut la recouvrir', b.banques.length ? `Banques reconnues : ${b.banques.join(', ')}` : 'Aucune application de banque ou de mobile money reconnue', oui => appel('regler', { cle: 'alerteBanque', valeur: oui })),
      !b.acces && ligne({ icone: 'info', ton: 'attention', nom: 'Données d\'utilisation', detail: 'Sans cet accès, Nguba ne sait pas quelle application est ouverte', puce: 'À accorder', tonPuce: 'attention', clic: () => appel('autoriser', { quoi: 'utilisation' }).catch(echec) })),
    h('section', { class: 'carte' }, h('h2', {}, 'Comment ça marche'),
      h('p', { class: 'muet' }, 'Android ne laisse personne retirer un droit à votre place : « Retirer » ouvre le bon réglage. Nguba vous prévient dès qu\'une application obtient l\'un de ces droits.')),
  ];
};

VUES.serveurs = async paquet => {
  const a = (await appel('reseau')).applications.find(x => x.package === paquet);
  if (!a) return [titre('Serveurs contactés'), vide('reseau', 'Rien à afficher', 'Cette application n\'a contacté aucun serveur depuis 7 jours.')];
  return [
    titre(a.label || 'Système ou inconnue'),
    h('p', { class: 'muet' }, 'Contacter beaucoup de serveurs est courant : publicité, mesure d\'audience, images. Seuls les serveurs signalés sont inquiétants.'),
    a.package && h('section', { class: 'liste' }, ligne(Object.assign({ icone: 'reseau', nom: 'Accès à Internet', detail: 'Protéger, couper, ou laisser hors protection', clic: () => aller('internet', a) }, puceAcces(a.acces)))),
    h('section', { class: 'liste' }, a.serveurs.sort((x, y) => (y.famille ? 1 : 0) - (x.famille ? 1 : 0)).map(s => ligne({
      icone: s.famille ? 'alerte' : 'reseau', ton: s.famille ? (s.bloque ? 'danger' : 'attention') : '', nom: s.nom,
      clic: s.pub && s.bloque || s.autorise ? () => aller('serveur', { nom: s.nom, pub: true, autorise: s.autorise }) : undefined,
      detail: [s.famille && 'Serveur ' + s.famille.du, s.pub && 'Publicité ou suivi', pluriel(s.fois, 'fois', 'fois'), quand(s.date)].filter(Boolean).join(' · '),
      puce: s.bloque ? 'Bloqué' : undefined, tonPuce: 'ok' }))),
    a.package && h('button', { class: 'btn', clic: () => appel('reglagesApplication', { paquet: a.package }).catch(echec) }, 'Gérer cette application'),
  ];
};

/* ---------- « Suis-je sur écoute ? » ---------- */
const OU_ALLER = { applications: () => { filtre = 'verifier'; aller('applications'); }, micro: () => aller('comportements'), reseau: () => aller('reseau'),
  controle: () => aller('comptes'), invisibles: () => { filtre = 'externe'; aller('applications'); }, systeme: () => aller('telephone') };
const FRAIS = 24 * 3600e3;
VUES.ecoute = async () => {
  const a = etat.avancement;
  if (a.enCours) return [titre('Suis-je sur écoute ?'), heros(), h('p', { class: 'muet' }, 'Nguba compare d\'abord vos applications aux espions connus. Le résultat s\'affichera ici.')];
  const r = await appel('ecoute');
  const ancien = Date.now() - r.date > FRAIS;
  const verifier = h('button', { class: 'btn' + (ancien ? ' fort' : ''), disabled: !etat.noyau, clic: () => analyser(false) }, ancien ? 'Vérifier maintenant' : 'Vérifier de nouveau');
  const TON = { ok: 'ok', attention: 'attention', danger: 'danger', info: '', inconnu: '' };
  const ICONE = { ok: 'ok', attention: 'alerte', danger: 'alerte', info: 'info', inconnu: 'info' };
  const code = (c, nom, detail) => ligne({ icone: 'appel', nom, detail, clic: () => appel('composer', { code: c }).catch(echec) });
  return [
    titre('Suis-je sur écoute ?'),
    h('section', { class: 'carte' + (r.level === 'danger' ? ' avis danger' : r.level === 'attention' ? ' avis' : '') },
      h('div', { class: 'cote' }, h('span', { class: 'vignette ' + TON[r.level] }, icone(ICONE[r.level])), h('h2', {}, r.title)),
      h('p', {}, r.summary), h('p', { class: 'muet' }, r.date ? `Applications vérifiées ${quand(r.date)}` : 'Applications jamais vérifiées'), verifier),
    r.level === 'danger' && h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Votre sécurité d\'abord'),
      h('p', {}, 'Un logiciel espion est souvent installé par un proche. Si vous craignez cette personne, ne supprimez rien tout de suite : demandez conseil à une association d\'aide aux victimes, depuis un autre téléphone.')),
    h('h2', {}, 'Ce que Nguba a vérifié'),
    h('section', { class: 'liste' }, r.checks.map(c => ligne({ icone: ICONE[c.state], ton: TON[c.state], nom: c.title, detail: c.detail, clic: c.state === 'ok' ? undefined : OU_ALLER[c.id] }))),
    h('h2', {}, 'À vérifier vous-même'),
    h('section', { class: 'liste' },
      code('*#21#', 'Vos appels sont-ils renvoyés ?', 'Composez *#21#. Si un numéro inconnu s\'affiche, vos appels partent vers lui.'),
      code('*#62#', 'Et quand vous êtes injoignable ?', 'Composez *#62#. Le numéro affiché est en général celui de votre messagerie vocale.'),
      code('##002#', 'Annuler tous les renvois', 'Composez ##002#. La messagerie vocale peut être à réactiver ensuite auprès de votre opérateur.'),
      ligne({ icone: 'telephone', nom: 'Appareils reliés à vos messageries', detail: 'Dans WhatsApp : Appareils connectés. Dans Telegram : Paramètres, Appareils. Déconnectez ceux que vous ne connaissez pas.' })),
    h('section', { class: 'carte' }, h('h2', {}, 'Ce qu\'aucune application ne peut voir'),
      h('p', {}, 'Une écoute faite chez votre opérateur, une fausse antenne placée près de vous ou un espion très avancé comme Pegasus ne laissent pas de trace visible pour une application. Un résultat sans alerte n\'est donc jamais une garantie. Le code *#21# ne montre que les renvois d\'appel, pas une écoute.'),
      h('p', { class: 'muet' }, 'Pour une conversation sensible, utilisez les appels de Signal ou de WhatsApp plutôt qu\'un appel classique. Gardez Android à jour et redémarrez votre téléphone de temps en temps.'),
      h('p', { class: 'muet' }, 'Contre les fausses antennes, Android 12 et plus permet souvent de couper la 2G dans les réglages de la carte SIM. Vérifiez avant que la 4G passe bien chez vous.'),
      h('button', { class: 'btn', clic: () => appel('ouvrirReglage', { id: 'mobile' }).catch(echec) }, 'Réglages du réseau mobile')),
  ];
};

const TRIS = [
  ['risque', 'Risque', () => 0, null],
  ['date', 'Date', (a, b) => b.maj - a.maj, x => x.maj ? `${x.maj > x.installee ? 'Mise à jour' : 'Installée'} ${quand(x.maj)}` : ''],
  ['taille', 'Taille', (a, b) => b.size - a.size, x => taille(x.size)],
  ['droits', 'Droits', (a, b) => b.permissions.length - a.permissions.length, x => pluriel(x.permissions.length, 'droit sensible', 'droits sensibles')],
];
/** Applications cochées pour une désinstallation groupée ; `null` : pas de choix en cours. */
let choisies = null;
let filtre = 'verifier', recherche = '', tri = 'risque';
VUES.applications = async () => {
  const toutes = (await appel('applications')).sort((a, b) => RANG[b.level] - RANG[a.level] || b.score - a.score || a.label.localeCompare(b.label, 'fr'));
  if (!toutes.length) return [titre('Applications', false), vide('applications', 'Pas encore d\'analyse', 'Lancez une analyse pour voir ce que chaque application peut faire.'), h('button', { class: 'btn fort', clic: () => { aller('accueil'); analyser(false); } }, 'Analyser maintenant')];
  const averifier = x => x.level !== 'sain' && !x.confiance;
  const FILTRES = [
    ['verifier', 'À vérifier', averifier],
    ['installees', 'Installées', x => x.origin !== 'systeme'],
    ['externe', 'Hors magasin', x => x.origin === 'externe'],
    ['controle', 'Droits étendus', x => x.origin !== 'systeme' && x.permissions.some(p => p.group === 'controle')],
    ['systeme', 'Système', x => x.origin === 'systeme'],
  ];
  const zone = h('div', {}), pied = h('div', { class: 'pied' });
  const montrerPied = () => remplacer(pied, ...aplatir(!choisies ? [
    h('div', { class: 'boutons' }, h('button', { class: 'btn', clic: () => { choisies = new Set(); montrer(); } }, 'En choisir plusieurs'), h('button', { class: 'btn', clic: () => aller('historique') }, 'Historique'))] : [
    h('p', { class: 'muet' }, 'Android vous demandera de confirmer pour chaque application.'),
    h('div', { class: 'boutons' }, h('button', { class: 'btn', clic: () => { choisies = null; montrer(); } }, 'Annuler'),
      h('button', { class: 'btn danger', disabled: !choisies.size, clic: () => { const paquets = Array.from(choisies); choisies = null; montrer(); appel('desinstallerPlusieurs', { paquets }).catch(echec); } }, `Désinstaller (${choisies.size})`))]));
  const montrer = () => {
    montrerPied();
    const [, , comparer, mesure] = TRIS.find(x => x[0] === tri);
    const f = FILTRES.find(x => x[0] === filtre)[2];
    const q = recherche.toLowerCase();
    const l = toutes.filter(x => f(x) && (!q || (x.label + ' ' + x.package).toLowerCase().includes(q)) && (!choisies || x.origin !== 'systeme')).sort(comparer);
    remplacer(zone, l.length
      ? h('section', { class: 'liste' }, l.map(x => choisies ? caseApplication(x, mesure, montrerPied) : ligne({
        court: true, vignette: vignetteApplication(x.package, x.label), nom: brut(x.label),
        detail: mesure && mesure(x) ? mesure(x) : x.confiance ? 'Vous lui faites confiance' : x.threats.length ? x.threats[0].name : x.level === 'sain' ? ORIGINES[x.origin] : x.reasons[0].text,
        puce: NIVEAUX[x.level], tonPuce: x.level, clic: () => aller('application', x.package),
      })))
      : filtre === 'verifier' && !q ? vide('ok', 'Aucune application à vérifier', `${pluriel(toutes.length, 'application analysée', 'applications analysées')}.`)
        : vide('info', 'Aucune application', 'Rien ne correspond à ce filtre.'));
  };
  const champ = h('input', { type: 'search', placeholder: 'Chercher une application', 'aria-label': 'Chercher une application' });
  champ.value = recherche;
  champ.addEventListener('input', () => { recherche = champ.value; montrer(); });
  const barre = h('div', { class: 'filtres' }, FILTRES.map(([id, nom, f]) => h('button', {
    'aria-pressed': String(id === filtre),
    clic: ev => { filtre = id; for (const b of barre.children) b.setAttribute('aria-pressed', String(b === ev.currentTarget)); montrer(); },
  }, `${nom} (${toutes.filter(f).length})`)));
  const tris = h('div', { class: 'filtres tris' }, h('span', { class: 'muet' }, 'Trier par'), TRIS.map(([id, nom]) => h('button', {
    'aria-pressed': String(id === tri),
    clic: ev => { tri = id; for (const b of tris.querySelectorAll('button')) b.setAttribute('aria-pressed', String(b === ev.currentTarget)); montrer(); },
  }, nom)));
  montrer();
  return [titre('Applications', false), barre, champ, tris, pied, zone];
};
function caseApplication(x, mesure, change) {
  const b = h('button', { class: 'ligne', role: 'checkbox', 'aria-checked': String(choisies.has(x.package)), clic: () => {
    if (!choisies.delete(x.package)) choisies.add(x.package);
    b.setAttribute('aria-checked', String(choisies.has(x.package)));
    change();
  } }, vignetteApplication(x.package, x.label), h('span', { class: 'texte' }, h('div', { class: 'nom' }, brut(x.label)), h('div', { class: 'muet' }, mesure ? mesure(x) : taille(x.size))),
    h('span', { class: 'case' }, icone('ok')));
  return b;
}

const EVENEMENTS = { installee: ['Installée', 'applications', 'ok'], maj: ['Mise à jour', 'envoi', ''], supprimee: ['Supprimée', 'info', ''] };
const ligneHistorique = x => ligne({ icone: EVENEMENTS[x.genre][1], ton: EVENEMENTS[x.genre][2], nom: brut(x.label),
  detail: [EVENEMENTS[x.genre][0], x.version && 'version ' + x.version.slice(0, 24), x.origine && 'par ' + x.origine, quand(x.date)].filter(Boolean).join(' · '),
  clic: x.genre === 'supprimee' ? undefined : () => aller('application', x.package) });
VUES.historique = async () => {
  const l = (await appel('historique')).sort((a, b) => b.date - a.date);
  return [titre('Historique'), h('p', { class: 'muet' }, 'Installations, mises à jour et suppressions, sans les applications du système. Une suppression est datée du moment où Nguba l\'a remarquée.'),
    l.length ? h('section', { class: 'liste' }, l.slice(0, 200).map(ligneHistorique)) : vide('info', 'Rien pour le moment', 'Les prochains changements apparaîtront ici.')];
};

/** Rapport sur une APK pas encore installée : `x` est le rapport, ou le chemin du fichier. */
VUES.apk = async x => {
  if (typeof x === 'string') {
    try { page().param = x = await appel('rapportApk', { chemin: x }); } catch (e) { return [titre('Avant d\'installer'), vide('info', 'Rapport impossible', e.message)]; }
  }
  const i = x.installee, nom = x.label || x.package;
  const installer = () => appel('installerApk').catch(echec);
  return [
    titre('Avant d\'installer'),
    h('section', { class: 'carte' }, h('h2', {}, nom), h('p', { class: 'muet' }, `Version ${x.version} · ${taille(x.size)}`),
      h('div', { class: 'cote' }, h('span', { class: 'puce ' + (x.level === 'sain' ? '' : x.level) }, x.level === 'sain' ? 'Rien trouvé' : NIVEAUX[x.level]), h('div', {}, barreRisque(x))),
      h('p', {}, {
        malveillant: 'N\'installez pas cette application : elle correspond à une menace connue. Supprimez le fichier.',
        suspect: 'Plusieurs indices inquiétants. Ne l\'installez pas si vous n\'êtes pas certain de son origine.',
        attention: 'Rien de prouvé, mais elle demande des droits puissants. Vérifiez d\'où elle vient.',
        sain: 'Rien de suspect trouvé. Cela ne prouve pas qu\'elle est sans danger : préférez toujours le magasin d\'applications ou le site officiel.',
      }[x.level])),
    i && (i.autreSignature
      ? h('section', { class: 'carte avis danger' }, h('h2', {}, icone('alerte'), 'Ce n\'est pas le même auteur'), h('p', {}, `${i.nom} est déjà installée, avec une autre signature. C'est peut-être une copie. Ne désinstallez pas la vraie pour mettre celle-ci.`))
      : h('p', { class: 'muet' }, `${i.nom} est déjà installée, en version ${i.version}.`)),
    x.threats.length > 0 && h('section', { class: 'carte' }, h('h2', {}, 'Menaces reconnues'), x.threats.map(t => h('div', {}, h('div', { class: 'nom' }, t.name), h('p', { class: 'muet' }, t.detail)))),
    x.reasons.some(r => r.points > 0) && h('section', { class: 'carte' }, h('h2', {}, 'Ce qui a été relevé'), x.reasons.filter(r => r.points > 0).map(r => h('p', {}, r.text))),
    h('section', { class: 'carte' }, h('h2', {}, 'Ce qu\'elle pourra demander'),
      x.permissions.length ? h('div', { class: 'droits' }, x.permissions.map(p => h('span', {}, p.label))) : h('p', { class: 'muet' }, 'Aucun droit sensible.')),
    x.level === 'sain' || x.level === 'attention' ? h('button', { class: 'btn fort', clic: installer }, 'Continuer l\'installation')
      : x.level === 'suspect' && confirmer('Installer malgré tout', 'Confirmer l\'installation', installer, 'Android prend la suite', 'danger'),
    x.path && RANG[x.level] > 1 && h('button', { class: 'btn fort', clic: async () => {
      try { await appel('isoler', { chemin: x.path, motif: nom }); bulle('Fichier mis en quarantaine'); nguba.reculer(); } catch (e) { echec(e); }
    } }, 'Mettre en quarantaine'),
    h('section', { class: 'carte' }, h('h2', {}, 'Informations techniques'), h('p', { class: 'technique' }, x.package), h('p', { class: 'technique' }, `SHA-256 ${x.sha256}`), x.signers.map(s => h('p', { class: 'technique' }, `Certificat ${s}`))),
  ];
};

VUES.application = async paquet => {
  const x = (await appel('applications')).find(a => a.package === paquet);
  if (!x) return [titre('Application'), vide('ok', 'Application supprimée', 'Elle n\'est plus sur ce téléphone.')];
  const espion = x.threats.some(t => t.kind === 'espion') || x.reasons.some(r => /logiciel espion |peut suivre ce téléphone/.test(r.text));
  const test = x.threats.length > 0 && x.threats.every(t => t.kind === 'test');
  return [
    titre('Détails'),
    h('section', { class: 'carte' },
      h('div', { class: 'cote' }, vignetteApplication(x.package, x.label), h('div', {}, h('h2', {}, brut(x.label)), h('p', { class: 'muet' }, `${ORIGINES[x.origin]} · ${taille(x.size)}`)), ),
      h('div', { class: 'cote' }, h('span', { class: 'puce ' + x.level }, NIVEAUX[x.level]), h('div', {}, barreRisque(x))),
      h('p', { class: 'muet' }, test ? 'C\'est un fichier de test antivirus, sans danger.' : {
        malveillant: 'Cette application correspond à une menace connue. Désinstallez-la.',
        suspect: 'Aucune menace connue, mais plusieurs indices inquiétants. Désinstallez-la si vous ne savez pas d\'où elle vient.',
        attention: 'Rien de prouvé. Vérifiez que vous avez bien voulu installer cette application et lui donner ces droits.',
        sain: 'Rien à signaler.',
      }[x.level])),
    espion && x.origin !== 'systeme' && h('section', { class: 'carte avis danger' }, h('h2', {}, icone('alerte'), 'Avant de la supprimer'),
      h('p', {}, 'Un logiciel espion est souvent installé par un proche. Sa suppression peut alerter cette personne. Si vous craignez pour votre sécurité, demandez d\'abord conseil à une association d\'aide aux victimes, depuis un autre téléphone.')),
    x.threats.length > 0 && h('section', { class: 'carte' }, h('h2', {}, 'Menaces reconnues'), x.threats.map(t => h('div', {}, h('div', { class: 'nom' }, t.name), h('p', { class: 'muet' }, t.detail)))),
    x.reasons.length > 0 && h('section', { class: 'carte' }, h('h2', {}, 'Pourquoi cette note'),
      x.reasons.map(r => h('div', { class: 'raison' }, h('b', { class: r.points < 0 ? 'bon' : '' }, (r.points > 0 ? '+' : '−') + Math.abs(r.points)), h('span', {}, r.text)))),
    h('section', { class: 'carte' }, h('h2', {}, 'Ce qu\'elle peut demander'),
      x.permissions.length ? h('div', { class: 'droits' }, x.permissions.map(p => h('span', {}, p.label))) : h('p', { class: 'muet' }, 'Aucun droit sensible.')),
    x.origin !== 'systeme' && h('button', { class: 'btn ' + (RANG[x.level] > 1 ? 'fort' : 'danger'), clic: () => appel('desinstaller', { paquet }).catch(echec) }, 'Désinstaller'),
    h('div', { class: 'boutons' },
      h('button', { class: 'btn', clic: () => appel('reglagesApplication', { paquet }).catch(echec) }, 'Gérer ses droits'),
      (x.level === 'attention' || x.level === 'suspect') && h('button', { class: 'btn', clic: async () => { await appel('confiance', { paquet, oui: !x.confiance }).catch(echec); await rafraichir(); } }, x.confiance ? 'Ne plus faire confiance' : 'Je la connais')),
    h('section', { class: 'liste' }, ligne({ icone: 'reseau', nom: 'Accès à Internet', detail: 'Protéger, couper, ou laisser hors protection', clic: () => aller('internet', { package: x.package, label: x.label }) })),
    h('section', { class: 'carte' }, h('h2', {}, 'Informations techniques'),
      h('p', { class: 'technique' }, `${x.package} ${x.version}`), h('p', { class: 'technique' }, `SHA-256 ${x.sha256}`),
      x.signers.map(s => h('p', { class: 'technique' }, `Certificat ${s}`)), h('p', { class: 'technique' }, `Android visé : API ${x.target_sdk} · ${pluriel(x.scanned, 'élément analysé', 'éléments analysés')}`)),
  ];
};
function barreRisque(x) {
  const i = h('i', { class: x.level });
  i.style.width = Math.max(3, x.score) + '%';
  return h('div', {}, h('div', { class: 'jauge', role: 'img', 'aria-label': `Risque ${x.score} sur 100` }, i), h('div', { class: 'muet' }, `Risque : ${x.score} sur 100`));
}

const carteFichier = f => h('section', { class: 'carte' },
  h('div', { class: 'cote' }, h('span', { class: 'vignette ' + (f.level === 'malveillant' ? 'danger' : 'attention') }, icone('fichiers')),
    h('div', {}, h('h2', {}, brut(f.name)), h('p', { class: 'muet' }, `${f.title} · ${taille(f.size)}`))),
  h('div', {}, f.details.slice(0, 5).map(d => h('p', { class: 'muet' }, d))),
  f.path && h('p', { class: 'technique' }, f.path),
  f.path && h('button', { class: 'btn fort', clic: async () => {
    try { await appel('isoler', { chemin: f.path, motif: f.title }); bulle('Fichier mis en quarantaine'); } catch (e) { echec(e); }
    await rafraichir();
  } }, 'Mettre en quarantaine'));

VUES.fichiers = async () => {
  const l = await appel('fichiers');
  const acces = etat.autorisations.fichiers;
  return [
    titre('Fichiers', false),
    !acces && h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Accès aux fichiers non accordé'),
      h('p', {}, 'Accordez-le pour vérifier vos téléchargements et votre stockage.'),
      h('button', { class: 'btn', clic: () => appel('autoriser', { quoi: 'fichiers' }).catch(echec) }, 'Autoriser')),
    l.length ? l.map(carteFichier) : acces && vide('ok', 'Aucun fichier signalé', 'Vos téléchargements sont vérifiés dès leur arrivée. L\'analyse complète vérifie tout le stockage.'),
    h('section', { class: 'liste' },
      ligne({ icone: 'fichiers', nom: 'Vérifier un fichier', detail: 'Pièce jointe, document ou APK de votre choix', clic: () => appel('choisirFichier').catch(echec) }),
      ligne({ icone: 'coffre', nom: 'Quarantaine', detail: 'Restaurer ou supprimer', clic: () => aller('quarantaine') })),
  ];
};

VUES.verification = async r => [
  titre('Fichier vérifié'),
  !r ? h('div', { class: 'carte' }, h('p', {}, 'Analyse du fichier en cours.'))
    : r.erreur ? h('section', { class: 'carte avis' }, h('h2', {}, icone('alerte'), 'Fichier illisible'), h('p', {}, r.erreur))
      : r.level === 'sain' ? vide('ok', r.name, 'Rien à signaler dans ce fichier.')
        : [carteFichier(r), h('p', { class: 'muet' }, 'N\'ouvrez pas ce fichier et supprimez-le.')],
];

VUES.quarantaine = async () => {
  const l = await appel('quarantaine');
  return [titre('Quarantaine'), l.length ? l.sort((a, b) => b.quarantined_at - a.quarantined_at).map(q => h('section', { class: 'carte' },
    h('h2', {}, q.original_path.split('/').pop()), h('p', { class: 'muet' }, `${q.rules.join(', ')} · ${taille(q.size)} · ${quand(q.quarantined_at * 1000)}`), h('p', { class: 'technique' }, q.original_path),
    h('div', { class: 'boutons' }, confirmer('Restaurer', 'Restaurer quand même', () => appel('restaurer', { id: q.id }), 'Fichier restauré'),
      confirmer('Supprimer', 'Confirmer', () => appel('supprimer', { id: q.id }), 'Fichier supprimé', 'danger'))))
    : vide('coffre', 'La quarantaine est vide', 'Un fichier mis en quarantaine ne peut plus s\'ouvrir. Vous pourrez le restaurer ou le supprimer ici.')];
};
/** Bouton qui demande un second appui. */
function confirmer(texte, sur, action, fait, ton = '') {
  let sure = false;
  const b = h('button', { class: 'btn ' + ton, clic: async () => {
    if (!sure) { sure = true; ecrire(b, sur); setTimeout(() => { sure = false; ecrire(b, texte); }, 4000); return; }
    try { const m = await action(); bulle(typeof m === 'string' ? m : fait); } catch (e) { echec(e); }
    await rafraichir();
  } }, texte);
  return b;
}

VUES.telephone = async () => {
  const b = await appel('bilan');
  const soucis = b.checks.filter(c => c.state === 'attention' || c.state === 'danger').length;
  const PHRASES = { A: 'Très bien réglé', B: 'Bien réglé', C: 'Des réglages à revoir', D: 'Plusieurs points faibles', E: 'Téléphone exposé' };
  return [
    titre('Téléphone', false),
    h('section', { class: 'carte cote' }, h('div', { class: 'note ' + b.grade }, b.grade),
      h('div', {}, h('h2', {}, PHRASES[b.grade]), h('p', { class: 'muet' }, `${b.score} sur 100 · ${soucis ? pluriel(soucis, 'point') + ' à corriger' : 'rien à corriger'}`))),
    courbe(b.courbe || []),
    h('section', { class: 'liste' }, b.checks.map(c => {
      const mal = c.state === 'attention' || c.state === 'danger';
      return ligne({ icone: mal ? 'alerte' : c.state === 'ok' ? 'ok' : 'info', ton: c.state === 'inconnu' ? '' : c.state, nom: c.title, detail: c.advice, clic: !mal ? undefined : () => guideDe(c.id) ? aller('guide', c.id) : appel('ouvrirReglage', { id: c.id }).catch(echec) });
    })),
  ];
};

/** Courbe de la note, un point par jour ; un appui sur la courbe donne la valeur du jour. */
function courbe(points) {
  if (points.length < 2) return h('p', { class: 'muet' }, 'La courbe de votre note apparaîtra ici dès le deuxième jour.');
  const L = 320, H = 120, G = 28, D = 34, HAUT = 10, BAS = 20;
  const jour = p => Date.parse(p.jour + 'T12:00:00');
  const debut = jour(points[0]), fin = jour(points[points.length - 1]);
  const px = p => G + (jour(p) - debut) / (fin - debut) * (L - G - D);
  const py = s => HAUT + (100 - s) / 100 * (H - HAUT - BAS);
  const date = p => new Date(jour(p)).toLocaleDateString(lieu(), { day: 'numeric', month: 'short' });
  const el = (nom, attrs, texte) => {
    const e = document.createElementNS('http://www.w3.org/2000/svg', nom);
    for (const k of Object.keys(attrs)) e.setAttribute(k, attrs[k]);
    if (texte !== undefined) ecrire(e, String(texte));
    return e;
  };
  const der = points[points.length - 1];
  const svg = h('svg', { viewBox: `0 0 ${L} ${H}`, class: 'courbe', role: 'img', 'aria-label': `Note de ${points[0].score} le ${date(points[0])} à ${der.score} le ${date(der)}` });
  for (const s of [0, 50, 100]) svg.append(el('line', { class: 'repere', x1: G, x2: L - D, y1: py(s), y2: py(s) }), el('text', { x: G - 6, y: py(s) + 3.5, 'text-anchor': 'end' }, s));
  svg.append(el('text', { x: G, y: H - 4 }, date(points[0])), el('text', { x: L - D, y: H - 4, 'text-anchor': 'end' }, date(der)));
  svg.append(el('path', { class: 'trace', d: points.map((p, i) => `${i ? 'L' : 'M'}${px(p).toFixed(1)} ${py(p.score).toFixed(1)}`).join(' ') }));
  const fil = el('line', { class: 'fil', y1: HAUT, y2: H - BAS }), rond = el('circle', { r: 4.5 });
  const etiquette = el('text', { class: 'valeur', x: L - D + 9 }, der.score);
  const lecture = h('p', { class: 'muet' });
  const montrer = (p, suivi) => {
    rond.setAttribute('cx', px(p)); rond.setAttribute('cy', py(p.score));
    fil.setAttribute('x1', px(p)); fil.setAttribute('x2', px(p));
    fil.style.display = suivi ? '' : 'none';
    etiquette.setAttribute('y', py(p.score) + 4); etiquette.textContent = p.score;
    ecrire(lecture, suivi ? `${date(p)} : ${p.score} sur 100` : 'Touchez la courbe pour lire un jour.');
  };
  svg.append(fil, rond, etiquette);
  const suivre = ev => {
    const r = svg.getBoundingClientRect(), x = (ev.clientX - r.left) / r.width * L;
    montrer(points.reduce((a, b) => Math.abs(px(b) - x) < Math.abs(px(a) - x) ? b : a), true);
  };
  svg.addEventListener('click', suivre);
  svg.addEventListener('pointermove', suivre);
  montrer(der, false);
  return h('section', { class: 'carte' }, h('h2', {}, 'Votre note dans le temps'), svg, lecture);
}

VUES.reglages = async () => {
  const r = etat.reglages, a = etat.autorisations, n = etat.noyau;
  const inter = (cle, nom, detail) => h('button', { class: 'ligne', role: 'switch', 'aria-checked': String(r[cle]), clic: async () => {
    await appel('regler', { cle, valeur: !r[cle] }).catch(echec);
    setTimeout(rafraichir, 800);
    await rafraichir();
  } }, h('span', { class: 'texte' }, h('div', { class: 'nom' }, nom), h('div', { class: 'muet' }, detail)), h('span', { class: 'inter' }));
  const droit = (quoi, nom, detail) => ligne({ icone: a[quoi] ? 'ok' : 'info', ton: a[quoi] ? 'ok' : 'attention', nom, detail, puce: a[quoi] ? 'Accordé' : 'À accorder', tonPuce: a[quoi] ? 'ok' : 'attention', clic: () => appel('autoriser', { quoi }).catch(echec) });
  const maj = h('button', { class: 'btn', disabled: !n, clic: async () => {
    maj.disabled = true;
    ecrire(maj, 'Recherche en cours');
    try { bulle(await appel('majSignatures')); } catch (e) { bulle('Mise à jour impossible : ' + e.message); }
    await rafraichir();
  } }, 'Mettre à jour maintenant');
  return [
    titre('Réglages', false),
    h('h2', {}, 'Protection'),
    h('section', { class: 'liste' },
      inter('garde', 'Surveiller les installations', 'Chaque application est analysée dès son arrivée'),
      inter('telechargements', 'Surveiller les fichiers reçus', 'Téléchargements, WhatsApp, Telegram, Bluetooth, Xender et clés USB lisibles. Demande l\'accès aux fichiers'),
      inter('comportements', 'Surveiller les comportements', 'Caméra, micro, nouveaux droits et envois de données'),
      inter('reseau', 'Protection réseau', 'Bloque les espions et les sites d\'arnaque connus, et montre qui contacte quel serveur. Utilise le VPN du téléphone, sans rien envoyer ailleurs'),
      inter('pubs', 'Bloquer les publicités et les traqueurs', 'Avec la protection réseau, dans toutes les applications'),
      inter('nuit', 'Analyse complète la nuit', 'Entre 23 h et 6 h, seulement si le téléphone est en charge'),
      inter('economie', 'Ménager la batterie', 'Sous 20 % de batterie, Nguba espace ses relevés'),
      inter('majAuto', 'Mise à jour automatique', 'Les listes de menaces, une fois par jour'),
      ligne({ icone: 'cadenas', ton: etat.maximale ? 'ok' : '', nom: 'Sécurité maximale', detail: etat.maximale ? 'En marche' : 'Tout activer d\'un coup', clic: () => aller('maximale') }),
      ligne({ icone: 'cle', nom: 'Contrôler Nguba', detail: 'Vérifier que cette application n\'a pas été modifiée', clic: () => aller('controle') })),
    h('h2', {}, 'Listes de menaces'),
    h('section', { class: 'carte' }, n
      ? h('p', {}, `${nombre(n.rules)} règles du ${versionDate(n.rules_version)}, ${n.families} familles d'applications malveillantes et espionnes du ${versionDate(n.families_version)}, ${nombre(n.sites)} sites d\'arnaque du ${versionDate(n.sites_version)}.`) : h('p', {}, 'Chargement'),
      h('p', { class: 'muet' }, etat.derniereMaj ? `Dernière vérification ${quand(etat.derniereMaj)}` : 'Jamais vérifiées depuis l\'installation'), maj),
    h('h2', {}, 'Autorisations'),
    h('section', { class: 'liste' },
      droit('fichiers', 'Accès aux fichiers', 'Pour analyser le stockage'),
      droit('utilisation', 'Données d\'utilisation', 'Pour savoir qui utilise la caméra et le micro'),
      droit('notifications', 'Notifications', 'Pour vous prévenir'),
      droit('batterie', 'Fonctionner sans restriction', 'Évite que le téléphone coupe la surveillance pour économiser la batterie')),
    h('h2', {}, 'Affichage'),
    h('section', { class: 'liste' },
      inter('simple', 'Affichage simple', 'Un accueil avec l\'essentiel et de gros boutons'),
      ligne({ icone: 'accueil', nom: 'Personnaliser l\'accueil', detail: 'Choisir ce qui s\'y trouve, et dans quel ordre', clic: () => aller('personnaliser') })),
    h('h3', {}, 'Taille du texte'),
    choix(TAILLES, r.taille, v => regler('taille', v)),
    h('h3', {}, 'Langue'),
    choix([['auto', 'Celle du téléphone'], ['fr', 'Français'], ['en', 'English']], r.langue, v => regler('langue', v)),
    h('h3', {}, 'Couleurs'),
    h('div', { class: 'themes' }, [['auto', 'Automatique'], ['clair', 'Clair'], ['cobalt', 'Cobalt'], ['violet', 'Graphite'], ['contraste', 'Contraste fort']].map(([id, nom]) => h('button', { class: id, 'aria-pressed': String(r.theme === id), clic: () => regler('theme', id) }, h('i', {}), nom))),
    h('h2', {}, 'Aide'),
    h('section', { class: 'liste' },
      ligne({ icone: 'aide', nom: 'Aide', detail: 'Questions, mots difficiles et marches à suivre', clic: () => aller('aide') }),
      ligne({ icone: 'reglages', nom: 'Diagnostic', detail: 'Vérifier que Nguba marche bien sur ce téléphone', clic: () => aller('diagnostic') }),
      ligne({ icone: 'cadenas', nom: 'Vie privée', detail: 'Ce que Nguba lit, garde et envoie', clic: () => aller('confidentialite') })),
    h('h2', {}, 'À propos'),
    h('section', { class: 'carte' },
      h('div', { class: 'marque' }, h('img', { src: 'logo.svg', alt: '' }), 'NGUBA'),
      h('p', {}, `Version ${etat.version}. Créé par METSIEM Éric Gabriel. Licence Apache 2.0.`),
      h('p', { class: 'muet' }, 'Tout est analysé sur ce téléphone : aucune application, aucun fichier et aucun résultat n\'est envoyé. Nguba se connecte seulement pour télécharger les listes de menaces et tester votre réseau. Sa protection réseau transmet les questions de vos applications aux serveurs de noms de votre réseau, comme sans elle.'),
      h('p', { class: 'muet' }, 'Avec YARA-X (VirusTotal, BSD), les règles de ReversingLabs (MIT), de Telekom Security (MIT), Volexity et WithSecure (BSD), Sekoia.io (DRL 1.1), les listes d\'Echap (CC BY 4.0), ESET (BSD), MVT (MIT), Amnesty International (CC BY 2.0) et PRODAFT (MIT), les sites d\'arnaque de Phishing.Database (MIT), les serveurs de publicité d\'AdAway (CC BY 3.0, liste modifiée), d\'Anudeep ND et de Steven Black (MIT) et des modèles entraînés sur EMBER2024 (Apache 2.0) et SOREL-20M, utilisé avec l\'autorisation écrite de Sophos Limited. Sophos est une marque déposée de Sophos Limited.')),
  ];
};

/* ---------- urgence ---------- */
VUES.urgence = async () => {
  const u = await appel('urgence'), a = etat.avancement;
  if (!u.depuis) return [
    titre('Urgence'),
    h('p', {}, 'Pour un téléphone qui agit tout seul, un code donné à un escroc, ou une application étrange.'),
    h('section', { class: 'carte' }, h('h2', {}, 'Ce bouton va'),
      h('p', {}, '1. Couper Internet pour toutes les applications, sauf Nguba. Les appels et les SMS marchent toujours.'), h('p', {}, '2. Analyser tout le téléphone.'), h('p', {}, '3. Vous guider pas à pas.'),
      h('button', { class: 'btn fort', disabled: !etat.noyau, clic: () => appel('urgenceCommencer').catch(echec) }, 'Couper Internet et tout analyser')),
    h('p', { class: 'muet' }, 'Vous pourrez rétablir Internet à tout moment. Android peut vous demander d\'accepter un VPN : il reste dans votre téléphone et sert seulement à la coupure.'),
    h('button', { class: 'btn', clic: () => appel('ouvrirReglage', { id: 'avion' }).catch(echec) }, 'Mode avion (coupe aussi les appels)'),
  ];
  let numero = 0;
  const etape = (id, nom, detail, ...boutons) => {
    const fait = u.etapes.indexOf(id) >= 0;
    return h('section', { class: 'carte' + (fait ? ' faite' : '') },
      h('button', { class: 'cote', role: 'checkbox', 'aria-checked': String(fait), clic: async () => { await appel('urgenceEtape', { id, fait: !fait }).catch(echec); await dessiner(); } }, h('span', { class: 'case' }, icone('ok')), h('h2', {}, `${++numero}. ${nom}`)),
      !fait && h('p', { class: 'muet' }, detail), !fait && boutons);
  };
  const bouton = (nom, clic, ton = '') => h('button', { class: 'btn ' + ton, clic }, nom);
  const composer = code => () => appel('composer', { code }).catch(echec);
  return [
    titre('Urgence'),
    u.coupure ? h('section', { class: 'carte avis danger' }, h('h2', {}, icone('alerte'), 'Internet est coupé'), h('p', {}, `Depuis ${quand(u.depuis).replace(/^il y a /, '')}. Les appels et les SMS marchent toujours.`))
      : h('section', { class: 'carte avis' }, h('h2', {}, icone('alerte'), 'Internet n\'est pas encore coupé'), h('p', {}, 'Si ce message reste, un autre VPN bloque la coupure : utilisez le mode avion.'), bouton('Mode avion', () => appel('ouvrirReglage', { id: 'avion' }).catch(echec))),
    etape('banque', 'Prévenez votre banque', 'Si vous avez donné un code ou si de l\'argent est parti, appelez tout de suite votre banque et votre opérateur de mobile money : demandez-leur de bloquer le compte. Prenez leur numéro sur votre carte ou un ancien relevé, jamais dans un message reçu.'),
    etape('analyse', 'Regardez le résultat de l\'analyse', a.enCours ? `Analyse en cours : ${a.total ? `${a.fait} sur ${a.total} applications` : a.etape}.` : etat.alertes ? `${pluriel(etat.alertes, 'élément')} à vérifier. Désinstallez ce que vous ne connaissez pas.` : 'Rien de suspect trouvé. Cela ne prouve pas que le téléphone est sain : continuez les étapes.',
      !a.enCours && etat.alertes > 0 && bouton('Voir les alertes', () => { filtre = 'verifier'; aller(alertesDe('applications') ? 'applications' : 'fichiers'); }, 'fort')),
    etape('droits', 'Retirez les droits dangereux', 'Voyez quelles applications peuvent lire votre écran, vos SMS ou vos notifications.', bouton('Voir ces applications', () => aller('comptes'))),
    etape('renvois', 'Arrêtez les renvois d\'appel', 'Un voleur peut recevoir vos appels et vos codes à votre place. Nguba prépare le code, vous appuyez sur « Appeler ».', h('div', { class: 'boutons' }, bouton('Voir les renvois', composer('*#21#')), bouton('Tout annuler', composer('##002#')))),
    etape('mots', 'Changez vos mots de passe', 'Depuis un autre téléphone ou un ordinateur, pas depuis celui-ci. Commencez par votre e-mail : il permet de changer tous les autres. Puis la banque et les réseaux sociaux.'),
    etape('preuves', 'Gardez les preuves', 'Notez les numéros, les heures et les montants, et gardez les messages reçus. Ils servent à votre banque et à la police.'),
    h('section', { class: 'carte' }, h('h2', {}, 'Pour finir'), h('p', { class: 'muet' }, 'Rétablissez Internet quand les applications dangereuses sont parties. Ouvrez ensuite WhatsApp, Réglages, « Appareils connectés », et déconnectez tout ce que vous ne reconnaissez pas.'),
      confirmer('Rétablir Internet', a.enCours ? 'L\'analyse n\'est pas finie : rétablir ?' : 'Confirmer', () => appel('urgenceFinir'), 'Internet est rétabli', 'fort')),
  ];
};

VUES.maximale = async () => [
  titre('Sécurité maximale'),
  etat.maximale
    ? h('section', { class: 'carte' }, h('div', { class: 'cote' }, h('span', { class: 'vignette ok' }, icone('ok')), h('div', {}, h('h2', {}, 'Tout est en marche'), h('p', { class: 'muet' }, 'Vos réglages d\'avant reviendront quand vous l\'arrêterez.'))),
      h('button', { class: 'btn', clic: async () => { await appel('maximale', { oui: false }).catch(echec); setTimeout(() => rafraichir().catch(echec), 500); } }, 'Revenir à mes réglages'))
    : h('section', { class: 'carte' }, h('p', {}, 'Pour un voyage, un réseau inconnu ou un doute sur votre téléphone.'), h('button', { class: 'btn fort', disabled: !etat.noyau, clic: () => appel('maximale', { oui: true }).catch(echec) }, 'Activer')),
  etat.maximale && !etat.reseauActif && etat.urgence === 0 && h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Protection réseau en attente'), h('p', {}, 'Elle démarre, ou quelque chose l\'empêche.'), h('button', { class: 'btn', clic: () => aller('reseau') }, 'Voir le réseau')),
  h('section', { class: 'carte' }, h('h2', {}, 'Ce que ce mode ajoute'),
    ['Toutes les surveillances en marche, même quand la batterie est faible', 'Espions, virus, arnaques, publicités, traqueurs et outils de suivi bloqués', 'Applications suspectes privées d\'Internet, sauf celles que vous connaissez', 'Alerte quand votre banque s\'ouvre près d\'une application douteuse'].map(t => h('p', {}, t))),
  h('p', { class: 'muet' }, 'La batterie se vide un peu plus vite, et certains sites ou jeux peuvent moins bien marcher. Aucun mode ne rend un téléphone impossible à pirater.'),
];

/* ---------- SOS ---------- */
VUES.sos = async () => {
  const s = await appel('sos');
  if (s.reste || s.envoi) setTimeout(() => { if (page().vue === 'sos') dessiner(); }, 400);
  const nom = x => x.nom || x.numero;
  const partir = h('button', { class: 'btn alarme', clic: async () => { partir.disabled = true; await appel('sosLancer').catch(echec); await dessiner(); } }, 'Envoyer un SOS');
  return [
    titre('SOS'),
    s.reste > 0 ? h('section', { class: 'carte avis danger' }, h('h2', {}, icone('alerte'), `Envoi dans ${Math.ceil(s.reste / 1000)} s`), h('button', { class: 'btn', clic: async () => { await appel('sosAnnuler').catch(echec); bulle('SOS annulé'); await dessiner(); } }, 'Annuler'))
      : s.proches.length > 0 && partir,
    s.resultats.length > 0 && h('section', { class: 'liste' }, s.resultats.map(x => ligne({ icone: x.envoye ? 'ok' : x.envoye === false ? 'alerte' : 'message', ton: x.envoye ? 'ok' : x.envoye === false ? 'danger' : '', nom: nom(x), detail: x.envoye ? 'SMS parti' : x.envoye === false ? `Non envoyé. ${x.detail}` : 'Envoi en cours' }))),
    s.proches.length > 0 && !s.direct && h('section', { class: 'carte avis' }, h('h2', {}, icone('info'), 'Envoi en deux gestes'), h('p', {}, 'Sans le module Nguba SMS, votre application de messages s\'ouvrira avec le texte prêt, sans votre position : vous toucherez « Envoyer ».'), h('button', { class: 'btn', clic: () => aller('sms') }, 'Installer ou autoriser le module')),
    h('h2', {}, `Proches prévenus (${s.proches.length} sur ${s.max})`),
    s.proches.length > 0 && h('section', { class: 'liste' }, s.proches.map(x => h('div', { class: 'ligne' }, h('span', { class: 'texte' }, h('div', { class: 'nom' }, brut(nom(x))), x.nom && h('div', { class: 'muet' }, x.numero)),
      h('button', { class: 'btn retirer', 'aria-label': `Retirer ${nom(x)}`, clic: async () => { await appel('sosRetirer', { numero: x.numero }).catch(echec); await rafraichir(); } }, 'Retirer')))),
    s.proches.length < s.max && h('div', { class: 'boutons' }, h('button', { class: 'btn' + (s.proches.length ? '' : ' fort'), clic: () => appel('sosChoisir').catch(echec) }, 'Choisir un contact'), h('button', { class: 'btn', clic: () => aller('sos-numero') }, 'Taper un numéro')),
    h('h2', {}, 'Message'),
    h('section', { class: 'liste' },
      ligne({ icone: 'message', nom: 'Texte envoyé', detail: s.message, clic: () => aller('sos-message', s) }),
      bascule(s.position, 'Joindre ma position', s.module.position ? 'Dernière position connue, puis un second SMS plus précis' : 'Le droit de lire la position manque dans Nguba SMS', oui => appel('sosRegler', { message: s.message, position: oui }))),
    h('section', { class: 'carte' }, h('h2', {}, 'À savoir'), h('p', { class: 'muet' }, 'Chaque SMS est payé par votre crédit, et ne part pas sans réseau mobile. « SMS parti » veut dire que l\'opérateur l\'a pris, pas que votre proche l\'a lu. En danger immédiat, appelez d\'abord les secours.')),
  ];
};
VUES['sos-numero'] = async () => {
  const nom = h('input', { type: 'text', placeholder: 'Nom', 'aria-label': 'Nom', autocomplete: 'off' });
  const numero = h('input', { type: 'tel', placeholder: '+237 6 99 00 00 00', 'aria-label': 'Numéro', autocomplete: 'off' });
  return [titre('Ajouter un proche'), h('section', { class: 'carte' }, h('div', { class: 'champs' }, nom, numero, patient('Ajouter', 'Ajout', async () => { await appel('sosAjouter', { nom: nom.value, numero: numero.value }); nguba.reculer(); return 'Proche ajouté'; }, 'fort'))),
    h('p', { class: 'muet' }, 'Prévenez cette personne : un SOS inattendu ressemble à une arnaque.')];
};
VUES['sos-message'] = async s => {
  const champ = h('textarea', { 'aria-label': 'Message de détresse', maxlength: 200 });
  champ.value = s.message;
  return [titre('Message de détresse'), champ, patient('Enregistrer', 'Enregistrement', async () => { await appel('sosRegler', { message: champ.value, position: s.position }); nguba.reculer(); return 'Message enregistré'; }, 'fort'),
    h('p', { class: 'muet' }, 'Dites qui vous êtes et ce que votre proche doit faire. Laissez vide pour revenir au texte de départ.')];
};

/* ---------- contrôle de Nguba ---------- */
VUES.controle = async () => {
  const c = await appel('controle');
  return [
    titre('Contrôler Nguba'),
    h('section', { class: 'carte' + (c.level === 'danger' ? ' avis danger' : '') }, h('div', { class: 'cote' }, h('span', { class: 'vignette ' + (c.level === 'info' ? 'attention' : c.level) }, icone(c.level === 'ok' ? 'ok' : 'alerte')), h('div', {}, h('h2', {}, c.title), h('p', { class: 'muet' }, c.detail)))),
    h('section', { class: 'carte' }, h('h2', {}, 'Vérifier vous-même'), h('p', { class: 'muet' }, 'Une fausse Nguba bien faite pourrait mentir sur cette page. La preuve la plus solide est de comparer l\'empreinte du fichier que vous avez reçu avec celle du fichier SHA256SUMS.txt donné avec lui.'),
      h('p', {}, 'Empreinte de cette APK (SHA-256)'), h('p', { class: 'technique' }, c.sha256), h('p', {}, 'Certificat'), h('p', { class: 'technique' }, c.cert)),
  ];
};

/* ---------- vie de l'interface ---------- */
async function rafraichir() {
  etat = await appel('etat');
  await redessiner();
}
/** Une page en cours de saisie n'est pas redessinée : le texte tapé serait perdu. */
const redessiner = async () => ['compte', 'principal', 'coffre-autre', 'sos-numero', 'sos-message', 'aide', 'exporter'].includes(page().vue) ? dessinerOnglets() : dessiner();
nguba.evenement = json => {
  const e = JSON.parse(json);
  if (e.nom === 'vue') aller(e.valeur.vue, e.valeur.param === null ? undefined : e.valeur.param);
  else if (e.nom === 'apk') { if (page().vue === 'verification') pile.pop(); aller('apk', e.valeur); }
  else if (e.nom === 'bulle') bulle(e.valeur);
  else if (e.nom === 'message') aller('message', e.valeur);
  else if (e.nom === 'qr') { if (page().vue === 'qr') pile.pop(); aller('qr', e.valeur); }
  else if (e.nom === 'verification') aller('verification');
  else if (e.nom === 'fichier') { if (page().vue === 'verification') page().param = e.valeur; dessiner(); }
  else if (e.nom === 'reprise') { reprise = e.valeur; if (page().vue !== 'sauvegarde') aller('sauvegarde'); else dessiner(true); }
  else if (e.nom === 'retour') rafraichir().catch(echec);
};

/** Suit l'analyse et le démarrage sans redessiner une page qui n'a pas changé. */
async function battement() {
  let attente = 4000;
  try {
    if (!document.hidden) {
      const avant = JSON.stringify(etat);
      const nouveau = await appel('etat');
      const occupe = nouveau.avancement.enCours || !nouveau.noyau;
      if (occupe || nouveau.alarme) attente = 600;
      if (JSON.stringify(nouveau) !== avant) {
        const fini = etat.avancement.enCours && !nouveau.avancement.enCours;
        const a0 = etat.avancement;
        etat = nouveau;
        const seule = JSON.stringify(Object.assign({}, JSON.parse(avant), { avancement: 0 })) === JSON.stringify(Object.assign({}, nouveau, { avancement: 0 })) && a0.enCours && nouveau.avancement.enCours;
        // Pendant une analyse, seul le bouclier change : la place d'un lecteur d'écran est gardée.
        if (seule && page().vue === 'accueil') $('heros').parentNode.replaceChild(heros(), $('heros'));
        else if (page().vue === 'accueil' || ['comportements', 'reseau', 'ecoute', 'comptes', 'alarme', 'urgence', 'maximale'].includes(page().vue) || fini) await redessiner(); else dessinerOnglets();
      }
    }
  } catch (e) { echec(e); }
  setTimeout(battement, attente);
}
window.nguba = nguba;
// Les pages d'aide (aide.js) sont chargées juste après ce fichier.
window.addEventListener('load', () => rafraichir().then(() => {
  if (!etat.visite) aller('visite');
  return appel('pret');
}).then(battement, echec));
