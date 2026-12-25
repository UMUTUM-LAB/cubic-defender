// Relève les textes français de l'application Android (interface, Kotlin, noyau Rust) à traduire.
// Usage : node extraire.js            liste ce qui manque dans anglais.txt, et ce qui n'y sert plus
//         node extraire.js --ecrire   fabrique assets/ui/en.js à partir de anglais.txt
// Une donnée variable s'écrit {1}, {2}… dans l'ordre du français.
const fs = require('fs');
const path = require('path');
const acorn = require('acorn');
const racine = path.resolve(__dirname, '../../..');
const ui = path.join(racine, 'android/app/src/main/assets/ui');
const liste = path.join(__dirname, 'anglais.txt');

/** Vrai pour un texte lu par une personne : une phrase, un mot accentué ou un mot qui commence par une majuscule. */
const lisible = t => /[a-zà-ÿ]{2}/i.test(t.replace(/\{\d+\}/g, '')) && (/[a-zà-ÿ»\d}] .*[a-zà-ÿ{]/i.test(t) || /[à-ÿÀ-Ý]/.test(t) || /^[A-Z][a-zà-ÿ]{2,}/.test(t))
  && !/HTTP\/1/.test(t) && !/^([A-Z][a-z]*){2,}$/.test(t) && !/^[a-z]+([A-Z_.:/-][\w.*:/-]*)+$/.test(t) && !/^(https?|content|package|android|com|M\d)[\w./:]/.test(t) && !/^[\w./-]+\.(kt|rs|js|json|txt|bin|zip|pdf)$/.test(t);
const numeroter = morceaux => morceaux.reduce((a, b, i) => a + (i ? `{${i}}` : '') + b, '');

const trouves = new Map();
const ajouter = (t, ou) => { t = t.trim(); if (lisible(t) && !trouves.has(t)) trouves.set(t, ou); };

function interfaceWeb(nom) {
  const code = fs.readFileSync(path.join(ui, nom), 'utf8');
  const ou = n => `${nom}:${code.slice(0, n.start).split('\n').length}`;
  const parcourir = n => {
    if (!n || typeof n.type !== 'string') return;
    if (n.type === 'CallExpression') {
      const f = n.callee.name || (n.callee.property && n.callee.property.name);
      if (f === 'pluriel') {
        const [, un, des] = n.arguments;
        for (const [x, s] of [[un, ''], [des || un, des ? '' : 's']]) if (x.type === 'Literal') trouves.set(x.value + s, ou(n));
      }
      if (['appel', 'icone', 'getElementById', 'createElement', 'querySelector', 'querySelectorAll', 'split', 'setProperty', '$', 'toggle', 'add'].includes(f)) { n.arguments.slice(f === 'appel' ? 1 : 9).forEach(parcourir); return; }
    }
    if (n.type === 'Property' && ['class', 'viewBox', 'd', 'role', 'type', 'autocomplete', 'data-etat'].includes(n.key.value || n.key.name)) return;
    if (n.type === 'ExpressionStatement' && n.directive) return;
    if (n.type === 'Literal' && typeof n.value === 'string') ajouter(n.value, ou(n));
    if (n.type === 'TemplateLiteral') ajouter(numeroter(n.quasis.map(q => q.value.cooked)), ou(n));
    for (const k of Object.keys(n)) { const v = n[k]; if (Array.isArray(v)) v.forEach(parcourir); else if (v && typeof v === 'object') parcourir(v); }
  };
  parcourir(acorn.parse(code, { ecmaVersion: 2020 }));
}

/** Chaînes d'un fichier Kotlin ou Rust, commentaires et essais mis à part. */
function code(fichier) {
  const kotlin = fichier.endsWith('.kt');
  let s = fs.readFileSync(fichier, 'utf8');
  if (!kotlin) s = s.replace(/\n#\[cfg\(test\)\]\s*mod [^]*$/, '\n');
  const nom = path.basename(fichier);
  let i = 0, ligne = 1;
  const avancer = n => { for (; n > 0; n--) if (s[i++] === '\n') ligne++; };
  // Lit une chaîne et rend ses morceaux fixes ; les chaînes écrites dans « ${ } » sont relevées à part.
  const chaine = () => {
    const debut = ligne, morceaux = [''];
    avancer(1);
    while (i < s.length && s[i] !== '"') {
      if (s[i] === '\\') {
        const c = s[i + 1];
        if (!kotlin && c === '\n') { avancer(2); while (/\s/.test(s[i])) avancer(1); continue; }
        if (c === 'u') { const h = kotlin ? s.slice(i + 2, i + 6) : /\{([0-9a-fA-F]+)\}/.exec(s.slice(i))[1]; morceaux[morceaux.length - 1] += String.fromCodePoint(parseInt(h, 16)); avancer(kotlin ? 6 : h.length + 4); continue; }
        morceaux[morceaux.length - 1] += { n: '\n', t: '\t', r: '\r' }[c] || c;
        avancer(2);
      } else if (kotlin && s[i] === '$' && s[i + 1] === '{') { avancer(2); blocs('}'); morceaux.push(''); }
      else if (kotlin && s[i] === '$' && /[a-z]/i.test(s[i + 1])) { avancer(1 + /^\w+/.exec(s.slice(i + 1))[0].length); morceaux.push(''); }
      else if (!kotlin && s[i] === '{' && s[i + 1] !== '{' && /^\{[\w.]*(:[^}]*)?\}/.test(s.slice(i))) { avancer(/^\{[^}]*\}/.exec(s.slice(i))[0].length); morceaux.push(''); }
      else { morceaux[morceaux.length - 1] += s[i]; avancer(1); }
    }
    avancer(1);
    ajouter(numeroter(morceaux), `${nom}:${debut}`);
  };
  const blocs = fin => {
    let profondeur = 0;
    while (i < s.length) {
      if (s.startsWith('//', i)) { while (i < s.length && s[i] !== '\n') i++; continue; }
      if (s.startsWith('/*', i)) { avancer(s.indexOf('*/', i) + 2 - i); continue; }
      const brute = !kotlin && /^b?r(#*)"/.exec(s.slice(i, i + 6));
      if (brute && !/\w/.test(s[i - 1] || '')) { avancer(s.indexOf('"' + brute[1], i + brute[0].length) + 1 + brute[1].length - i); continue; }
      if (kotlin && s.startsWith('"""', i)) { avancer(s.indexOf('"""', i + 3) + 3 - i); continue; }
      const lettre = /^'(\\u\{?[0-9a-f]+\}?|\\.|[^\\'])'/i.exec(s.slice(i, i + 14));
      if (lettre) { avancer(lettre[0].length); continue; }
      if (s[i] === '"') { chaine(); continue; }
      if (fin && s[i] === '{') profondeur++;
      if (fin && s[i] === fin && profondeur-- === 0) { avancer(1); return; }
      avancer(1);
    }
  };
  blocs(null);
}

for (const f of ['app.js', 'aide.js']) interfaceWeb(f);
for (const d of ['android/app/src/main/java/com/umutumlab/nguba', 'crates/nguba-mobile/src']) for (const f of fs.readdirSync(path.join(racine, d)).sort()) code(path.join(racine, d, f));
for (const f of ['crates/nguba-engine/src/risk.rs', 'android/sms/src/main/java/com/umutumlab/nguba/sms/Envoi.kt']) code(path.join(racine, f));

/* anglais.txt : une ligne « F français », une ligne « A anglais » ; « - français » : à ne pas traduire. */
const lire = t => t.replace(/\\n/g, '\n');
const connus = new Map(), ignores = new Set();
let fr = null;
for (const l of fs.existsSync(liste) ? fs.readFileSync(liste, 'utf8').split('\n') : []) {
  if (l.startsWith('F ')) fr = lire(l.slice(2));
  else if (l.startsWith('A ')) connus.set(fr, lire(l.slice(2)));
  else if (l.startsWith('- ')) ignores.add(lire(l.slice(2)));
}
const trous = t => (t.match(/\{\d+\}/g) || []).sort().join();
let defaut = false;
for (const [a, b] of connus) if (trous(a) !== trous(b)) { defaut = true; console.error('Données variables différentes : ' + a); }
const manquants = [...trouves].filter(([t]) => !connus.has(t) && !ignores.has(t));
if (process.argv.includes('--ecrire')) {
  const textes = {}, modeles = [], faibles = [];
  for (const [a, b] of connus) if (/\{\d+\}/.test(a)) (a.replace(/\{\d+\}/g, '').replace(/[^a-zà-ÿ]/gi, '').length > 4 ? modeles : faibles).push([a, b]); else textes[a] = b;
  // Le modèle le plus précis d'abord.
  const fixe = m => m[0].replace(/\{\d+\}/g, '').length;
  for (const l of [modeles, faibles]) l.sort((a, b) => fixe(b) - fixe(a));
  fs.writeFileSync(path.join(ui, 'en.js'), `/* Fait par tools/mobile/langues/extraire.js à partir de anglais.txt. */\nconst ANGLAIS = ${JSON.stringify({ textes, modeles, faibles })};\n`);
}
for (const [t, ou] of manquants) console.log(`${ou}\t${t.replace(/\n/g, '\\n')}`);
console.error(`${trouves.size} textes, ${connus.size} traduits, ${manquants.length} sans traduction`);
if (process.argv.includes('--inutiles')) for (const t of connus.keys()) if (!trouves.has(t)) console.log('inutile\t' + t.replace(/\n/g, '\\n'));
process.exitCode = manquants.length || defaut ? 1 : 0;
