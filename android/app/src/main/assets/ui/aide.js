'use strict';
/* Visite guidée, aide, diagnostic, export du journal, accueil simple et accueil personnalisé. */

const para = (...t) => t.map(x => h('p', {}, x));
const etapes = l => h('ol', { class: 'etapes' }, l.map(x => h('li', {}, x)));
/** Question qui s'ouvre et se ferme. */
function repliable(question, ...reponse) {
  const corps = h('div', { class: 'reponse', hidden: true }, ...reponse);
  const b = h('button', { class: 'ligne', 'aria-expanded': 'false', clic: () => {
    corps.hidden = !corps.hidden;
    b.setAttribute('aria-expanded', String(!corps.hidden));
  } }, h('span', { class: 'texte nom' }, question), icone('suite'));
  return h('div', { class: 'pli' }, b, corps);
}

/* ---------- accueil simple ---------- */
const accueilSimple = () => [
  h('div', { class: 'tete' }, h('div', { class: 'marque' }, h('img', { src: 'logo.svg', alt: '' }), 'NGUBA')),
  heros(),
  etat.avancement.enCours ? boutonArreter()
    : etat.alertes > 0 ? h('button', { class: 'btn fort gros', clic: () => { filtre = 'verifier'; aller(alertesDe('applications') ? 'applications' : 'fichiers'); } }, icone('alerte'), h('span', {}, 'Voir les alertes'))
    : h('button', { class: 'btn fort gros', disabled: !etat.noyau, clic: () => analyser(false) }, icone('loupe'), h('span', {}, 'Analyser mon téléphone')),
  h('button', { class: 'btn gros', disabled: !etat.noyau, clic: () => aller('message') }, icone('lien'), h('span', {}, 'Vérifier un message')),
  h('button', { class: 'btn gros', disabled: !etat.noyau, clic: () => aller('ecoute') }, icone('oreille'), h('span', {}, 'Suis-je sur écoute ?')),
  h('button', { class: 'btn gros danger', clic: () => aller('urgence') }, icone('alerte'), h('span', {}, etat.urgence > 0 ? 'Internet est coupé : voir les étapes' : 'Urgence')),
  h('button', { class: 'btn gros danger', clic: () => aller('sos') }, icone('message'), h('span', {}, etat.sosPret ? 'SOS' : 'Préparer un SOS')),
  h('button', { class: 'btn gros', clic: () => aller('aide') }, icone('aide'), h('span', {}, 'Aide')),
  h('button', { class: 'btn', clic: () => regler('simple', false) }, 'Voir toutes les fonctions'),
];

/* ---------- accueil personnalisé ---------- */
VUES.personnaliser = async () => {
  const l = tuilesRangees(), caches = cachees();
  const garder = async (ordre, c) => { await appel('accueil', { ordre, caches: c }).catch(echec); await rafraichir(); };
  const ids = l.map(t => t.id);
  const deplacer = (i, pas) => { const o = ids.slice(); o.splice(i + pas, 0, o.splice(i, 1)[0]); return garder(o, caches); };
  return [
    titre('Personnaliser l\'accueil'),
    h('p', { class: 'muet' }, 'L\'analyse, l\'urgence et le SOS restent toujours en haut. Une fonction cachée continue de marcher.'),
    h('section', { class: 'liste' }, l.map((t, i) => {
      const montre = caches.indexOf(t.id) < 0;
      return h('div', { class: 'ligne' },
        h('button', { class: 'rond', disabled: i === 0, 'aria-label': `Monter : ${t.nom}`, clic: () => deplacer(i, -1) }, icone('haut')),
        h('button', { class: 'rond', disabled: i === l.length - 1, 'aria-label': `Descendre : ${t.nom}`, clic: () => deplacer(i, 1) }, icone('bas')),
        h('button', { class: 'montrer', role: 'switch', 'aria-checked': String(montre), clic: () => garder(ids, montre ? caches.concat(t.id) : caches.filter(x => x !== t.id)) },
          h('span', { class: 'texte nom' }, t.nom), h('span', { class: 'inter' })));
    })),
    h('button', { class: 'btn', clic: () => garder([], []) }, 'Remettre comme au départ'),
  ];
};

/* ---------- visite guidée ---------- */
let pas = 0;
const PAS = [
  () => [
    h('h1', {}, 'Bienvenue dans Nguba'),
    ...para('« Nguba » veut dire « bouclier » en duala. L\'application surveille votre téléphone et vous prévient quand quelque chose cloche.',
      'Tout se passe sur votre téléphone : pas de compte, pas de publicité, aucun fichier envoyé.'),
    h('h2', {}, 'Langue'), choix([['fr', 'Français'], ['en', 'English']], etat.langue, v => regler('langue', v)),
    h('h2', {}, 'Taille du texte'), choix(TAILLES, etat.reglages.taille, v => regler('taille', v)),
    h('h2', {}, 'Accueil'), choix([[false, 'Complet'], [true, 'Simple, gros boutons']], etat.reglages.simple, v => regler('simple', v)),
    h('p', { class: 'muet' }, 'Vous pourrez tout changer dans les réglages.'),
  ],
  () => {
    const a = etat.autorisations;
    const droit = (quoi, nom, detail) => ligne({ icone: a[quoi] ? 'ok' : 'info', ton: a[quoi] ? 'ok' : 'attention', nom, detail, puce: a[quoi] ? 'Accordé' : 'À accorder', tonPuce: a[quoi] ? 'ok' : 'attention', clic: () => appel('autoriser', { quoi }).catch(echec) });
    return [
      h('h1', {}, 'Deux autorisations'),
      ...para('Android vous demande votre accord pour chacune. Vous pouvez refuser : Nguba marchera, mais verra moins de choses.'),
      h('section', { class: 'liste' },
        droit('notifications', 'Notifications', 'Pour vous prévenir d\'un danger'),
        droit('fichiers', 'Accès aux fichiers', 'Pour vérifier ce que vous recevez et téléchargez')),
      h('p', { class: 'muet' }, 'Les autres fonctions demandent leur autorisation seulement quand vous les activez.'),
    ];
  },
  () => [
    h('h1', {}, 'Une première analyse'),
    ...para('Nguba compare vos applications et vos fichiers à des virus et à des logiciels espions connus, et regarde ce que chaque application a le droit de faire.',
      '« À surveiller » ne veut pas dire « virus ». Touchez le nom de l\'application : Nguba explique pourquoi, avec des mots simples.'),
    etat.avancement.enCours ? h('p', { class: 'muet' }, 'L\'analyse est en cours. Vous pouvez continuer la visite.')
      : h('button', { class: 'btn', disabled: !etat.noyau, clic: () => analyser(false) }, etat.derniereAnalyse ? 'Refaire une analyse' : 'Lancer l\'analyse maintenant'),
  ],
  () => [
    h('h1', {}, 'Avant de toucher un lien'),
    ...para('Un SMS de la banque, un colis à payer, un gain, un ami qui demande un code : c\'est la méthode la plus courante pour voler.'),
    etapes(['Dans le message, choisissez « Partager », puis « Nguba ».', 'Ou copiez le message, et touchez « Vérifier un message » sur l\'accueil.', 'Lisez les raisons données par Nguba avant de répondre.']),
    ...para('Votre code secret ne se donne à personne, même à quelqu\'un qui dit travailler pour votre banque ou votre opérateur.'),
  ],
  () => [
    h('h1', {}, 'En cas de problème'),
    h('section', { class: 'liste' },
      ligne({ icone: 'alerte', ton: 'danger', nom: 'Urgence', detail: 'Vous pensez être piraté : coupe Internet, analyse tout et vous guide' }),
      ligne({ icone: 'message', ton: 'danger', nom: 'SOS', detail: 'Envoie un SMS avec votre position aux proches que vous avez choisis' }),
      ligne({ icone: 'cloche', nom: 'Alarme antivol', detail: 'Sonne si on prend votre téléphone posé' })),
    ...para('Préparez le SOS dès maintenant : le jour où il faut s\'en servir, il est trop tard pour choisir les numéros.'),
    h('button', { class: 'btn', clic: () => aller('sos') }, etat.sosPret ? 'Voir mon SOS' : 'Préparer un SOS'),
  ],
  () => [
    h('h1', {}, 'Ce que Nguba ne peut pas faire'),
    ...para('Aucun antivirus ne voit tout. Une arnaque ou un virus tout récent peut lui échapper, et une écoute faite chez l\'opérateur est invisible depuis un téléphone.',
      'Nguba ne vous dira jamais qu\'un message est sans danger : seulement qu\'il n\'a rien trouvé. Gardez votre prudence.',
      'L\'aide se trouve sur l\'accueil et dans les réglages.'),
  ],
];
VUES.visite = async () => {
  const dernier = pas === PAS.length - 1;
  const finir = async () => { await appel('visiteFaite').catch(echec); etat.visite = true; pas = 0; aller('accueil'); };
  return [
    h('div', { class: 'cote' }, h('p', { class: 'muet' }, `Étape ${pas + 1} sur ${PAS.length}`), h('div', { class: 'points', 'aria-hidden': 'true' }, PAS.map((_, i) => h('i', { class: i === pas ? 'ici' : '' })))),
    ...PAS[pas](),
    h('div', { class: 'boutons' },
      h('button', { class: 'btn', clic: pas ? () => { pas--; dessiner(true); } : finir }, pas ? 'Précédent' : 'Passer'),
      h('button', { class: 'btn fort', clic: dernier ? finir : () => { pas++; dessiner(true); } }, dernier ? 'Terminer' : 'Suivant')),
  ];
};

/* ---------- aide ---------- */
const QUESTIONS = [
  ['Nguba dit « À surveiller » : est-ce un virus ?', 'Non, pas forcément. Cela veut dire que l\'application a des droits ou des habitudes qui serviraient aussi à un voleur. Ouvrez sa fiche et lisez les raisons. Si vous la connaissez et l\'avez choisie, touchez « Je la connais ». Seul « Dangereuse » désigne une menace reconnue.'],
  ['Une application dangereuse a été trouvée, que faire ?', 'Ouvrez sa fiche et touchez « Désinstaller ». Puis changez vos mots de passe importants depuis un autre appareil et prévenez votre banque ou votre opérateur si vous l\'avez utilisée avec de l\'argent. Pour un logiciel espion posé par un proche, pensez d\'abord à votre sécurité : le supprimer peut l\'alerter.'],
  ['Une application refuse de se désinstaller', 'Elle a peut-être le droit d\'administrer le téléphone. Dans « Mes comptes », retirez-lui ce droit, puis recommencez. En dernier recours, redémarrez le téléphone en mode sans échec : les applications ajoutées n\'y démarrent pas.'],
  ['J\'ai donné mon code à quelqu\'un', 'Appelez tout de suite votre banque ou votre opérateur, au numéro écrit sur votre carte ou votre contrat, et demandez de bloquer le compte. Changez le code. Ensuite, touchez « Urgence » : Nguba vous guide pour la suite.'],
  ['Mon compte WhatsApp a été volé', 'Réinstallez WhatsApp et inscrivez-vous de nouveau avec votre numéro : le voleur est déconnecté. Activez ensuite la vérification en deux étapes dans les réglages de WhatsApp, et prévenez vos contacts qu\'on a pu leur écrire à votre place.'],
  ['Nguba peut-elle me dire si je suis sur écoute ?', 'En partie. Elle voit les logiciels espions connus, l\'usage caché du micro et les réglages dangereux. Elle ne voit pas une écoute faite chez l\'opérateur ni un espion très avancé. Aucune application ne le peut.'],
  ['Pourquoi une petite clé ou « VPN » s\'affiche en haut ?', 'La protection réseau de Nguba utilise le VPN d\'Android, qui reste ici dans le téléphone : vos connexions ne passent par aucun serveur à nous. Un seul VPN peut marcher à la fois.'],
  ['Un site ou une application ne marche plus', 'Dans « Réseau », regardez les serveurs bloqués. Touchez celui qui vous manque, puis « Rouvrir ce site ». Pour une application entière, touchez-la et choisissez « Hors protection ». Le blocage des publicités peut aussi gêner certains sites.'],
  ['Nguba use-t-elle la batterie ?', 'Peu. Les grosses analyses se font la nuit, téléphone en charge, et les relevés s\'espacent sous 20 % de batterie. Android montre la part de chaque application dans ses réglages de batterie.'],
  ['La surveillance s\'arrête toute seule', 'Certaines marques coupent les applications pour économiser la batterie. Dans les réglages de Nguba, touchez « Fonctionner sans restriction ». Sur certains téléphones, il faut aussi autoriser le démarrage automatique dans les réglages de la marque.'],
  ['J\'ai oublié le mot de passe du coffre', 'Personne ne peut le retrouver, ni nous ni un réparateur : c\'est ce qui protège vos fichiers d\'un voleur. Il n\'existe pas de porte de secours. Notez-le sur un papier rangé chez vous.'],
  ['Comment changer de téléphone ?', 'Dans « Mots de passe », ouvrez « Sauvegarde » et enregistrez le fichier où vous voulez : clé USB, ordinateur, Google Drive. Il est déjà chiffré. Sur le nouveau téléphone, touchez « Reprendre une sauvegarde ».'],
  ['Pourquoi installer « Nguba SMS » à part ?', 'Pour que Nguba elle-même n\'ait pas le droit de lire vos SMS. Ce module est facultatif et n\'a pas accès à Internet.'],
  ['Android refuse l\'autorisation des SMS', 'Android bloque ce droit pour les applications installées hors du Play Store. La marche à suivre « Débloquer les autorisations » l\'explique plus bas.'],
  ['Mon téléphone a été volé', 'Depuis un autre téléphone, envoyez votre mot secret suivi de « position » ou « alarme ». Ouvrez aussi google.com/android/find pour le verrouiller ou l\'effacer. Demandez à votre opérateur de bloquer la carte SIM, et portez plainte avec le numéro IMEI écrit sur la boîte.'],
  ['Faut-il garder Google Play Protect ?', 'Oui. Les deux ne se gênent pas, et chacun peut voir ce que l\'autre manque.'],
  ['Comment mettre Nguba à jour ?', 'Les listes de menaces se mettent à jour toutes seules, une fois par jour. Une nouvelle version de l\'application s\'installe par-dessus l\'ancienne : vos réglages, votre coffre et vos mots de passe restent.'],
];
const MOTS = [
  ['APK', 'Le fichier d\'installation d\'une application Android. Reçu par message, c\'est un moyen courant de poser un virus.'],
  ['Accessibilité', 'Un droit fait pour aider les personnes handicapées : lire l\'écran et appuyer à leur place. Un virus qui l\'obtient peut vider un compte.'],
  ['Autorisation', 'Un accès que vous donnez à une application : caméra, micro, position, contacts. Il se retire dans les réglages.'],
  ['Certificat', 'La signature de l\'auteur d\'une application. Une copie modifiée ne peut pas porter la même.'],
  ['Cheval de Troie', 'Une application qui semble utile et cache une fonction malveillante.'],
  ['Chiffrer', 'Rendre illisible sans le bon mot de passe.'],
  ['Code USSD', 'Un code qui commence par * ou # et se compose comme un numéro. Certains transfèrent de l\'argent ou renvoient vos appels.'],
  ['Débogage USB', 'Un réglage pour les développeurs : un ordinateur branché peut commander le téléphone. À laisser éteint.'],
  ['DNS', 'L\'annuaire d\'Internet : il donne l\'adresse d\'un site à partir de son nom. Nguba y bloque les sites dangereux.'],
  ['Empreinte (SHA-256)', 'Une suite de lettres et de chiffres calculée à partir d\'un fichier. Si un seul détail change, elle change.'],
  ['Faux positif', 'Une alerte sur quelque chose qui n\'est pas dangereux.'],
  ['Hameçonnage', 'Un faux message ou un faux site qui imite votre banque ou un service pour voler votre mot de passe.'],
  ['IMEI', 'Le numéro de série du téléphone. Composez *#06# pour le voir, et notez-le.'],
  ['Listes de menaces', 'Les descriptions de virus, d\'espions et de sites d\'arnaque que Nguba compare à votre téléphone.'],
  ['Logiciel espion', 'Une application qui lit vos messages, votre position ou écoute le micro en cachette.'],
  ['Mobile money', 'L\'argent gardé sur votre numéro : Orange Money, MTN MoMo et autres. Votre code secret l\'ouvre.'],
  ['Module', 'La petite application « Nguba SMS », à part et facultative.'],
  ['Quarantaine', 'Un endroit fermé où un fichier dangereux ne peut plus s\'ouvrir. Vous pouvez l\'en sortir ou le supprimer.'],
  ['Rançongiciel', 'Un virus qui bloque vos fichiers et demande de l\'argent. Payer ne garantit rien.'],
  ['Renvoi d\'appel', 'Un réglage de l\'opérateur qui envoie vos appels vers un autre numéro. Un voleur peut l\'activer à votre insu.'],
  ['Root', 'Un téléphone « débridé », où une application peut tout faire. La protection d\'Android n\'y tient plus.'],
  ['Superposition', 'Le droit d\'afficher une fenêtre par-dessus une autre application. Un virus s\'en sert pour copier l\'écran de votre banque.'],
  ['Traqueur', 'Un serveur qui suit ce que vous faites pour vendre de la publicité.'],
  ['VPN', 'Un passage que prennent toutes les connexions du téléphone. Celui de Nguba reste dans le téléphone.'],
];
/** Marches à suivre. `id` : le point du bilan que la marche corrige, `reglage` : le bouton final. */
const GUIDES = [
  { id: 'ecran', nom: 'Verrouiller l\'écran', etapes: ['Ouvrez les réglages de sécurité avec le bouton ci-dessous.', 'Touchez « Verrouillage de l\'écran ».', 'Choisissez un code d\'au moins 6 chiffres. Évitez votre date de naissance et 123456.', 'Ajoutez ensuite votre empreinte : vous taperez moins souvent le code devant les autres.'] },
  { id: 'correctifs', nom: 'Mettre Android à jour', etapes: ['Branchez le téléphone et connectez-le au Wi-Fi : la mise à jour peut être lourde.', 'Ouvrez les réglages avec le bouton ci-dessous.', 'Cherchez « Mise à jour du système » ou « Mise à jour logicielle ».', 'Lancez la recherche, installez, puis laissez le téléphone redémarrer.', 'Rien de proposé ? Le fabricant a peut-être arrêté les mises à jour. N\'installez alors que des applications du Play Store.'] },
  { id: 'developpeur', aussi: ['adb', 'adb_wifi'], nom: 'Éteindre le débogage et les options pour développeurs', etapes: ['Ouvrez les options pour les développeurs avec le bouton ci-dessous.', 'Coupez « Débogage USB » et « Débogage sans fil ».', 'Tout en haut de la page, coupez aussi « Options pour les développeurs ».'] },
  { id: 'certificats', nom: 'Retirer un certificat ajouté', etapes: ['Ouvrez les réglages de sécurité avec le bouton ci-dessous.', 'Cherchez « Chiffrement et identifiants », puis « Certificats de confiance », onglet « Utilisateur ».', 'Touchez un certificat que vous ne connaissez pas, puis « Supprimer ».', 'Votre entreprise ou votre école a pu en ajouter un : demandez-lui avant.'] },
  { id: 'play_protect', nom: 'Rallumer Google Play Protect', etapes: ['Ouvrez le Play Store.', 'Touchez votre photo en haut à droite, puis « Play Protect ».', 'Touchez la roue dentée et activez l\'analyse des applications.'] },
  { id: 'accessibilite', nom: 'Retirer le contrôle de l\'écran', etapes: ['Ouvrez les réglages d\'accessibilité avec le bouton ci-dessous.', 'Touchez « Applications téléchargées » ou « Services installés ».', 'Coupez chaque application que vous n\'avez pas choisie pour vous aider.', 'Une application le réclame sans arrêt ? C\'est un signe de virus : analysez-la et désinstallez-la.'] },
  { id: 'administrateurs', nom: 'Retirer le droit d\'administrer', etapes: ['Ouvrez les réglages de sécurité avec le bouton ci-dessous.', 'Cherchez « Applications d\'administration de l\'appareil ».', 'Coupez celles que vous ne connaissez pas. « Localiser mon appareil » de Google est normale.'] },
  { id: 'restreints', nom: 'Débloquer les autorisations', etapes: ['Android 13 et plus bloque les droits sensibles des applications installées hors du Play Store.', 'Essayez une première fois d\'accorder le droit : Android affiche un refus. C\'est nécessaire.', 'Ouvrez la fiche de l\'application dans les réglages du téléphone.', 'Touchez les trois points en haut à droite, puis « Autoriser les paramètres restreints ».', 'Revenez dans Nguba et accordez le droit. Ne faites cela que pour une application dont vous connaissez l\'origine.'] },
  { id: 'sans-echec', nom: 'Démarrer en mode sans échec', etapes: ['Restez appuyé sur le bouton marche.', 'Restez ensuite appuyé sur « Éteindre » à l\'écran, puis confirmez le mode sans échec.', 'Les applications ajoutées ne démarrent plus : désinstallez celle qui pose problème dans les réglages.', 'Redémarrez normalement pour en sortir.'] },
];
const guideDe = id => GUIDES.find(g => g.id === id || (g.aussi || []).indexOf(id) >= 0);

let motCherche = '';
const simplifier = t => t.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '');
VUES.aide = async () => {
  const zone = h('div', { class: 'resultats' });
  const montrer = () => {
    const mots = simplifier(motCherche).split(/\s+/).filter(Boolean);
    const garde = l => l.filter(x => { const t = simplifier(x.map(dire).join(' ')); return mots.every(m => t.indexOf(m) >= 0); });
    const q = garde(QUESTIONS), m = garde(MOTS);
    const g = GUIDES.filter(x => garde([[x.nom, x.etapes.join(' ')]]).length);
    remplacer(zone, ...aplatir([
      g.length > 0 && [h('h2', {}, 'Marches à suivre'), h('section', { class: 'liste' }, g.map(x => ligne({ icone: 'reglages', nom: x.nom, clic: () => aller('guide', x.id) })))],
      q.length > 0 && [h('h2', {}, 'Questions fréquentes'), h('section', { class: 'liste' }, q.map(x => repliable(x[0], h('p', {}, x[1]))))],
      m.length > 0 && [h('h2', {}, 'Mots difficiles'), h('section', { class: 'liste' }, m.map(x => repliable(x[0], h('p', {}, x[1]))))],
      !g.length && !q.length && !m.length && vide('aide', 'Rien trouvé', 'Essayez avec un autre mot.')]));
  };
  const champ = h('input', { type: 'search', placeholder: 'Chercher dans l\'aide', 'aria-label': 'Chercher dans l\'aide', value: motCherche });
  champ.addEventListener('input', () => { motCherche = champ.value; montrer(); });
  montrer();
  return [
    titre('Aide'), champ,
    h('section', { class: 'liste' },
      ligne({ icone: 'oeil', nom: 'Refaire la visite guidée', clic: () => { pas = 0; aller('visite'); } }),
      ligne({ icone: 'reglages', nom: 'Diagnostic', detail: 'Vérifier que Nguba marche bien sur ce téléphone', clic: () => aller('diagnostic') }),
      ligne({ icone: 'cadenas', nom: 'Vie privée', detail: 'Ce que Nguba lit, garde et envoie', clic: () => aller('confidentialite') })),
    zone,
  ];
};
VUES.guide = async id => {
  const g = guideDe(id);
  return [
    titre(g.nom),
    h('section', { class: 'carte' }, etapes(g.etapes)),
    h('p', { class: 'muet' }, 'Les noms changent un peu d\'une marque à l\'autre. La recherche en haut des réglages d\'Android aide à les trouver.'),
    ['play_protect', 'restreints', 'sans-echec'].indexOf(g.id) < 0 && h('button', { class: 'btn fort', clic: () => appel('ouvrirReglage', { id }).catch(echec) }, 'Ouvrir le réglage'),
  ];
};

VUES.confidentialite = async () => [
  titre('Vie privée'),
  h('section', { class: 'carte' }, h('h2', {}, 'Ce qui sort du téléphone'),
    ...para('Nguba se connecte à GitHub pour chercher ses listes de menaces et savoir si une nouvelle version existe. Elle teste votre réseau avec GitHub et Google. Ces sites voient votre adresse Internet, comme pour tout site visité, et rien d\'autre.',
      'Si la protection réseau est en marche, les questions de vos applications vont aux serveurs de noms de votre réseau, comme sans elle.',
      'Un SMS de SOS ou une réponse à votre mot secret part vers les numéros que vous avez choisis.',
      'Aucune application, aucun fichier, aucun message, aucun résultat ne nous est envoyé. Il n\'y a ni compte, ni publicité, ni mesure d\'utilisation.')),
  h('section', { class: 'carte' }, h('h2', {}, 'Ce que Nguba garde ici'),
    ...para('Les résultats des analyses, le journal, vos réglages, et les serveurs contactés sur 7 jours si la protection réseau est en marche.',
      'Le coffre et les mots de passe sont chiffrés avec votre mot de passe. Personne ne peut les ouvrir sans lui, nous compris.',
      'Désinstaller Nguba efface tout, sauf les copies que vous avez enregistrées ailleurs. Sortez d\'abord vos fichiers du coffre.')),
  h('section', { class: 'carte' }, h('h2', {}, 'Ce que Nguba peut lire'),
    ...para('Vos applications, et vos fichiers si vous l\'acceptez, pour les analyser. Un message, seulement si vous le lui donnez. Les SMS, seulement avec le module « Nguba SMS ».',
      'Nguba ne demande ni vos contacts, ni votre position, ni le micro.')),
  h('button', { class: 'btn', clic: () => aller('exporter') }, 'Voir ce que contient un rapport d\'aide'),
];

/* ---------- diagnostic ---------- */
const GESTES = {
  maj: ['Mettre à jour', () => appel('majSignatures').then(bulle, echec).then(() => dessiner())], accueil: ['Ouvrir l\'accueil', () => aller('accueil')], reglages: ['Ouvrir les réglages', () => aller('reglages')],
  reseau: ['Ouvrir « Réseau »', () => aller('reseau')], sms: ['Ouvrir « SMS »', () => aller('sms')], urgence: ['Voir les étapes', () => aller('urgence')], controle: ['Contrôler Nguba', () => aller('controle')],
};
for (const quoi of ['batterie', 'notifications', 'fichiers', 'utilisation']) GESTES[quoi] = ['Autoriser', () => appel('autoriser', { quoi }).catch(echec)];
VUES.diagnostic = async () => {
  const d = await appel('diagnostic');
  const c = l => l.map(x => ligne({ icone: { ok: 'ok', info: 'info' }[x.state] || 'alerte', ton: x.state === 'info' ? '' : x.state, nom: x.title, detail: x.detail, clic: GESTES[x.geste] && GESTES[x.geste][1] }));
  return [
    titre('Diagnostic'),
    h('section', { class: 'carte' + (d.level === 'danger' ? ' avis danger' : d.level === 'attention' ? ' avis' : '') },
      h('h2', {}, d.level === 'ok' ? 'Nguba marche bien sur ce téléphone' : `${pluriel(d.points, 'point')} à corriger`),
      h('p', { class: 'muet' }, d.level === 'ok' ? 'Ces essais viennent d\'être faits.' : 'Touchez une ligne pour la corriger.')),
    h('section', { class: 'liste' }, c(d.checks.filter(x => x.state !== 'ok')), c(d.checks.filter(x => x.state === 'ok'))),
    h('button', { class: 'btn', clic: () => dessiner() }, 'Refaire le diagnostic'),
    h('button', { class: 'btn', clic: () => aller('exporter') }, 'Préparer un rapport pour demander de l\'aide'),
  ];
};

VUES.exporter = async () => {
  const texte = await appel('rapportAnonyme');
  return [
    titre('Rapport sans données personnelles'),
    ...para('Voici exactement ce que le rapport contient. Il aide à comprendre un problème, sans aucun nom d\'application, de fichier, de site ou de personne, ni numéro, ni position.'),
    h('div', { class: 'boutons' },
      h('button', { class: 'btn', clic: () => appel('enregistrerTexte', { texte }).catch(echec) }, 'Enregistrer'),
      h('button', { class: 'btn fort', clic: () => appel('partager', { texte }).catch(echec) }, 'Partager')),
    h('section', { class: 'carte' }, h('pre', { class: 'technique rapport', tabindex: '0', brut: true }, texte)),
  ];
};
