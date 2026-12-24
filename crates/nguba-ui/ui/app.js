// Logique de l'interface. Appelle le Rust via window.__TAURI__.
const T = window.__TAURI__;
// Toute demande au Rust a un délai maximal : l'interface n'attend jamais indéfiniment.
function invoke(cmd, args, timeoutMs = 10000) {
  const call = T.core.invoke(cmd, args);
  if (!timeoutMs) return call;
  return Promise.race([
    call,
    new Promise((_, reject) => setTimeout(() => reject(new Error("délai dépassé (" + timeoutMs / 1000 + " s)")), timeoutMs)),
  ]);
}
const $ = (s) => document.querySelector(s);

const STATE_TEXT = {
  running:       ["Vous êtes protégé", "La protection en temps réel analyse chaque nouveau fichier.", "Désactiver"],
  stopped:       ["Protection désactivée", "Les nouveaux fichiers ne sont pas analysés.", "Activer la protection"],
  not_installed: ["Protection non installée", "Activez-la pour analyser automatiquement les nouveaux fichiers.", "Activer la protection"],
  starting:      ["Démarrage…", "La protection est en cours de démarrage.", "…"],
  stopping:      ["Arrêt…", "La protection est en cours d'arrêt.", "…"],
  unknown:       ["État inconnu", "Impossible de lire l'état du service.", "Activer la protection"],
};

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
function fmtDate(secs) {
  if (!secs) return "–";
  return new Date(secs * 1000).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" });
}
function showMsg(el, text, isError) {
  el.textContent = text;
  el.classList.toggle("error", !!isError);
  el.hidden = !text;
}

/* ---------- thème (mémorisé dans le navigateur intégré) ---------- */
function applyTheme(name) {
  if (!["cobalt", "violet", "clair"].includes(name)) name = "cobalt";
  if (name === "cobalt") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.dataset.theme = name;
  document.querySelectorAll(".swatch").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.theme === name)));
  try { localStorage.setItem("theme", name); } catch (_) {}
}
let savedTheme = "cobalt";
try { savedTheme = localStorage.getItem("theme") || "cobalt"; } catch (_) {}
applyTheme(savedTheme);
document.querySelectorAll(".swatch").forEach((b) => b.addEventListener("click", () => applyTheme(b.dataset.theme)));

/* ---------- navigation ---------- */
function show(view) {
  document.querySelectorAll(".nav").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + view));
  if (view === "home") refreshStatus();
  if (view === "quarantine") loadQuarantine();
  if (view === "scan") loadScanSettings();
  if (view === "journal") loadJournal();
  if (view === "network") loadNetwork();
  if (view === "map") loadMap();
  if (view === "privacy") loadPrivacy();
  if (view === "advanced") loadAdvanced();
  if (view === "about") loadAbout();
  if (view === "bases" && window.loadBases) window.loadBases();
  if (view === "shield" && window.loadShield) window.loadShield();
  if (view === "assistant" && window.loadAssistant) window.loadAssistant();
  if (view === "settings") { loadSettings(); checkAppUpdate(false); if (window.loadVoiceSettings) window.loadVoiceSettings(); }
}
document.querySelectorAll(".nav").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));
$("#side-credit").addEventListener("click", () => show("about"));

/* ---------- à propos ---------- */
async function loadAbout() {
  try {
    const s = await invoke("get_status");
    $("#ab-version").textContent = s.version;
    const m = String(s.rules_version || "").match(/^(\d{4})(\d{2})(\d{2})/);
    $("#ab-rules").textContent = m ? `${m[3]}/${m[2]}/${m[1]} · ${s.rules.toLocaleString("fr-FR")} règles` : "–";
  } catch {}
}
$("#view-about").addEventListener("click", (ev) => {
  const b = ev.target.closest("[data-link]");
  if (b) invoke("open_about_link", { id: b.dataset.link }).catch(() => {});
});

/* ---------- accueil ---------- */
let serviceState = "unknown";
let statusBusy = false;
async function refreshStatus() {
  if (statusBusy) return; // une lecture est déjà en cours : on n'empile pas
  statusBusy = true;
  try {
    const s = await invoke("get_status");
    $("#status-error").hidden = true;
    serviceState = s.service;
    const [title, sub, btn] = STATE_TEXT[s.service] || STATE_TEXT.unknown;
    $("#hero").dataset.state = s.service;
    $("#hero-title").textContent = title;
    $("#hero-sub").textContent = sub;
    const b = $("#btn-protect");
    b.textContent = btn;
    b.disabled = s.service === "starting" || s.service === "stopping";
    b.classList.toggle("primary", s.service !== "running");
    $(".hero .mark use").setAttribute("href", s.service === "running" ? "#i-check" : "#i-alert");
    if (s.rules == null) {
      $("#st-rules").textContent = s.engine_error ? "erreur" : "…";
      $("#st-rules-v").textContent = s.engine_error ? s.engine_error : "chargement des règles";
      setTimeout(refreshStatus, 1500);
    } else {
      countUp($("#st-rules"), s.rules);
      $("#st-rules-v").textContent = "version " + s.rules_version;
    }
    countUp($("#st-threats"), s.threats_total);
    countUp($("#st-q"), s.quarantine_count);
    renderModules(s);
    $("#version").textContent = "version " + s.version;
    const nq = $("#nav-q");
    nq.hidden = s.quarantine_count === 0;
    nq.textContent = s.quarantine_count;
    $("#watch-list").innerHTML = s.watch_paths.length
      ? s.watch_paths.map((p) => `<li>${esc(p)}</li>`).join("")
      : `<li>Dossiers par défaut (Téléchargements, Bureau, Documents, Temp)</li>`;
  } catch (e) {
    // Jamais bloqué sur « Vérification… » : on affiche l'état inconnu et un bouton Réessayer.
    serviceState = "unknown";
    const [title, sub, btn] = STATE_TEXT.unknown;
    $("#hero").dataset.state = "unknown";
    $("#hero-title").textContent = title;
    $("#hero-sub").textContent = sub;
    const b = $("#btn-protect");
    b.textContent = btn;
    b.disabled = false;
    $("#status-error-text").textContent = "Lecture de l'état impossible : " + (e && e.message ? e.message : e);
    $("#status-error").hidden = false;
  } finally {
    statusBusy = false;
  }
}
$("#btn-retry").addEventListener("click", refreshStatus);
$("#btn-protect").addEventListener("click", async () => {
  const enable = serviceState !== "running";
  const b = $("#btn-protect");
  b.disabled = true;
  b.textContent = enable ? "Activation…" : "Désactivation…";
  showMsg($("#protect-msg"), "Windows va vous demander l'autorisation administrateur.", false);
  try {
    await invoke("set_protection", { enabled: enable }, 0);
    showMsg($("#protect-msg"), "", false);
  } catch (e) {
    showMsg($("#protect-msg"), String(e), true);
  }
  refreshStatus();
});
$("#btn-update").addEventListener("click", async () => {
  const b = $("#btn-update");
  b.disabled = true;
  b.textContent = "Recherche…";
  showMsg($("#protect-msg"), "Windows va vous demander l'autorisation administrateur.", false);
  try {
    const out = await invoke("update_rules", undefined, 0);
    showMsg($("#protect-msg"), out.split("\n").pop() || "Règles à jour.", false);
  } catch (e) {
    showMsg($("#protect-msg"), String(e), true);
  }
  b.disabled = false;
  b.textContent = "Mettre à jour";
  refreshStatus();
});
$("#btn-bases").addEventListener("click", () => show("bases"));
$("#btn-quick-home").addEventListener("click", () => { show("scan"); startQuick(); });

/* Compteur animé : la valeur monte jusqu'au chiffre réel. */
function countUp(el, value) {
  const target = Number(value) || 0;
  const from = Number(el.dataset.n || 0);
  el.dataset.n = target;
  if (from === target && el.textContent !== "–") { el.textContent = target.toLocaleString("fr-FR"); return; }
  const t0 = performance.now(), dur = 900;
  const step = (t) => {
    const k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, 3);
    el.textContent = Math.round(from + (target - from) * e).toLocaleString("fr-FR");
    if (k < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

/* Modules de défense : voyant vert, orange ou rouge. */
let lastStatus = null;
function setMod(id, state, text) {
  const li = document.querySelector(`#mod-list li[data-mod="${id}"]`);
  if (!li) return;
  li.dataset.state = state;
  li.querySelector("span").textContent = text;
}
function renderModules(s) {
  if (s) lastStatus = s;
  s = lastStatus;
  if (!s) return;
  evaluate();
  const on = s.service === "running";
  setMod("rt", on ? "ok" : "warn", on ? `Actif · ${s.watch_paths.length || 4} dossiers surveillés` : "Désactivée : les nouveaux fichiers ne sont pas analysés");
  setMod("rw", on ? "ok" : "warn", on ? "Actif · surveillance des écritures de fichiers" : "Inactif (fonctionne avec la protection en temps réel)");
  setMod("adv", on ? "ok" : "warn", on ? "Active · coffre de documents, garde anti-exploit, score de risque" : "Inactive (fonctionne avec la protection en temps réel)");
  setMod("rules", s.rules ? "ok" : "warn", s.rules ? `${s.rules.toLocaleString("fr-FR")} règles · version ${s.rules_version}` : "Chargement des règles…");
  if (homeOsint) {
    const n = homeOsint.lists.reduce((a, l) => a + l.entries, 0);
    const fresh = Date.now() / 1000 - homeOsint.last_update < 3 * 86400;
    setMod("osint", n && fresh ? "ok" : "warn", n ? `${n.toLocaleString("fr-FR")} adresses malveillantes connues${fresh ? "" : " · listes à mettre à jour"}` : "Listes jamais téléchargées : ouvrez la Carte");
  }
  setMod("net", liveConns == null ? "idle" : liveBlocked ? "bad" : "ok",
    liveConns == null ? "Lecture des connexions…" : liveBlocked ? `${liveBlocked} connexion(s) vers une adresse listée !` : `${liveConns} connexion(s) Internet surveillée(s), aucune adresse listée`);
}

/* ---------- indicateurs expliqués : verdict, phrase, graphique ---------- */
const VERDICT = { ok: "✓ Bon", warn: "! À surveiller", bad: "✕ Danger", idle: "…" };
function setKpi(id, v, label, meaning) {
  const k = document.getElementById(id);
  if (!k) return;
  k.dataset.v = v;
  const chip = k.querySelector(".verdict");
  chip.dataset.v = v;
  chip.textContent = label || VERDICT[v];
  if (meaning != null) k.querySelector(".meaning").innerHTML = meaning;
}
const plural = (n, one, many) => `${n.toLocaleString("fr-FR")} ${n > 1 ? many : one}`;
function ago(secs) {
  const d = Date.now() / 1000 - secs;
  if (d < 3600) return "il y a " + Math.max(1, Math.round(d / 60)) + " min";
  if (d < 86400) return "il y a " + Math.round(d / 3600) + " h";
  const j = Math.round(d / 86400);
  return j === 1 ? "hier" : `il y a ${j} jours`;
}
// La version des règles est une date : AAAAMMJJNN.
function rulesAgeDays(v) {
  const m = String(v || "").match(/^(\d{4})(\d{2})(\d{2})/);
  if (!m) return null;
  return Math.max(0, Math.floor((Date.now() - new Date(+m[1], +m[2] - 1, +m[3]).getTime()) / 86400000));
}
let threatEvents = [];
async function loadThreatStats() {
  try { threatEvents = await invoke("recent_events", { limit: 500 }); } catch (_) {}
  evaluate();
}

function evaluate() {
  const s = lastStatus;
  if (!s) return;
  const now = Date.now() / 1000;
  const todo = [];
  let score = 0;
  // 1. Protection en temps réel (40 points).
  const on = s.service === "running";
  if (on) score += 40; else todo.push(["Activer la protection en temps réel", 40]);
  // 2. Signatures (20 points) : à jour si moins de 15 jours.
  const age = rulesAgeDays(s.rules_version);
  if (s.rules) {
    const v = age == null ? "ok" : age <= 14 ? "ok" : age <= 45 ? "warn" : "bad";
    const fresh = age == null ? "" : age === 0 ? "mises à jour aujourd'hui" : `mises à jour ${age === 1 ? "hier" : "il y a " + age + " jours"}`;
    setKpi("k-rules", v, v === "ok" ? "✓ À jour" : v === "warn" ? "! Bientôt périmées" : "✕ Périmées",
      `<b>${plural(s.rules, "famille", "familles")} de virus</b> reconnues. Signatures ${fresh}${v === "ok" ? "." : " : cliquez sur « Mettre à jour »."}`);
    $("#g-rules").style.width = Math.max(6, 100 - (age || 0) * (100 / 45)) + "%";
    $("#g-rules").dataset.v = v;
    if (v === "ok") score += 20; else if (v === "warn") { score += 10; todo.push(["Mettre à jour les signatures de virus", 10]); } else todo.push(["Mettre à jour les signatures de virus", 20]);
  } else {
    setKpi("k-rules", "idle", "Chargement…", "Chargement des signatures de virus…");
  }
  // 3. Menaces : dernière semaine, et menace active non isolée (10 points).
  const threats = threatEvents.filter((e) => e.event !== "behavior" || e.level === "block");
  const day = 86400;
  const last24 = threats.filter((e) => now - e.time < day);
  const loose = last24.filter((e) => e.event !== "behavior" && !e.quarantine_id);
  const week = threats.filter((e) => now - e.time < 7 * day).length;
  if (loose.length) {
    setKpi("k-threats", "bad", "✕ Action requise", `<b>${plural(loose.length, "fichier dangereux", "fichiers dangereux")}</b> détecté${loose.length > 1 ? "s" : ""} aujourd'hui mais <b>pas isolé${loose.length > 1 ? "s" : ""}</b> : lancez une analyse.`);
    todo.push(["Isoler les menaces détectées aujourd'hui", 10]);
  } else {
    score += 10;
    if (last24.length) setKpi("k-threats", "warn", "! Attaque bloquée", `<b>${plural(last24.length, "attaque arrêtée", "attaques arrêtées")}</b> aujourd'hui, tout a été neutralisé. ${s.threats_total} depuis l'installation.`);
    else if (s.threats_total) setKpi("k-threats", "ok", "✓ Rien aujourd'hui", `Aucune menace aujourd'hui. <b>${week}</b> cette semaine, ${s.threats_total} arrêtée${s.threats_total > 1 ? "s" : ""} depuis l'installation${threats[0] ? " (dernière " + ago(threats[0].time) + ")" : ""}.`);
    else setKpi("k-threats", "ok", "✓ Rien à signaler", "Aucune menace rencontrée depuis l'installation.");
  }
  // Histogramme des 7 derniers jours.
  const days = [];
  const today = new Date(); today.setHours(0, 0, 0, 0);
  for (let i = 6; i >= 0; i--) {
    const start = today.getTime() / 1000 - i * day;
    days.push({ label: new Date(start * 1000).toLocaleDateString("fr-FR", { weekday: "narrow" }), n: threats.filter((e) => e.time >= start && e.time < start + day).length });
  }
  const dmax = Math.max(1, ...days.map((d) => d.n));
  $("#week").innerHTML = days.map((d, i) => `<div class="wd${d.n ? " hit" : ""}${i === 6 ? " today" : ""}"><span class="wn">${d.n || ""}</span><span class="wb" style="height:${d.n ? 12 + (d.n / dmax) * 88 : 6}%"></span><span class="wl">${d.label}</span></div>`).join("");
  // Quarantaine.
  const q = s.quarantine_count;
  setKpi("k-q", "ok", q ? "✓ Sous contrôle" : "✓ Vide",
    q ? `<b>${plural(q, "fichier dangereux enfermé", "fichiers dangereux enfermés")}</b> : ils ne peuvent plus s'exécuter. Vous pouvez les supprimer définitivement.`
      : "Aucun fichier isolé. Les fichiers dangereux détectés seront enfermés ici.");
  // 4. Listes de menaces (10 points).
  if (homeOsint) {
    if (now - homeOsint.last_update < 3 * day) score += 10;
    else todo.push(["Mettre à jour les listes d'adresses malveillantes (vue Carte)", 10]);
  }
  // 5. Connexions (20 points) : aucune vers une adresse malveillante.
  if (liveConns != null) {
    const hist = connHistory.slice(0, -1);
    const avg = hist.length ? hist.reduce((a, b) => a + b, 0) / hist.length : liveConns;
    const diff = avg ? (liveConns - avg) / avg : 0;
    const tr = $("#t-conns");
    tr.textContent = hist.length < 3 ? "" : diff > 0.25 ? "▲" : diff < -0.25 ? "▼" : "▬";
    tr.dataset.dir = diff > 0.25 ? "up" : diff < -0.25 ? "down" : "flat";
    tr.title = hist.length < 3 ? "" : `moyenne récente : ${Math.round(avg)}`;
    const trend = hist.length < 3 ? "" : diff > 0.25 ? ", plus que d'habitude" : diff < -0.25 ? ", moins que d'habitude" : ", comme d'habitude";
    if (liveBlocked) {
      setKpi("k-conns", "bad", "✕ Danger", `<b>${plural(liveBlocked, "connexion", "connexions")} vers une adresse malveillante connue !</b> Ouvrez la Carte pour voir le programme en cause.`);
      todo.push(["Couper la connexion vers l'adresse malveillante (vue Carte)", 20]);
    } else {
      score += 20;
      const unusual = hist.length >= 3 && diff > 1 && liveConns > 50;
      setKpi("k-conns", unusual ? "warn" : "ok", unusual ? "! Inhabituel" : "✓ Normal",
        `<b>${liveApps} programme${liveApps > 1 ? "s" : ""}</b> échange${liveApps > 1 ? "nt" : ""} avec <b>${liveCountries} pays</b>${trend}. Aucune adresse malveillante.`);
    }
  }
  // Le titre ne doit jamais rassurer à tort.
  if (on && liveBlocked) {
    $("#hero-title").textContent = "Protégé, mais une connexion est suspecte";
    $("#hero-sub").textContent = "Un programme communique avec une adresse malveillante connue : ouvrez la Carte pour le voir.";
    $("#hero").dataset.state = "risk";
  } else if (on && $("#hero").dataset.state === "risk") {
    $("#hero").dataset.state = "running";
    $("#hero-title").textContent = STATE_TEXT.running[0];
    $("#hero-sub").textContent = STATE_TEXT.running[1];
  }
  // Score global : une connexion vers une adresse malveillante empêche d'être « Bon ».
  if (liveBlocked) score = Math.min(score, 60);
  const sv = score >= 80 ? "ok" : score >= 50 ? "warn" : "bad";
  const box = $("#score");
  box.dataset.v = sv;
  $("#score-v").textContent = `${score}/100 · ${sv === "ok" ? "Bon" : sv === "warn" ? "À améliorer" : "En danger"}`;
  $("#score-fill").style.width = score + "%";
  $("#score-todo").innerHTML = todo.length
    ? todo.sort((a, b) => b[1] - a[1]).map(([t, p]) => `<li>${esc(t)} <span>+${p}</span></li>`).join("")
    : `<li class="done">Tout est en ordre : rien à faire.</li>`;
}
$("#btn-goto-q").addEventListener("click", () => show("quarantine"));

/* ---------- accueil : activité en direct ---------- */
const ipInfo = new Map();
const seenConn = new Set();
const connHistory = [];
let homeOsint = null;
let liveBusy = false;
let liveConns = null;
let liveBlocked = 0;
let liveFirst = true;
let liveApps = 0;
let liveCountries = 0;
const feedItems = [];

function feedPush(kind, text, time) {
  feedItems.unshift({ kind, text, time: time || Date.now() / 1000, fresh: true });
  feedItems.length = Math.min(feedItems.length, 40);
}
function renderFeed() {
  const ul = $("#feed");
  if (!feedItems.length) { ul.innerHTML = '<li class="muted">En attente d\'activité…</li>'; return; }
  const icon = { conn: "i-net", threat: "i-alert", block: "i-alert", info: "i-check" };
  ul.innerHTML = feedItems.map((f) => `
    <li class="fi ${f.kind}${f.fresh ? " fresh" : ""}"><span class="fi-ic"><svg><use href="#${icon[f.kind] || "i-check"}"/></svg></span>
      <span class="fi-t">${f.text}</span><span class="fi-w">${new Date(f.time * 1000).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" })}</span></li>`).join("");
  feedItems.forEach((f) => { f.fresh = false; });
}

function drawSpark() {
  const v = connHistory, n = v.length;
  if (n < 2) return;
  const max = Math.max(...v), min = Math.max(0, Math.min(...v) - 2);
  const pts = v.map((y, i) => [(i / (n - 1)) * 120, 28 - ((y - min) / (max - min || 1)) * 24]);
  const line = "M" + pts.map((p) => p[0].toFixed(1) + "," + p[1].toFixed(1)).join(" L");
  $("#spark .line").setAttribute("d", line);
  $("#spark .area").setAttribute("d", line + " L120,30 L0,30 Z");
  const avg = v.reduce((a, b) => a + b, 0) / n, ay = (28 - ((avg - min) / (max - min || 1)) * 24).toFixed(1);
  $("#spark .avg").setAttribute("d", `M0,${ay} L120,${ay}`);
}

async function liveTick() {
  if (liveBusy || !$("#view-home").classList.contains("active") || document.hidden) return;
  liveBusy = true;
  try {
    if (!homeOsint) {
      try { homeOsint = await invoke("osint_status", undefined, 30000); } catch (_) {}
    }
    const conns = (await invoke("net_connections", undefined, 15000)).filter((c) => c.remote_ip && c.remote_public && c.state !== "listen");
    const unknown = [...new Set(conns.map((c) => c.remote_ip))].filter((ip) => !ipInfo.has(ip));
    if (unknown.length) {
      try {
        for (const i of await invoke("osint_lookup", { ips: unknown }, 30000)) ipInfo.set(i.ip, i);
      } catch (_) {}
    }
    // Nouvelles connexions -> fil d'activité (pas au premier passage : ce serait une avalanche).
    const byApp = {};
    const countries = {};
    let blocked = 0;
    for (const c of conns) {
      const i = ipInfo.get(c.remote_ip) || {};
      const app = (c.process || "programme inconnu") + ((c.services || []).length === 1 ? ` (${c.services[0]})` : "");
      byApp[app] = (byApp[app] || 0) + 1;
      const isBad = (i.blocklists || []).length > 0;
      if (isBad) blocked++;
      if (i.country) {
        const st = countries[i.country] || (countries[i.country] = { code: i.country, endpoints: 0, ips: new Set(), blocked: 0 });
        if (!st.ips.has(c.remote_ip)) { st.ips.add(c.remote_ip); st.endpoints++; if (isBad) st.blocked++; }
      }
      const key = `${c.pid}|${c.remote_ip}|${c.remote_port}`;
      if (!seenConn.has(key)) {
        seenConn.add(key);
        if (!liveFirst || isBad) {
          const where = [i.country ? cname(i.country) : null, i.org].filter(Boolean).join(", ");
          feedPush(isBad ? "block" : "conn", isBad
            ? `<b>${esc(app)}</b> contacte <span class="mono">${esc(c.remote_ip)}</span>, adresse listée par ${esc(i.blocklists.map((h) => h.list).join(", "))}`
            : `<b>${esc(app)}</b> → ${esc(where || c.remote_ip)} <span class="mono muted">:${c.remote_port}</span>`);
        }
      }
    }
    if (seenConn.size > 5000) seenConn.clear();
    liveFirst = false;
    liveConns = conns.length;
    liveBlocked = blocked;
    liveApps = Object.keys(byApp).length;
    liveCountries = Object.keys(countries).length;
    countUp($("#st-conns"), conns.length);
    connHistory.push(conns.length);
    if (connHistory.length > 30) connHistory.shift();
    drawSpark();
    // Programmes les plus connectés.
    const apps = Object.entries(byApp).sort((a, b) => b[1] - a[1]).slice(0, 6);
    const top = Math.max(1, ...apps.map((a) => a[1]));
    $("#top-apps").innerHTML = apps.map(([a, n]) => `<li><span class="b-name">${esc(a)}</span><span class="b-track"><span class="b-fill" style="width:${(n / top) * 100}%"></span></span><span class="b-n">${n}</span></li>`).join("") ||
      '<li class="muted">Aucun programme connecté à Internet.</li>';
    // Mini-carte.
    const svg = $("#home-world");
    initWorld(svg);
    const list = Object.values(countries).sort((a, b) => b.endpoints - a.endpoints);
    paintWorld(svg, { home: homeOsint && homeOsint.home, countries: list });
    $("#home-world-info").textContent = list.length
      ? `${conns.length} connexion(s) vers ${list.length} pays : ${list.slice(0, 4).map((c) => cname(c.code)).join(", ")}${list.length > 4 ? "…" : ""}`
      : "Aucune connexion Internet en ce moment.";
    const nb = $("#nav-map");
    nb.textContent = blocked;
    nb.hidden = blocked === 0;
    renderModules();
    renderFeed();
  } catch (_) {
    // lecture impossible : on réessaiera au prochain passage
  } finally {
    liveBusy = false;
  }
}

async function loadFeedHistory() {
  try {
    const items = await invoke("recent_events", { limit: 8 });
    for (const e of items.reverse()) {
      if (e.event === "behavior") feedPush("threat", `<b>${esc(behaviorWho(e))}</b> : ${e.level === "block" ? "rançongiciel bloqué" : "comportement suspect"}`, e.time);
      else feedPush("threat", `Menace <b>${esc((e.detections || []).map((d) => d.rule.split(":").pop()).join(", "))}</b> ${e.quarantine_id ? "mise en quarantaine" : "détectée"} : <span class="mono">${esc(String(e.path || "").split(/[\\/]/).pop())}</span>`, e.time);
    }
  } catch (_) {}
  feedPush("info", "Tableau de bord démarré : surveillance en direct des connexions.");
  renderFeed();
}
$("#btn-open-map").addEventListener("click", () => show("map"));


/* ---------- analyse ---------- */
let scanning = false;
let scanT0 = 0, scanTimer = null, lastCount = 0, scanTitle = "Analyse";
async function runScan(targets, title = "Analyse") {
  if (scanning || !targets.length) return;
  scanning = true;
  scanTitle = title;
  scanT0 = Date.now();
  lastCount = 0;
  $("#run-rate").textContent = "0";
  $("#run-elapsed").textContent = "0:00";
  clearInterval(scanTimer);
  scanTimer = setInterval(() => {
    const el = Math.floor((Date.now() - scanT0) / 1000);
    $("#run-elapsed").textContent = el >= 3600 ? `${Math.floor(el / 3600)}:${String(Math.floor((el % 3600) / 60)).padStart(2, "0")}:${String(el % 60).padStart(2, "0")}` : `${Math.floor(el / 60)}:${String(el % 60).padStart(2, "0")}`;
    $("#run-rate").textContent = el ? Math.round(lastCount / el).toLocaleString("fr-FR") : "0";
  }, 1000);
  $("#scan-start").hidden = true;
  $("#scan-result").hidden = true;
  $("#scan-run").hidden = false;
  $("#run-count").textContent = "0";
  $("#run-threats").textContent = "0";
  $("#run-current").textContent = targets.join(" · ");
  setPaused(false);
  try {
    const r = await invoke("scan", { targets, quarantine: $("#opt-quarantine").checked }, 0);
    renderResult(r);
  } catch (e) {
    renderResult(null, String(e));
  } finally {
    scanning = false;
    clearInterval(scanTimer);
    $("#scan-run").hidden = true;
    refreshStatus();
  }
}
async function startProfile(kind) {
  try {
    runScan(await invoke("scan_targets", { kind }, 30000), kind === "full" ? "Analyse complète" : "Analyse rapide");
  } catch (e) {
    renderResult(null, errText(e));
  }
}
const startQuick = () => startProfile("quick");
$("#btn-quick").addEventListener("click", startQuick);
// L'analyse complète demande une confirmation (elle peut être longue).
$("#btn-full").addEventListener("click", () => {
  const b = $("#btn-full");
  if (!b.classList.contains("active")) {
    b.classList.add("active");
    b.querySelector("span").textContent = "Cliquez encore pour lancer l'analyse de tous les disques.";
    setTimeout(() => { b.classList.remove("active"); b.querySelector("span").textContent = "Tous les fichiers de tous les disques. Peut durer une heure ou plus."; }, 5000);
    return;
  }
  b.classList.remove("active");
  startProfile("full");
});
/* Analyse personnalisée : plusieurs dossiers et fichiers. */
let customItems = [];
function renderCustom() {
  $("#custom-list").innerHTML = customItems.length
    ? customItems.map((p, i) => `<li><span>${/\.[a-z0-9]{1,5}$/i.test(p) ? "📄" : "📁"}</span><span class="mono" title="${esc(p)}">${esc(p)}</span><button data-rm="${i}" title="Retirer">×</button></li>`).join("")
    : '<li class="muted">Aucun élément choisi.</li>';
  $("#btn-custom-go").disabled = !customItems.length;
  $("#btn-custom-go").textContent = customItems.length ? `Analyser la sélection (${customItems.length})` : "Analyser la sélection";
}
function addCustom(sel) {
  const list = Array.isArray(sel) ? sel : sel ? [sel] : [];
  for (const p of list) if (!customItems.includes(p)) customItems.push(p);
  renderCustom();
}
$("#btn-custom").addEventListener("click", () => {
  const box = $("#custom-box");
  box.hidden = !box.hidden;
  $("#btn-custom").classList.toggle("active", !box.hidden);
  if (!box.hidden && !customItems.length) $("#btn-add-folder").click();
});
$("#btn-add-folder").addEventListener("click", async () => addCustom(await T.dialog.open({ directory: true, multiple: true, title: "Dossiers ou disques à analyser" })));
$("#btn-add-files").addEventListener("click", async () => addCustom(await T.dialog.open({ directory: false, multiple: true, title: "Fichiers à analyser" })));
$("#custom-list").addEventListener("click", (ev) => {
  const b = ev.target.closest("button[data-rm]");
  if (!b) return;
  customItems.splice(+b.dataset.rm, 1);
  renderCustom();
});
$("#btn-custom-go").addEventListener("click", () => runScan([...customItems], "Analyse personnalisée"));

/* Analyses automatiques (service). */
const KIND_LABEL = { quick: "rapide", full: "complète", usb: "disque entier" };
function fmtDur(s) {
  s = Math.round(s || 0);
  return s >= 3600 ? `${Math.floor(s / 3600)} h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}` : s >= 60 ? `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, "0")}` : `${s} s`;
}
let settingsLoaded = false;
async function loadScanSettings() {
  $("#auto-service").hidden = serviceState === "running" || serviceState === "unknown";
  try {
    const r = await invoke("scan_settings");
    if (!settingsLoaded) {
      const sc = r.schedule;
      $("#sch-on").checked = sc.enabled;
      $("#sch-kind").value = sc.kind;
      $("#sch-freq").value = sc.frequency;
      $("#sch-day").value = String(sc.weekday);
      $("#sch-time").value = `${String(sc.hour).padStart(2, "0")}:${String(sc.minute).padStart(2, "0")}`;
      $("#usb-on").checked = r.usb_autoscan;
      settingsLoaded = true;
      schUi();
      $("#btn-sch-save").disabled = true;
    }
    // Historique : une ligne par analyse terminée ; une analyse commencée sans fin est « en cours ».
    const rows = [];
    const finished = new Set();
    for (const e of r.history) {
      const key = e.kind + "|" + e.reason;
      if (e.event === "scan_finished") {
        rows.push(e);
        finished.add(key);
      } else if (!finished.has(key) && !rows.some((x) => x.running)) {
        rows.push({ ...e, running: true });
      }
    }
    $("#sch-history tbody").innerHTML = rows.slice(0, 10).map((e) => `<tr>
      <td class="date">${fmtDate(e.time)}</td>
      <td>${esc(KIND_LABEL[e.kind] || e.kind)}</td>
      <td>${esc(e.reason)}</td>
      <td>${e.running ? '<span class="tag info">en cours…</span>' : e.scanned.toLocaleString("fr-FR")}</td>
      <td>${e.running ? "–" : e.threats ? `<span class="tag">${e.threats}</span>` : '<span class="tag ok">0</span>'}</td>
      <td>${e.running ? "–" : fmtDur(e.seconds) + (e.cancelled ? " (arrêtée)" : "")}</td></tr>`).join("") ||
      '<tr><td colspan="6" class="muted">Aucune analyse automatique pour l\'instant.</td></tr>';
  } catch (_) {}
}
function schUi() {
  $("#sch-day").hidden = $("#sch-freq").value !== "weekly";
  $("#sch-on").closest(".auto-block").classList.toggle("off", !$("#sch-on").checked);
  $("#btn-sch-save").disabled = false;
}
["#sch-on", "#sch-kind", "#sch-freq", "#sch-day", "#sch-time", "#usb-on"].forEach((k) => $(k).addEventListener("change", schUi));
$("#btn-sch-save").addEventListener("click", async () => {
  const b = $("#btn-sch-save");
  b.disabled = true;
  showMsg($("#sch-msg"), "Windows va vous demander l'autorisation administrateur.", false);
  try {
    await invoke("save_scan_settings", {
      schedule: $("#sch-on").checked ? $("#sch-kind").value : "off",
      frequency: $("#sch-freq").value,
      day: parseInt($("#sch-day").value, 10),
      time: $("#sch-time").value || "12:30",
      usb: $("#usb-on").checked,
    }, 0);
    showMsg($("#sch-msg"), "Réglages enregistrés.", false);
  } catch (e) {
    b.disabled = false;
    showMsg($("#sch-msg"), errText(e), true);
  }
});
setInterval(() => { if ($("#view-scan").classList.contains("active") && !document.hidden) loadScanSettings(); }, 10000);

let paused = false;
function setPaused(p) {
  paused = p;
  $("#btn-pause").textContent = p ? "Reprendre" : "Pause";
  $("#run-title").textContent = p ? scanTitle + " en pause" : scanTitle + " en cours…";
  $("#scan-run .run-head").classList.toggle("paused", p);
}
$("#btn-pause").addEventListener("click", () => {
  setPaused(!paused);
  invoke("pause_scan", { paused }).catch(() => {});
});
$("#btn-cancel").addEventListener("click", () => { setPaused(false); invoke("cancel_scan").catch(() => {}); });
$("#btn-again").addEventListener("click", () => { $("#scan-result").hidden = true; $("#scan-start").hidden = false; });
T.event.listen("scan-progress", (ev) => {
  lastCount = ev.payload.scanned;
  $("#run-count").textContent = ev.payload.scanned.toLocaleString("fr-FR");
  $("#run-threats").textContent = ev.payload.threats;
  $("#run-current").textContent = ev.payload.current;
});

function renderResult(r, error) {
  if (window.onScanResult) window.onScanResult(r, error);
  const banner = $("#result-banner");
  const table = $("#result-table");
  $("#scan-result").hidden = false;
  if (error) {
    banner.className = "result-banner bad";
    banner.innerHTML = `<strong>L'analyse a échoué</strong><span>${esc(error)}</span>`;
    table.hidden = true;
    return;
  }
  const n = r.threats.length;
  const detail = `${r.scanned.toLocaleString("fr-FR")} fichiers analysés en ${r.seconds.toFixed(1)} s` +
    (r.cached ? ` · dont ${r.cached.toLocaleString("fr-FR")} inchangés depuis la dernière analyse (non relus)` : "") +
    (r.skipped ? ` · ${r.skipped} ignorés (trop gros)` : "") +
    (r.errors ? ` · ${r.errors} illisibles` : "") +
    (r.cancelled ? " · analyse arrêtée" : "");
  banner.className = "result-banner " + (n ? "bad" : "ok");
  banner.innerHTML = n
    ? `<strong>${n} menace${n > 1 ? "s" : ""} trouvée${n > 1 ? "s" : ""}</strong><span>${esc(detail)}</span>`
    : `<strong>Aucune menace trouvée</strong><span>${esc(detail)}</span>`;
  table.hidden = !n;
  table.querySelector("tbody").innerHTML = r.threats.map((t) => `
    <tr>
      <td class="path">${esc(t.path)}</td>
      <td><span class="tag">${esc(t.rules.join(", "))}</span></td>
      <td>${t.quarantine_id ? '<span class="tag ok">En quarantaine</span>' : esc(t.error || "Signalé")}</td>
    </tr>`).join("");
}

/* ---------- quarantaine ---------- */
async function loadQuarantine() {
  try {
    const items = await invoke("list_quarantine");
    // Une ancienne erreur de lecture ne doit pas rester affichée.
    if ($("#q-msg").dataset.load) { delete $("#q-msg").dataset.load; showMsg($("#q-msg"), "", false); }
    $("#q-empty").hidden = items.length > 0;
    $("#q-table").hidden = items.length === 0;
    $("#q-table tbody").innerHTML = items.map((e) => `
      <tr>
        <td class="date">${fmtDate(e.quarantined_at)}</td>
        <td class="path">${esc(e.original_path || "Emplacement réservé à l'administrateur")}</td>
        <td><span class="tag">${esc(e.rules.map((r) => r.split(":").pop()).join(", ") || (e.locked ? "détails protégés" : "manuel"))}</span></td>
        <td class="actions">
          <button class="btn small" data-act="restore" data-id="${esc(e.id)}">Restaurer</button>
          <button class="btn small danger" data-act="delete" data-id="${esc(e.id)}">Supprimer</button>
        </td>
      </tr>`).join("");
  } catch (e) {
    showMsg($("#q-msg"), "Erreur : " + e, true);
    $("#q-msg").dataset.load = "1";
  }
  const allowed = await invoke("list_allowed").catch(() => []);
  $("#q-allowed").hidden = !allowed.length;
  $("#q-allowed-table tbody").innerHTML = allowed.map((a) => `
      <tr>
        <td class="date">${fmtDate(a.added)}</td>
        <td class="path">${esc(a.path)}</td>
        <td><span class="tag">${esc(a.rules.map((r) => r.split(":").pop()).join(", ") || "manuel")}</span></td>
        <td class="actions"><button class="btn small" data-act="disallow" data-id="${esc(a.sha256)}">Ne plus autoriser</button></td>
      </tr>`).join("");
}
for (const table of ["#q-table", "#q-allowed-table"]) $(table).addEventListener("click", async (ev) => {
  const b = ev.target.closest("button[data-act]");
  if (!b) return;
  // Confirmation en deux clics, sans boîte de dialogue.
  if (!b.dataset.confirm) {
    b.dataset.confirm = "1";
    b.dataset.label = b.textContent;
    b.textContent = "Confirmer ?";
    setTimeout(() => { if (b.isConnected) { delete b.dataset.confirm; b.textContent = b.dataset.label; } }, 4000);
    return;
  }
  b.disabled = true;
  showMsg($("#q-msg"), "Windows va vous demander l'autorisation administrateur.", false);
  try {
    const out = await invoke("quarantine_action", { id: b.dataset.id, action: b.dataset.act }, 0);
    showMsg($("#q-msg"), out || "Terminé.", false);
  } catch (e) {
    showMsg($("#q-msg"), String(e), true);
  }
  loadQuarantine();
  refreshStatus();
});


/* ---------- réseau ---------- */
let netBusy = false;
let netHosts = [];
let netSelected = null;
let netOverview = null;
const errText = (e) => (e && e.message ? e.message : String(e));

document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => {
  const view = t.closest(".view");
  view.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x === t));
  view.querySelectorAll(".pane").forEach((p) => p.classList.toggle("active", p.id === "pane-" + t.dataset.pane));
  if (view.id === "view-privacy") { privacyPane(t.dataset.pane); return; }
  if (view.id === "view-advanced") { advPane(t.dataset.pane); return; }
  if (view.id === "view-journal") { if (t.dataset.pane === "jsys" && window.loadSysEvents) window.loadSysEvents(); return; }
  if (t.dataset.pane === "conns") loadConnections();
  if (t.dataset.pane === "audit") loadAudit();
  if (t.dataset.pane === "scope") loadNetwork();
  if (t.dataset.pane === "capture") checkCapture();
  if (t.dataset.pane === "inventory") loadInventory();
  if (t.dataset.pane === "history") loadHistory();
  if (t.dataset.pane === "trace") fillTraceTargets();
}));

async function loadNetwork() {
  try {
    netOverview = await invoke("net_overview", undefined, 15000);
  } catch (e) {
    showMsg($("#net-msg"), "Lecture du réseau impossible : " + errText(e), true);
    return;
  }
  const o = netOverview;
  const sel = $("#net-target");
  const prev = sel.value;
  sel.innerHTML = o.scope.length
    ? o.scope.map((e) => `<option value="${esc(e.target)}">${esc(e.target)}${e.label ? " · " + esc(e.label) : ""}</option>`).join("")
    : `<option value="">Périmètre vide : ajoutez une cible</option>`;
  if (prev && o.scope.some((e) => e.target === prev)) sel.value = prev;
  $("#btn-discover").disabled = !o.scope.length;
  $("#btn-portscan").disabled = !o.scope.length;
  fillTraceTargets();
  if (!netProfiles.length) loadProfiles();
  $("#scope-empty").hidden = o.scope.length > 0;
  $("#scope-table").hidden = o.scope.length === 0;
  $("#scope-table tbody").innerHTML = o.scope.map((e) => `
    <tr>
      <td class="mono">${esc(e.target)}</td>
      <td>${esc(e.label || "–")}</td>
      <td class="date">${fmtDate(e.added_at)}</td>
      <td class="actions"><button class="btn small danger" data-remove="${esc(e.target)}">Retirer</button></td>
    </tr>`).join("");
  $("#if-list").innerHTML = o.interfaces.filter((i) => i.up).map((i) =>
    `<li><strong>${esc(i.name)}</strong> ${i.addrs.filter((a) => a.ip.includes(".")).map((a) => esc(a.ip + "/" + a.prefix)).join(", ")}` +
    (i.gateways.length ? ` · passerelle ${esc(i.gateways.join(", "))}` : "") + `</li>`).join("") || "<li>Aucune carte réseau active.</li>";
  if (!o.scope.length && o.local_networks.length) {
    $("#btn-scope-local").textContent = "Ajouter mon réseau local (" + o.local_networks.join(", ") + ")";
  }
}

$("#scope-table").addEventListener("click", async (ev) => {
  const b = ev.target.closest("button[data-remove]");
  if (!b) return;
  if (!b.dataset.confirm) {
    b.dataset.confirm = "1";
    b.textContent = "Confirmer ?";
    setTimeout(() => { if (b.isConnected) { delete b.dataset.confirm; b.textContent = "Retirer"; } }, 4000);
    return;
  }
  try { await invoke("net_scope_remove", { target: b.dataset.remove }); } catch (e) { showMsg($("#scope-msg"), errText(e), true); }
  loadNetwork();
});
$("#btn-scope-add").addEventListener("click", async () => {
  const target = $("#scope-target").value.trim();
  if (!target) return;
  try {
    const added = await invoke("net_scope_add", { target, label: $("#scope-label").value });
    showMsg($("#scope-msg"), added ? target + " ajouté au périmètre." : target + " est déjà dans le périmètre.", false);
    $("#scope-target").value = "";
    $("#scope-label").value = "";
  } catch (e) {
    showMsg($("#scope-msg"), errText(e), true);
  }
  loadNetwork();
});
$("#btn-scope-local").addEventListener("click", async () => {
  try {
    const added = await invoke("net_scope_add_local", undefined, 15000);
    showMsg($("#scope-msg"), added.length ? "Ajouté : " + added.join(", ") : "Votre réseau local est déjà dans le périmètre.", false);
  } catch (e) {
    showMsg($("#scope-msg"), errText(e), true);
  }
  loadNetwork();
});

function netRunning(on, title) {
  netBusy = on;
  $("#net-run").hidden = !on;
  $("#btn-discover").disabled = on;
  $("#btn-portscan").disabled = on;
  if (on) {
    $("#net-run-title").textContent = title;
    $("#net-bar").style.width = "0";
    $("#net-run-text").textContent = "Démarrage…";
  }
}
T.event.listen("net-progress", (ev) => {
  const { done, total, phase } = ev.payload;
  $("#net-bar").style.width = (total ? (100 * done) / total : 0) + "%";
  $("#net-run-text").textContent = phase === "discover"
    ? `${done.toLocaleString("fr-FR")} / ${total.toLocaleString("fr-FR")} adresses testées`
    : `${done.toLocaleString("fr-FR")} / ${total.toLocaleString("fr-FR")} ports testés`;
});
$("#btn-net-cancel").addEventListener("click", () => invoke("net_cancel").catch(() => {}));

$("#btn-discover").addEventListener("click", async () => {
  const target = $("#net-target").value;
  if (netBusy || !target) return;
  showMsg($("#net-msg"), "", false);
  netRunning(true, "Découverte de " + target + "…");
  try {
    const r = await invoke("net_discover", { target }, 0);
    netHosts = r.hosts;
    netSelected = null;
    renderHosts();
    const nd = (r.new_devices || []).length;
    showMsg($("#net-msg"), `${r.hosts.length} appareil(s) trouvé(s) en ${r.seconds.toFixed(1)} s` + (r.cancelled ? " (arrêté)" : "") + "." +
      (nd ? ` ${plural(nd, "nouvel appareil jamais vu", "nouveaux appareils jamais vus")} : ${r.new_devices.join(", ")} (onglet « Appareils connus »).` : "") +
      (r.diff && !nd && (r.diff.gone_hosts || []).length ? ` ${plural(r.diff.gone_hosts.length, "appareil absent", "appareils absents")} depuis la dernière découverte.` : ""), false);
    if (nd) refreshDeviceBadge();
  } catch (e) {
    showMsg($("#net-msg"), errText(e), true);
  } finally {
    netRunning(false);
  }
});

async function portScan(target) {
  if (netBusy || !target) return;
  const ports = $("#net-ports").value.trim() || "top";
  showMsg($("#net-msg"), "", false);
  netRunning(true, "Scan des ports de " + target + (netProfile !== "perso" ? " · profil " + netProfile : "") + "…");
  try {
    const custom = netProfile === "perso";
    const r = await invoke("net_scan", {
      target, ports, udp: $("#net-udp").checked ? "top" : "", versions: $("#net-versions").checked,
      checks: $("#net-checks").checked, profile: custom ? null : netProfile,
    }, 0);
    if (window.netmapPorts) window.netmapPorts(r);
    renderPorts(r, target);
  } catch (e) {
    showMsg($("#net-msg"), errText(e), true);
  } finally {
    netRunning(false);
  }
}
$("#btn-portscan").addEventListener("click", () => portScan(netSelected || $("#net-target").value));

function hostLabel(h) {
  if (h.is_self) return "Cet ordinateur";
  if (h.is_gateway) return h.hostname || "Box / routeur";
  return h.hostname || "";
}

function renderHosts() {
  $("#hosts-count").textContent = netHosts.length ? `(${netHosts.length})` : "";
  $("#net-hosts").hidden = netHosts.length === 0;
  $("#hosts-empty").hidden = netHosts.length > 0;
  $("#net-hosts tbody").innerHTML = netHosts.map((h) => `
    <tr data-ip="${esc(h.ip)}" class="${h.ip === netSelected ? "sel" : ""}">
      <td class="mono">${esc(h.ip)}${h.is_gateway ? ' <span class="tag info">passerelle</span>' : ""}${h.is_self ? ' <span class="tag ok">vous</span>' : ""}</td>
      <td>${esc(hostLabel(h) || "–")}</td>
      <td>${h.is_self ? "–" : esc(h.os ? h.os.family : "–")}</td>
      <td class="mono">${esc(h.mac || "–")}</td>
      <td>${h.rtt_ms == null ? "–" : h.rtt_ms + " ms"}</td>
      <td class="actions"><button class="btn small" data-scan="${esc(h.ip)}">Ports</button></td>
    </tr>`).join("");
  drawTopology();
}
$("#net-hosts").addEventListener("click", (ev) => {
  const b = ev.target.closest("button[data-scan]");
  if (b) { selectHost(b.dataset.scan); portScan(b.dataset.scan); return; }
  const tr = ev.target.closest("tr[data-ip]");
  if (tr) selectHost(tr.dataset.ip);
});
function selectHost(ip) {
  netSelected = netSelected === ip ? null : ip;
  $("#btn-portscan").textContent = netSelected ? "Scanner les ports de " + netSelected : "Scanner les ports";
  renderHosts();
}

const SVG = "http://www.w3.org/2000/svg";
function el(name, attrs, parent) {
  const n = document.createElementNS(SVG, name);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  if (parent) parent.appendChild(n);
  return n;
}
function drawTopology() {
  const svg = $("#topo");
  svg.innerHTML = "";
  $("#topo-empty").hidden = netHosts.length > 0;
  if (!netHosts.length) return;
  const W = 640, H = 400, cx = W / 2, cy = H / 2;
  const gw = netHosts.find((h) => h.is_gateway);
  const others = netHosts.filter((h) => h !== gw);
  const center = gw ? { h: gw, x: cx, y: cy } : { h: null, x: cx, y: cy };
  const ring1 = Math.min(others.length, 18);
  const pos = others.map((h, i) => {
    const inFirst = i < ring1;
    const n = inFirst ? ring1 : others.length - ring1;
    const k = inFirst ? i : i - ring1;
    const r = inFirst ? 120 : 175;
    const a = (2 * Math.PI * k) / n - Math.PI / 2 + (inFirst ? 0 : Math.PI / n);
    return { h, x: cx + r * 1.45 * Math.cos(a), y: cy + r * Math.sin(a) };
  });
  for (const p of pos) el("line", { class: "edge", x1: center.x, y1: center.y, x2: p.x, y2: p.y }, svg);
  const node = (p, cls, title, sub) => {
    const g = el("g", { class: "node " + cls, tabindex: "0" }, svg);
    el("circle", { cx: p.x, cy: p.y, r: cls.includes("gw") ? 20 : 13 }, g);
    const t = el("text", { x: p.x, y: p.y + (cls.includes("gw") ? 34 : 26) }, g);
    t.textContent = title;
    if (sub) { const s2 = el("text", { class: "sub", x: p.x, y: p.y + (cls.includes("gw") ? 46 : 38) }, g); s2.textContent = sub; }
    const tip = el("title", {}, g);
    tip.textContent = [p.h ? p.h.ip : "Réseau", p.h && p.h.hostname, p.h && p.h.mac].filter(Boolean).join("\n");
    if (p.h) g.addEventListener("click", () => selectHost(p.h.ip));
  };
  node(center, "gw" + (center.h && center.h.ip === netSelected ? " sel" : ""), center.h ? center.h.ip : $("#net-target").value, center.h ? hostLabel(center.h) : "réseau");
  for (const p of pos) {
    const name = hostLabel(p.h);
    const short = name.length > 18 ? name.slice(0, 17) + "…" : name;
    node(p, (p.h.is_self ? "me" : "") + (p.h.ip === netSelected ? " sel" : ""), p.h.ip, short);
  }
}

function renderPorts(r, target) {
  const box = $("#net-ports-result");
  const n = r.hosts.reduce((a, h) => a + h.open.length + h.udp.filter((u) => u.state === "open").length, 0);
  const nf = r.hosts.reduce((a, h) => a + (h.findings || []).filter((f) => f.severity !== "info").length, 0);
  const weak = nf || r.hosts.reduce((a, h) => a + h.open.filter((o) => o.weakness).length + h.udp.filter((u) => u.weakness).length, 0);
  const head = `<div class="result-banner ${weak ? "bad" : n ? "" : "ok"}"><strong>${n} port${n > 1 ? "s" : ""} ouvert${n > 1 ? "s" : ""} sur ${esc(target)}` +
    (weak ? ` · ${weak} problème${weak > 1 ? "s" : ""} de sécurité` : "") + `</strong>` +
    `<span>${r.probes.toLocaleString("fr-FR")} ports testés en ${r.seconds.toFixed(1)} s${r.cancelled ? " · scan arrêté" : ""}</span></div>`;
  const tlsText = (t) => t ? `${esc(t.version)}${t.subject ? " · certificat " + esc(t.subject) : ""}${t.issuer && !t.self_signed ? " (émis par " + esc(t.issuer) + ")" : ""}${t.self_signed ? " · auto-signé" : ""}${t.not_after ? " · expire le " + esc(t.not_after) : ""}` : "";
  const notes = (o) => [o.weakness ? `<span class="tag">${esc(o.weakness)}</span>` : "", o.risk ? `<span class="tag warn">${esc(o.risk)}</span>` : ""].join(" ");
  box.innerHTML = head + secSummary(r) + r.hosts.map((h) => `
    <div class="card port-card">
      <h3><span class="mono">${esc(h.ip)}</span>
        ${h.os ? `<span class="tag info" title="${esc(h.os.reasons.join("\n"))}">${esc(h.os.family)} · confiance ${esc(h.os.confidence)}</span>` : ""}
        ${h.ttl ? `<span class="muted small-text">TTL ${h.ttl}</span>` : ""}</h3>
      <div class="table-wrap"><table class="table">
        <thead><tr><th>Port</th><th>Service</th><th>Logiciel et version</th><th>Détails</th><th>Remarques</th></tr></thead>
        <tbody>${h.open.map((o) => `
          <tr>
            <td class="mono">${o.port}/tcp</td>
            <td>${esc(o.service || "inconnu")}</td>
            <td>${esc([o.product, o.version].filter(Boolean).join(" ") || "–")}</td>
            <td class="details">${[esc(o.extra.join(" · ")), tlsText(o.tls), !o.product && o.banner ? esc(o.banner) : ""].filter(Boolean).join("<br>") || "–"}</td>
            <td>${notes(o)}</td>
          </tr>`).join("")}${h.udp.filter((u) => u.state !== "closed").map((u) => `
          <tr>
            <td class="mono">${u.port}/udp</td>
            <td>${esc(u.service || "inconnu")}</td>
            <td>${u.state === "open" ? "répond" : '<span class="muted">pas de réponse (ouvert ou filtré)</span>'}</td>
            <td class="details">${esc(u.detail || "–")}</td>
            <td>${u.weakness ? `<span class="tag">${esc(u.weakness)}</span>` : ""}</td>
          </tr>`).join("")}</tbody>
      </table></div>
      ${findingsTable(h.findings || [])}
    </div>`).join("") + vulnBlock(r);
  const vb = $("#btn-vulns");
  if (vb) {
    vb.addEventListener("click", () => checkVulns(vb.dataset.items ? JSON.parse(vb.dataset.items) : []));
    // Recherche lancée tout de suite : les failles connues font partie du résultat du scan.
    vb.textContent = "Relancer la recherche";
    checkVulns(JSON.parse(vb.dataset.items));
  }
}

/* Vulnérabilités connues des logiciels repérés (NVD + catalogue KEV de la CISA). */
function scanProducts(r) {
  const seen = new Set(), out = [];
  r.hosts.forEach((h) => h.open.forEach((o) => {
    if (!o.product || !o.version) return;
    const k = (o.product + " " + o.version).toLowerCase();
    if (!seen.has(k)) { seen.add(k); out.push([o.product, o.version]); }
  }));
  return out;
}
function vulnBlock(r) {
  const items = scanProducts(r);
  if (!items.length) return `<div class="card port-card vuln-card"><h3>Vulnérabilités connues</h3>
    <p class="muted small-text">Aucun logiciel n'a été reconnu avec sa version sur les ports ouverts : la recherche des failles connues (CVE) n'est pas possible. Cochez « Identifier services et versions » avant le scan.</p></div>`;
  return `<div class="card port-card vuln-card">
    <h3>Vulnérabilités connues</h3>
    <p class="muted small-text">${items.length} logiciel${items.length > 1 ? "s" : ""} avec version repéré${items.length > 1 ? "s" : ""} : ${items.map(([p, v]) => esc(p + " " + v)).join(", ")}.
    La vérification interroge la base publique NVD (seul le nom du logiciel est envoyé, jamais l'adresse scannée) puis compare les versions sur cet ordinateur.</p>
    <button class="btn" id="btn-vulns" data-items="${esc(JSON.stringify(items))}">Rechercher les CVE</button>
    <div id="vuln-result"></div>
  </div>`;
}
const SEV_CLASS = { critique: "", "élevée": "", moyenne: "warn", faible: "info", aucune: "ok", inconnu: "info" };
const openUrl = (url) => invoke("open_cve_page", { url }).catch(() => {});
async function checkVulns(items) {
  const box = $("#vuln-result"), btn = $("#btn-vulns");
  btn.disabled = true;
  box.innerHTML = `<p class="muted"><span class="spinner sm"></span> Interrogation de la base NVD… (la première fois peut prendre une minute par logiciel ; ensuite le résultat est gardé 7 jours)</p>`;
  try {
    const res = await invoke("osint_vulns", { items }, 0);
    box.innerHTML = res.map((p) => {
      const ex = p.vulns.filter((v) => v.exploited).length;
      const head = `<h4><strong>${esc(p.product)} ${esc(p.version)}</strong>
        <span class="tag ${p.error ? "info" : SEV_CLASS[p.verdict] ?? "info"}">${p.error ? "non vérifié" : p.vulns.length ? `${p.vulns.length} CVE · pire : ${esc(p.verdict)}` : "aucune CVE connue"}</span>
        ${ex ? `<span class="tag">${ex} exploitée${ex > 1 ? "s" : ""} activement</span>` : ""}</h4>`;
      if (p.error) return head + `<p class="muted small-text">${esc(p.error)}</p>`;
      if (!p.vulns.length) return head;
      const rows = p.vulns.slice(0, 25).map((v) => `<tr>
        <td class="mono"><a href="#" data-url="${esc(v.url)}">${esc(v.id)}</a></td>
        <td><span class="tag ${SEV_CLASS[v.severity] ?? "info"}">${esc(v.severity)}${v.score != null ? " " + v.score.toFixed(1) : ""}</span></td>
        <td>${v.exploited ? `<span class="tag">exploitée${v.ransomware ? " · rançongiciel" : ""}</span>` : "–"}</td>
        <td class="details">${esc(v.summary)}</td></tr>`).join("");
      return head + `<div class="table-wrap"><table class="table"><thead><tr><th>CVE</th><th>Gravité</th><th>Exploitation</th><th>Résumé</th></tr></thead><tbody>${rows}</tbody></table></div>` +
        (p.vulns.length > 25 ? `<p class="muted small-text">… et ${p.vulns.length - 25} autres.</p>` : "");
    }).join("") + `<p class="muted small-text">Correctif : mettez le logiciel à jour vers une version qui n'est plus concernée. Ce produit utilise l'API NVD mais n'est ni approuvé ni certifié par le NVD.</p>`;
    box.querySelectorAll("a[data-url]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); openUrl(a.dataset.url); }));
  } catch (e) {
    box.innerHTML = `<p class="bad">${esc(errText(e))}</p>`;
  } finally {
    btn.disabled = false;
  }
}

/* ------------------------------------------------------------------
 * 0.13 : profils de scan, constats de sécurité, historique,
 * appareils connus, traceroute, rapport.
 * ---------------------------------------------------------------- */
const SEV_ORDER = ["critique", "élevée", "moyenne", "faible", "info"];
const SEV_COLOR = { critique: "#dc2626", "élevée": "#f97316", moyenne: "#eab308", faible: "var(--accent-2)", info: "var(--muted)" };
const SEV_WEIGHT = { critique: 30, "élevée": 15, moyenne: 6, faible: 2, info: 0 };
// Note de 0 à 100 et lettre, identiques au rapport.
function secScore(findings) {
  const c = {};
  findings.forEach((f) => { c[f.severity] = (c[f.severity] || 0) + 1; });
  const score = Math.max(0, 100 - SEV_ORDER.reduce((a, s) => a + (c[s] || 0) * SEV_WEIGHT[s], 0));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "E";
  return { score, grade, counts: c };
}
const GRADE_COLOR = { A: "var(--ok)", B: "#84cc16", C: "#eab308", D: "#f97316", E: "#dc2626" };
const GRADE_TEXT = { A: "Très bon", B: "Correct", C: "À améliorer", D: "Faible", E: "Critique" };
const sevTag = (s) => `<span class="sev-tag" style="background:${SEV_COLOR[s] || "var(--muted)"}${s === "info" ? ";color:var(--bg)" : ""}">${esc(s)}</span>`;

function gradeRing(score, grade, label) {
  const R = 62, C = 2 * Math.PI * R;
  return `<div class="grade" style="--gc:${GRADE_COLOR[grade]}">
    <svg viewBox="0 0 150 150"><circle class="trk" cx="75" cy="75" r="${R}"/><circle class="val" cx="75" cy="75" r="${R}" stroke-dasharray="${C}" stroke-dashoffset="${C}" data-off="${C * (1 - score / 100)}"/></svg>
    <div class="gl"><div><b>${grade}</b><span>${score}/100<br>${esc(label || GRADE_TEXT[grade])}</span></div></div></div>`;
}
function animateRings(root) {
  requestAnimationFrame(() => requestAnimationFrame(() => root.querySelectorAll(".grade .val").forEach((c) => { c.style.strokeDashoffset = c.dataset.off; })));
}
function sevStack(counts) {
  const total = SEV_ORDER.reduce((a, s) => a + (counts[s] || 0), 0);
  const bar = total
    ? SEV_ORDER.filter((s) => counts[s]).map((s) => `<i style="width:${(100 * counts[s]) / total}%;background:${SEV_COLOR[s]}" title="${counts[s]} ${s}"></i>`).join("")
    : `<i style="width:100%;background:var(--ok);opacity:.6"></i>`;
  const chips = SEV_ORDER.map((s) => `<span class="sev-chip"><i style="background:${SEV_COLOR[s]}"></i>${s}<b>${counts[s] || 0}</b></span>`).join("");
  return `<div class="sev-stack">${bar}</div><div class="sev-chips">${chips}</div>`;
}
function diffItems(d) {
  if (!d) return [];
  const it = [];
  (d.new_hosts || []).forEach((h) => it.push(["add", "+", `nouvel appareil <span class="mono">${esc(h)}</span>`]));
  (d.gone_hosts || []).forEach((h) => it.push(["del", "−", `appareil absent <span class="mono">${esc(h)}</span>`]));
  (d.opened || []).forEach((c) => it.push(["add", "+", `port ouvert <span class="mono">${esc(c.ip)}:${c.port}/${esc(c.proto)}</span> ${esc(c.service || "")}`]));
  (d.closed || []).forEach((c) => it.push(["del", "−", `port fermé <span class="mono">${esc(c.ip)}:${c.port}/${esc(c.proto)}</span> ${esc(c.service || "")}`]));
  (d.changed || []).forEach((c) => it.push(["chg", "~", `<span class="mono">${esc(c.ip)}:${c.port}</span> ${esc(c.before || "?")} → ${esc(c.after || "?")}`]));
  return it;
}
function diffBlock(d, title) {
  if (!d) return `<div class="diff-mini"><h4>${title || "Évolution"}</h4><p class="muted small-text">Premier scan de cette cible : les prochains seront comparés à celui-ci.</p></div>`;
  const it = diffItems(d);
  return `<div class="diff-mini"><h4>${title || "Depuis le scan du " + fmtDate(d.since)}</h4>` +
    (it.length ? `<ul class="diff-list">${it.map(([c, s, t]) => `<li class="${c}"><span class="d">${s}</span><span>${t}</span></li>`).join("")}</ul>`
      : `<p class="muted small-text">✓ Aucun changement : mêmes appareils, mêmes ports, mêmes versions.</p>`) + `</div>`;
}
function secSummary(r) {
  const all = r.hosts.flatMap((h) => h.findings || []);
  const { score, grade, counts } = secScore(all);
  const worst = SEV_ORDER.find((s) => counts[s] && s !== "info");
  return `<div class="card sec-card"><div class="sec-sum">
    ${gradeRing(score, grade)}
    <div><h2>Bilan de sécurité${r.profile ? ` <span class="tag info">profil ${esc(r.profile)}</span>` : ""}</h2>
      <p class="muted small-text">${all.length ? `${plural(all.length, "constat", "constats")} sur ${plural(r.hosts.length, "appareil", "appareils")}${worst ? ` · le plus grave : ${esc(worst)}` : ""}. Chaque constat indique comment corriger.` : "Aucun problème relevé par les vérifications de sécurité."}</p>
      ${sevStack(counts)}</div>
    ${diffBlock(r.diff)}
  </div></div>`;
}
function findingsTable(list) {
  if (!list.length) return "";
  const sorted = [...list].sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity));
  return `<h4 class="find-h">Vérifications de sécurité</h4><div class="table-wrap"><table class="table find-table">
    <thead><tr><th>Gravité</th><th>Port</th><th>Constat</th><th>Comment corriger</th></tr></thead>
    <tbody>${sorted.map((f) => `<tr><td>${sevTag(f.severity)}</td><td class="mono">${f.port ? f.port + "/" + esc(f.proto) : "–"}</td>
      <td><strong>${esc(f.title)}</strong>${f.detail ? `<br><span class="muted small-text">${esc(f.detail)}</span>` : ""}</td><td class="fix">${esc(f.fix)}</td></tr>`).join("")}</tbody>
  </table></div>`;
}
// Le bilan s'anime quand il apparaît.
new MutationObserver(() => animateRings($("#net-ports-result"))).observe($("#net-ports-result"), { childList: true });

/* Profils de scan */
let netProfiles = [];
let netProfile = localStorage.getItem("nguba-net-profile") || "standard";
const PROF_META = {
  rapide: { speed: 95, depth: 25, tip: "≈ 1 000 ports, sans versions" },
  standard: { speed: 70, depth: 65, tip: "≈ 1 000 ports + versions + vérifications" },
  complet: { speed: 15, depth: 100, tip: "65 535 ports TCP + UDP" },
  discret: { speed: 8, depth: 65, tip: "4 connexions à la fois, pauses" },
  perso: { speed: 50, depth: 50, tip: "vos ports et options" },
};
async function loadProfiles() {
  try { netProfiles = await invoke("net_profiles", undefined, 5000); } catch { netProfiles = []; }
  renderProfiles();
}
function renderProfiles() {
  const list = [...netProfiles, { name: "perso", what: "Vous choisissez les ports (ex. 22,80,443 ou 1-1024), l'UDP et les options." }];
  if (!list.some((p) => p.name === netProfile)) netProfile = "standard";
  $("#net-profiles").innerHTML = list.map((p) => {
    const m = PROF_META[p.name] || PROF_META.perso;
    return `<button class="prof${p.name === netProfile ? " on" : ""}" role="radio" aria-checked="${p.name === netProfile}" data-prof="${esc(p.name)}" title="${esc(m.tip)}">
      <b>${p.name === "perso" ? "Personnalisé" : esc(p.name[0].toUpperCase() + p.name.slice(1))}</b>
      <span class="pd">${esc(p.what)}</span>
      <span class="pm"><span>Rapidité</span><i class="${m.speed < 30 ? "slow" : ""}" style="--w:${m.speed}%"></i><span>Profondeur</span><i style="--w:${m.depth}%"></i></span>
    </button>`;
  }).join("");
  $("#net-custom").hidden = netProfile !== "perso";
}
$("#net-profiles").addEventListener("click", (ev) => {
  const b = ev.target.closest("[data-prof]");
  if (!b) return;
  netProfile = b.dataset.prof;
  localStorage.setItem("nguba-net-profile", netProfile);
  renderProfiles();
});

/* Rapport */
async function makeReport(file, btn, msgEl) {
  btn.disabled = true;
  const old = btn.innerHTML;
  btn.innerHTML = '<span class="spinner sm"></span> Rapport…';
  try {
    const path = await invoke("net_report", { file: file || null, vulns: true }, 0);
    showMsg(msgEl, "Rapport ouvert dans votre navigateur : " + path + " (Ctrl+P pour l'enregistrer en PDF).", false);
  } catch (e) {
    showMsg(msgEl, errText(e), true);
  } finally {
    btn.disabled = false;
    btn.innerHTML = old;
  }
}
$("#btn-report").addEventListener("click", () => makeReport(null, $("#btn-report"), $("#net-msg")));

/* Appareils connus */
let invData = null;
async function refreshDeviceBadge(data) {
  try {
    const d = data || await invoke("net_devices", undefined, 15000);
    invData = d;
    const untrusted = d.devices.filter((x) => !x.trusted).length;
    $("#nav-net").hidden = !untrusted;
    $("#nav-net").textContent = untrusted;
    $("#tab-inv-badge").hidden = !untrusted;
    $("#tab-inv-badge").textContent = untrusted;
    return d;
  } catch { return null; }
}
async function loadInventory() {
  const d = await refreshDeviceBadge();
  if (d) renderInventory(d);
}
function renderInventory(d) {
  const now = Date.now() / 1000;
  const devs = [...d.devices].sort((a, b) => (a.trusted - b.trusted) || (b.last_seen - a.last_seen));
  const untrusted = devs.filter((x) => !x.trusted);
  const present = devs.filter((x) => now - x.last_seen < 600);
  countUp($("#iv-known"), devs.length);
  countUp($("#iv-new"), untrusted.length);
  countUp($("#iv-now"), present.length);
  $("#iv-known-s").textContent = devs.length ? `${devs.length - untrusted.length} fiable(s)` : "aucun pour l'instant";
  $("#iv-new-s").textContent = untrusted.length ? `dernier : ${untrusted[0].ip}` : "aucun appareil inconnu";
  $("#iv-known-m").style.width = devs.length ? (100 * (devs.length - untrusted.length)) / devs.length + "%" : "0";
  $("#iv-new-m span").style.width = Math.min(100, untrusted.length * 34) + "%";
  $("#iv-now-m").style.width = devs.length ? (100 * present.length) / devs.length + "%" : "0";
  setVerdict("#iv-known-v", devs.length ? "ok" : "idle", devs.length ? "Référence prise" : "À établir");
  setVerdict("#iv-new-v", untrusted.length ? "bad" : "ok", untrusted.length ? "À vérifier" : "Rien à signaler");
  setVerdict("#iv-now-v", present.length ? "ok" : "idle", present.length ? "En ligne" : "–");
  $("#inv-since").textContent = d.since ? "· référence du " + fmtDate(d.since) : "";
  const al = $("#inv-alert");
  al.hidden = !untrusted.length;
  if (untrusted.length) {
    al.innerHTML = `<span class="sev-dot" style="color:var(--bad);background:var(--bad)"></span><span><strong>${plural(untrusted.length, "appareil inconnu s'est connecté", "appareils inconnus se sont connectés")} à votre réseau.</strong> Si vous le reconnaissez, marquez-le « fiable » ; sinon changez le mot de passe Wi-Fi et vérifiez votre box.</span>
      <button class="btn small" id="btn-trust-all">Tout marquer fiable</button>`;
    $("#btn-trust-all").addEventListener("click", async () => {
      for (const x of untrusted) await invoke("net_device_set", { key: x.key, label: null, trusted: true }).catch(() => {});
      loadInventory();
    });
  }
  $("#inv-table").hidden = !devs.length;
  $("#inv-empty").hidden = devs.length > 0;
  const span = Math.max(1, now - (d.since || now));
  $("#inv-table tbody").innerHTML = devs.map((x) => {
    const rec = Math.max(4, 100 - (100 * (now - x.last_seen)) / span);
    return `<tr class="${x.trusted ? "" : "new"}" data-key="${esc(x.key)}">
      <td><span class="dev-state ${x.trusted ? "" : "new"}"><i></i>${x.trusted ? "Fiable" : "Nouveau"}</span></td>
      <td><span class="inv-name"><strong>${esc(x.label || x.name || "Sans nom")}</strong>${x.label && x.name ? ` <span class="muted small-text">${esc(x.name)}</span>` : ""}
        <button class="link small-text" data-rename="${esc(x.key)}">renommer</button></span></td>
      <td class="mono">${esc(x.ip)}</td>
      <td class="mono">${esc(x.mac || "–")}</td>
      <td class="date">${fmtDate(x.first_seen)}</td>
      <td><span class="presence"><i style="--w:${rec}%"></i>${now - x.last_seen < 600 ? "maintenant" : ago(x.last_seen)}</span></td>
      <td class="actions"><button class="btn small${x.trusted ? " ghost" : ""}" data-trust="${x.trusted ? 0 : 1}">${x.trusted ? "Retirer la confiance" : "Marquer fiable"}</button></td>
    </tr>`;
  }).join("");
}
$("#inv-table").addEventListener("click", async (ev) => {
  const tr = ev.target.closest("tr[data-key]");
  if (!tr) return;
  const key = tr.dataset.key;
  const t = ev.target.closest("[data-trust]");
  if (t) {
    await invoke("net_device_set", { key, label: null, trusted: t.dataset.trust === "1" }).catch(() => {});
    loadInventory();
    return;
  }
  const r = ev.target.closest("[data-rename]");
  if (r) {
    const cell = r.closest(".inv-name");
    const cur = (invData && invData.devices.find((x) => x.key === key)) || {};
    cell.innerHTML = `<input value="${esc(cur.label || cur.name || "")}" maxlength="60" placeholder="ex. Téléphone de Paul"><button class="btn small" data-save="1">OK</button>`;
    const inp = cell.querySelector("input");
    inp.focus();
    const save = async () => {
      await invoke("net_device_set", { key, label: inp.value, trusted: !!cur.trusted }).catch(() => {});
      loadInventory();
    };
    cell.querySelector("[data-save]").addEventListener("click", save);
    inp.addEventListener("keydown", (e) => { if (e.key === "Enter") save(); });
  }
});
// Surveillance passive des nouveaux appareils : toutes les 30 s, même hors de la vue Réseau.
setInterval(async () => {
  if (document.hidden) return;
  const d = await refreshDeviceBadge();
  if (d && $("#view-network").classList.contains("active") && $("#pane-inventory").classList.contains("active")) renderInventory(d);
}, 30000);
setTimeout(() => refreshDeviceBadge(), 4000);

/* Historique */
let histList = [];
async function loadHistory() {
  try { histList = await invoke("net_history", { limit: 120 }, 15000); } catch (e) { histList = []; }
  $("#hist-count").textContent = histList.length ? `(${histList.length})` : "";
  $("#hist-table").hidden = !histList.length;
  $("#hist-empty").hidden = histList.length > 0;
  const maxP = Math.max(1, ...histList.map((e) => e.ports));
  const maxF = Math.max(1, ...histList.map((e) => e.findings));
  $("#hist-table tbody").innerHTML = histList.map((e, i) => `<tr>
    <td class="date">${fmtDate(e.time)}</td>
    <td>${e.kind === "ports" ? '<span class="tag info">scan de ports</span>' : '<span class="tag ok">découverte</span>'}</td>
    <td class="mono">${esc(e.target)}</td>
    <td>${esc(e.profile || "–")}</td>
    <td>${e.hosts}</td>
    <td><span class="cnt-bar"><i style="--w:${(100 * e.ports) / maxP}%"></i>${e.ports}</span></td>
    <td><span class="cnt-bar" style="--kc:var(--bad)"><i style="--w:${(100 * e.findings) / maxF}%"></i>${e.findings}</span></td>
    <td class="actions"><button class="btn small" data-hview="${i}">Voir</button>${e.kind === "ports" ? ` <button class="btn small ghost" data-hrep="${i}">Rapport</button>` : ""}</td>
  </tr>`).join("");
  drawHistChart();
}
function drawHistChart() {
  const svg = $("#hist-chart");
  const pts = histList.filter((e) => e.kind === "ports").slice(0, 30).reverse();
  if (!pts.length) { svg.innerHTML = `<text x="50%" y="85" text-anchor="middle">Aucun scan de ports pour l'instant</text>`; return; }
  const W = Math.max(300, Math.round(svg.clientWidth || 760)), H = 160, pad = 24, n = pts.length, bw = Math.min(34, (W - pad * 2) / n - 6);
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  const max = Math.max(1, ...pts.map((e) => Math.max(e.ports, e.findings)));
  let out = [0.25, 0.5, 0.75, 1].map((k) => `<line class="grid" x1="${pad}" x2="${W - 4}" y1="${H - pad - (H - pad * 2) * k}" y2="${H - pad - (H - pad * 2) * k}"/>`).join("");
  pts.forEach((e, i) => {
    const x = pad + i * ((W - pad * 2) / n) + 3;
    const hp = ((H - pad * 2) * e.ports) / max, hf = ((H - pad * 2) * e.findings) / max;
    out += `<rect class="bp" x="${x}" y="${H - pad - hp}" width="${bw / 2}" height="${hp}" rx="2"><title>${fmtDate(e.time)} · ${e.ports} port(s)</title></rect>`;
    out += `<rect class="bf" x="${x + bw / 2 + 1}" y="${H - pad - hf}" width="${bw / 2}" height="${hf}" rx="2"><title>${fmtDate(e.time)} · ${e.findings} constat(s)</title></rect>`;
    if (n <= 12 || i % Math.ceil(n / 12) === 0) out += `<text x="${x}" y="${H - 6}">${new Date(e.time * 1000).toLocaleDateString("fr-FR", { day: "2-digit", month: "2-digit" })}</text>`;
  });
  out += `<text x="2" y="${pad - 6}">${max}</text>`;
  svg.innerHTML = out;
}
$("#hist-table").addEventListener("click", async (ev) => {
  const v = ev.target.closest("[data-hview]"), r = ev.target.closest("[data-hrep]");
  if (r) { makeReport(histList[+r.dataset.hrep].file, r, $("#net-msg")); return; }
  if (!v) return;
  const e = histList[+v.dataset.hview];
  const box = $("#hist-detail");
  box.innerHTML = `<p class="muted"><span class="spinner sm"></span> Lecture…</p>`;
  try {
    const { snapshot: s, diff } = await invoke("net_history_get", { file: e.file }, 15000);
    const all = s.hosts.flatMap((h) => h.findings || []);
    const { score, grade, counts } = secScore(all);
    box.innerHTML = `<div class="card sec-card"><div class="sec-sum">
      ${s.kind === "ports" ? gradeRing(score, grade) : `<div class="grade" style="--gc:var(--accent)"><div class="gl"><div><b>${s.hosts.length}</b><span>appareil(s)</span></div></div></div>`}
      <div><h2>${s.kind === "ports" ? "Scan de ports" : "Découverte"} · <span class="mono">${esc(s.target)}</span></h2>
        <p class="muted small-text">${fmtDate(s.time)}${s.profile ? " · profil " + esc(s.profile) : ""} · ${plural(s.hosts.length, "appareil", "appareils")}</p>
        ${s.kind === "ports" ? sevStack(counts) : ""}</div>
      ${diffBlock(diff, diff ? "Changements depuis le " + fmtDate(diff.since) : "Évolution")}
    </div></div>` + s.hosts.filter((h) => h.ports.length || (h.findings || []).length).map((h) => `<div class="card port-card">
      <h3><span class="mono">${esc(h.ip)}</span> ${esc(h.name || "")} ${h.os ? `<span class="tag info">${esc(h.os)}</span>` : ""}</h3>
      <p class="small-text">${h.ports.map((p) => `<span class="tag info mono">${p.port}/${esc(p.proto)} ${esc([p.service, p.product, p.version].filter(Boolean).join(" "))}</span>`).join(" ") || "–"}</p>
      ${findingsTable(h.findings || [])}</div>`).join("");
    animateRings(box);
    box.scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    box.innerHTML = `<p class="bad">${esc(errText(err))}</p>`;
  }
});

/* Traceroute */
function fillTraceTargets() {
  const opts = new Set();
  (netOverview ? netOverview.scope : []).forEach((e) => { if (!e.target.includes("/") || e.target.endsWith("/32")) opts.add(e.target.replace(/\/32$/, "")); });
  netHosts.forEach((h) => { if (!h.is_self) opts.add(h.ip); });
  if (netOverview) netOverview.interfaces.forEach((i) => i.gateways.forEach((g) => { if (g.includes(".")) opts.add(g); }));
  $("#tr-list").innerHTML = [...opts].map((o) => `<option value="${esc(o)}">`).join("");
  if (!$("#tr-target").value && opts.size) $("#tr-target").value = [...opts][0];
}
$("#btn-trace").addEventListener("click", async () => {
  const target = $("#tr-target").value.trim();
  if (!target) return;
  showMsg($("#tr-msg"), "", false);
  $("#tr-run").hidden = false;
  $("#btn-trace").disabled = true;
  try {
    const t = await invoke("net_traceroute", { target, maxHops: +$("#tr-hops").value }, 0);
    const pub = t.hops.map((h) => h.ip).filter((ip) => ip && !/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip));
    const geo = new Map();
    if (pub.length) { try { (await invoke("osint_lookup", { ips: pub }, 30000)).forEach((i) => geo.set(i.ip, i)); } catch {} }
    renderTrace(t, geo);
  } catch (e) {
    showMsg($("#tr-msg"), errText(e), true);
  } finally {
    $("#tr-run").hidden = true;
    $("#btn-trace").disabled = false;
  }
});
function renderTrace(t, geo) {
  const avg = (h) => { const v = h.rtt_ms.filter((x) => x != null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; };
  const maxR = Math.max(1, ...t.hops.map((h) => avg(h) || 0));
  const countries = new Set(t.hops.map((h) => h.ip && geo.get(h.ip)?.country).filter(Boolean));
  const last = [...t.hops].reverse().find((h) => avg(h) != null);
  const silent = t.hops.filter((h) => !h.ip).length;
  const kpi = (tone, k, v, sub, verdict, vv) => `<div class="kpi" data-tone="${tone}" data-v="${vv}"><div class="kpi-top"><span class="k">${k}</span><span class="verdict" data-v="${vv}">${verdict}</span></div><span class="v">${v}</span><span class="sub">${sub}</span></div>`;
  $("#tr-result").innerHTML = `<div class="kpis trace-kpis">
      ${kpi("accent", "Destination", `<span class="mono" style="font-size:22px">${esc(t.target)}</span>`, t.reached ? "atteinte" : "non atteinte", t.reached ? "✓ Atteinte" : "! Non atteinte", t.reached ? "ok" : "warn")}
      ${kpi("accent2", "Sauts", t.hops.length, `${silent} routeur(s) muet(s)`, `${t.seconds.toFixed(1)} s`, "idle")}
      ${kpi("warn", "Latence finale", last ? Math.round(avg(last)) + " ms" : "–", "moyenne des essais", last && avg(last) > 150 ? "Lente" : "Bonne", last && avg(last) > 150 ? "warn" : "ok")}
      ${kpi("accent", "Pays traversés", countries.size, [...countries].map((c) => flag(c) + " " + esc(cname(c))).join(", ") || "réseau local seulement", countries.size > 1 ? "International" : "Local", "idle")}
    </div>
    <div class="card"><h2>Chemin jusqu'à ${esc(t.target)}</h2><ol class="hops">${t.hops.map((h, i) => {
      const a = avg(h), g = h.ip && geo.get(h.ip);
      const col = a == null ? "var(--muted)" : a > 150 ? "var(--bad)" : a > 60 ? "var(--warn)" : "var(--ok)";
      return `<li class="hop${h.ip ? "" : " silent"}${h.reached ? " dest" : ""}" style="animation-delay:${i * 0.04}s">
        <span class="n">${h.ttl}</span>
        <span class="who"><b>${h.ip ? esc(h.ip) : "*"}</b><span>${h.ip ? esc(h.name || (h.reached ? "destination" : "routeur")) : "ne répond pas (filtré)"}</span></span>
        <span class="geo">${g && g.country ? flag(g.country) + " " + esc(cname(g.country)) + (g.org ? ` <span class="muted small-text">· ${esc(g.org)}</span>` : "") : h.ip ? '<span class="muted">réseau privé</span>' : ""}</span>
        <span class="rtt" style="--rc:${col}"><i style="--w:${a == null ? 0 : Math.max(3, (100 * a) / maxR)}%"></i>${h.rtt_ms.map((x) => (x == null ? "*" : x)).join(" / ")} ms</span>
      </li>`;
    }).join("")}</ol></div>`;
}

async function loadConnections() {
  const tb = $("#conn-table tbody");
  try {
    let list = await invoke("net_connections", undefined, 15000);
    const total = list.length;
    if (!$("#conn-listen").checked) list = list.filter((c) => c.remote_ip);
    if ($("#conn-internet").checked) list = list.filter((c) => c.remote_public);
    list.sort((a, b) => (a.process || "").localeCompare(b.process || "") || a.pid - b.pid);
    $("#conn-count").textContent = `${list.length} connexion(s) affichée(s) sur ${total}.`;
    const addr = (ip, port) => (ip && ip.includes(":") ? `[${ip}]` : ip) + ":" + port;
    tb.innerHTML = list.map((c) => `
      <tr>
        <td title="${esc(c.path || (c.protected ? "Programme d'un compte système : chemin visible seulement en administrateur" : ""))}">${esc(c.process || "programme inconnu")}${c.protected ? ' <span class="muted" title="processus système">🔒</span>' : ""}${(c.services || []).length ? `<br><span class="muted small-text">service${c.services.length > 1 ? "s" : ""} : ${esc(c.services.slice(0, 3).join(", "))}${c.services.length > 3 ? "…" : ""}</span>` : ""}</td>
        <td class="mono">${c.pid}</td>
        <td>${c.proto}</td>
        <td class="mono">${esc(addr(c.local_ip, c.local_port))}</td>
        <td class="mono">${c.remote_ip ? esc(addr(c.remote_ip, c.remote_port)) : "–"}</td>
        <td class="cc" data-ip="${esc(c.remote_ip || "")}">${c.remote_ip && !c.remote_public ? '<span class="muted">local</span>' : "–"}</td>
        <td class="state-${c.state}">${esc(c.state.replace("_", " "))}</td>
      </tr>`).join("");
    const pub = [...new Set(list.filter((c) => c.remote_public).map((c) => c.remote_ip))];
    if (pub.length) {
      const infos = await invoke("osint_lookup", { ips: pub }, 30000);
      const by = Object.fromEntries(infos.map((i) => [i.ip, i]));
      tb.querySelectorAll("td.cc").forEach((td) => {
        const i = by[td.dataset.ip];
        if (!i) return;
        td.innerHTML = (i.country ? esc(cname(i.country)) : "?") + (i.org ? `<br><span class="muted small-text">${esc(i.org)}</span>` : "") +
          i.blocklists.map((h) => ` <span class="tag" title="${esc(h.meaning)}">${esc(h.list)}</span>`).join("");
      });
    }
  } catch (e) {
    $("#conn-count").textContent = "Lecture impossible : " + errText(e);
  }
}
$("#btn-conns").addEventListener("click", loadConnections);
// Connexions en direct : relues toutes les 3 s tant que l'onglet est visible.
let connBusy = false;
setInterval(async () => {
  if (!$("#conn-live").checked || document.hidden || !$("#view-network").classList.contains("active") || !$("#pane-conns").classList.contains("active") || connBusy) return;
  connBusy = true;
  try { await loadConnections(); } finally { connBusy = false; }
}, 3000);
// Journal d'audit en direct.
setInterval(() => {
  if (!document.hidden && $("#view-network").classList.contains("active") && $("#pane-audit").classList.contains("active")) loadAudit();
}, 5000);
$("#conn-internet").addEventListener("change", loadConnections);
$("#conn-listen").addEventListener("change", loadConnections);

const AUDIT_TEXT = { scope_add: "Ajout au périmètre", scope_remove: "Retrait du périmètre", discover: "Découverte", port_scan: "Scan de ports", capture: "Capture de paquets", capture_failed: "Capture échouée", refused: "Refusé (hors périmètre)" };
async function loadAudit() {
  try {
    const items = await invoke("net_audit", { limit: 200 });
    $("#audit-empty").hidden = items.length > 0;
    $("#audit-list").innerHTML = items.map((e) => {
      const d = e.detail || {};
      const bits = [];
      if (d.found != null) bits.push(d.found + " appareil(s) sur " + d.addresses + " adresse(s)");
      if (d.open) bits.push(d.open.length + " port(s) ouvert(s) sur " + d.ports + " testé(s)");
      if (d.label) bits.push(d.label);
      if (d.reason) bits.push(d.reason);
      if (d.packets != null) bits.push(d.packets + " paquet(s), " + d.alerts + " alerte(s)");
      if (d.error) bits.push(d.error);
      if (d.cancelled) bits.push("arrêté");
      return `<li>
        <div class="when">${fmtDate(e.time)}</div>
        <div class="what"><span class="tag ${e.action === "refused" ? "" : "info"}">${esc(AUDIT_TEXT[e.action] || e.action)}</span>
          <strong class="mono">${esc(e.target)}</strong> <span class="muted">par ${esc(e.user)}</span>
          ${bits.length ? `<div class="mono">${esc(bits.join(" · "))}</div>` : ""}</div>
      </li>`;
    }).join("");
  } catch (e) {
    $("#audit-empty").hidden = false;
    $("#audit-empty p").textContent = "Journal d'audit illisible : " + errText(e);
  }
}


/* ---------- capture (pktmon) ---------- */
let capTimer = null;
const fmtBytes = (n) => n >= 1e9 ? (n / 1e9).toFixed(1) + " Go" : n >= 1e6 ? (n / 1e6).toFixed(1) + " Mo" : n >= 1e3 ? (n / 1e3).toFixed(0) + " ko" : n + " o";

async function checkCapture() {
  try {
    const ok = await invoke("net_capture_available");
    if (!ok) {
      $("#btn-capture").disabled = true;
      $("#cap-help").textContent = "pktmon est absent : la capture demande Windows 10 version 2004 (mai 2020) ou plus récent.";
    }
  } catch (_) {}
}

$("#btn-capture").addEventListener("click", async () => {
  const seconds = parseInt($("#cap-seconds").value, 10);
  showMsg($("#cap-msg"), "Windows va vous demander l'autorisation administrateur.", false);
  $("#btn-capture").disabled = true;
  $("#cap-run").hidden = false;
  $("#cap-result").innerHTML = "";
  const t0 = Date.now();
  resetLive();
  capTimer = setInterval(async () => {
    const el = Math.floor((Date.now() - t0) / 1000);
    $("#cap-bar").style.width = Math.min(100, (100 * el) / seconds) + "%";
    $("#cap-run-text").textContent = el < seconds ? `${el} s / ${seconds} s` : "Analyse finale des paquets…";
    try { renderLive(await invoke("net_capture_live", undefined, 3000), el); } catch (_) {}
  }, 1000);
  try {
    const r = await invoke("net_capture", { seconds }, 0);
    showMsg($("#cap-msg"), "", false);
    renderCapture(r);
  } catch (e) {
    showMsg($("#cap-msg"), errText(e), true);
  } finally {
    clearInterval(capTimer);
    $("#cap-run").hidden = true;
    $("#btn-capture").disabled = false;
  }
});
$("#btn-cap-stop").addEventListener("click", () => invoke("net_capture_stop").catch(() => {}));

/* Affichage en direct de la capture. */
let liveSeq = 0;
function resetLive() {
  liveSeq = 0;
  $("#cl-table tbody").innerHTML = `<tr><td colspan="6" class="muted">En attente des premiers paquets (acceptez la demande administrateur)…</td></tr>`;
  ["#cl-packets", "#cl-alerts"].forEach((k) => { $(k).textContent = "0"; });
  $("#cl-bytes").textContent = "0 o";
  $("#cl-rate").textContent = "0 o/s";
  $("#cl-chart").innerHTML = "";
  $("#cl-sites").innerHTML = '<li class="muted">–</li>';
  $("#cl-protos").innerHTML = "";
  $("#cl-note").textContent = "";
}
const PROTO_CLASS = { HTTPS: "p-https", HTTP: "p-http", DNS: "p-dns", "QUIC (HTTP/3)": "p-https", ARP: "p-arp", ICMP: "p-icmp" };
function renderLive(s, el) {
  if (!s) return;
  $("#cl-packets").textContent = s.packets.toLocaleString("fr-FR");
  $("#cl-bytes").textContent = fmtBytes(s.bytes);
  const r = s.rate.length ? s.rate[s.rate.length - 1] : 0;
  $("#cl-rate").textContent = fmtBytes(r) + "/s";
  const al = s.analysis.alerts.length;
  $("#cl-alerts").textContent = al;
  $("#cl-alerts").classList.toggle("bad", al > 0);
  if (!s.live && el > 4) $("#cl-note").textContent = "L'aperçu en direct n'est pas disponible sur cet ordinateur : le rapport complet s'affichera à la fin de la capture.";
  else if (s.live && !s.packets && el > 6) $("#cl-note").textContent = "Aucun paquet pour l'instant : le trafic capturé est limité aux adresses de votre périmètre.";
  else $("#cl-note").textContent = "";
  // Débit : une barre par seconde.
  const rate = s.rate.slice(-60), max = Math.max(1, ...rate), w = 300 / 60;
  $("#cl-chart").innerHTML = rate.map((v, i) => { const h = (v / max) * 56; return `<rect x="${(i + 60 - rate.length) * w + 0.5}" y="${60 - h}" width="${w - 1}" height="${h}" rx="1"/>`; }).join("");
  // Nouveaux paquets, les plus récents en haut.
  const fresh = s.recent.filter((p) => p.seq > liveSeq);
  if (fresh.length) {
    if (liveSeq === 0) $("#cl-table tbody").innerHTML = "";
    liveSeq = fresh[fresh.length - 1].seq;
    const fmtT = (ms) => (ms / 1000).toFixed(2) + " s";
    const port = (ip, p) => (p ? `${esc(ip)}<span class="muted">:${p}</span>` : esc(ip));
    const rows = fresh.slice(-60).reverse().map((p) => `<tr class="pk ${PROTO_CLASS[p.proto] || ""}"><td class="mono">${fmtT(p.ms)}</td><td class="mono">${port(p.src, p.sport)}</td><td class="mono">${port(p.dst, p.dport)}</td><td><span class="proto">${esc(p.proto)}</span></td><td class="mono">${p.len}</td><td class="details">${esc(p.info)}</td></tr>`).join("");
    const tb = $("#cl-table tbody");
    tb.insertAdjacentHTML("afterbegin", rows);
    while (tb.rows.length > 200) tb.deleteRow(tb.rows.length - 1);
  }
  const sites = [...s.analysis.tls_sites.map((x) => ["HTTPS", x]), ...s.analysis.http_sites.map((x) => ["HTTP", x]), ...s.analysis.dns.map((x) => ["DNS", x])].slice(0, 12);
  $("#cl-sites").innerHTML = sites.map(([k, x]) => `<li><span class="proto">${k}</span> ${esc(x.name)} <span class="muted">× ${x.count}</span></li>`).join("") || '<li class="muted">Aucun pour l\'instant.</li>';
  const pt = s.analysis.protocols.slice(0, 8), pmax = Math.max(1, ...pt.map((p) => p.count));
  $("#cl-protos").innerHTML = pt.map((p) => `<div class="mb"><span>${esc(p.name)}</span><i style="width:${(p.count / pmax) * 100}%"></i><b>${p.count}</b></div>`).join("");
}

function countList(items, empty) {
  return items.length ? `<ul class="paths">${items.map((c) => `<li>${esc(c.name)} <span class="muted">× ${c.count}</span></li>`).join("")}</ul>` : `<p class="muted small-text">${empty}</p>`;
}

function renderCapture(r) {
  const a = r.analysis;
  if (window.netmapSetRelations) window.netmapSetRelations(a.relations);
  const high = a.alerts.filter((x) => x.severity === "élevée").length;
  const banner = `<div class="result-banner ${high ? "bad" : "ok"}"><strong>${a.alerts.length ? a.alerts.length + " alerte(s)" : "Aucune alerte"} · ${a.packets.toLocaleString("fr-FR")} paquets, ${fmtBytes(a.bytes)}</strong>` +
    `<span>Capture de ${r.capture_seconds.toFixed(0)} s${r.stopped_early ? " (arrêtée)" : ""} · fichier ${esc(r.file)} (ouvrable avec Wireshark)</span></div>`;
  const alerts = a.alerts.length ? `<div class="card port-card"><h3>Alertes</h3><ul class="reasons">${a.alerts.map((x) =>
    `<li><span class="tag ${x.severity === "élevée" ? "" : "warn"}">${esc(x.severity)}</span> ${esc(x.text)}</li>`).join("")}</ul></div>` : "";
  const protos = `<p class="muted">${a.protocols.map((c) => `${esc(c.name)} <strong>${c.count}</strong>`).join(" · ")}</p>`;
  const hosts = `<div class="table-wrap"><table class="table"><thead><tr><th>Machine</th><th>Envoyé</th><th>Reçu</th><th>Paquets</th></tr></thead><tbody>${a.hosts.slice(0, 15).map((h) => `
    <tr><td class="mono">${esc(h.ip)}${h.public ? ' <span class="tag info">Internet</span>' : ""}</td><td>${fmtBytes(h.bytes_sent)}</td><td>${fmtBytes(h.bytes_received)}</td><td>${h.packets}</td></tr>`).join("")}</tbody></table></div>`;
  const convs = `<div class="table-wrap"><table class="table"><thead><tr><th>Entre</th><th>Et</th><th>Service</th><th>Volume</th></tr></thead><tbody>${a.conversations.slice(0, 15).map((c) => `
    <tr><td class="mono">${esc(c.a)}</td><td class="mono">${esc(c.b)}</td><td>${esc(c.service || c.proto)}${c.port ? " (" + c.port + ")" : ""}</td><td>${fmtBytes(c.bytes)}</td></tr>`).join("")}</tbody></table></div>`;
  $("#cap-result").innerHTML = banner + alerts + `
    <div class="card port-card"><h3>Protocoles</h3>${protos}</div>
    <div class="net-grid port-card">
      <div class="card"><h3>Machines qui échangent le plus</h3>${hosts}</div>
      <div class="card"><h3>Conversations</h3>${convs}</div>
    </div>
    <div class="grid2">
      <div class="card"><h3>Sites HTTPS contactés</h3>${countList(a.tls_sites, "Aucun.")}</div>
      <div class="card"><h3>Noms DNS demandés</h3>${countList(a.dns, "Aucun.")}</div>
    </div>
    ${a.http_sites.length ? `<div class="card port-card"><h3>Sites HTTP en clair</h3>${countList(a.http_sites, "")}</div>` : ""}`;
}

/* ---------- journal ---------- */
function behaviorWho(e) {
  if (e.actor && e.actor.kind === "process") {
    const img = e.image ? e.image.split(/[\\/]/).pop() : "?";
    return `${img} (processus ${e.actor.pid})`;
  }
  return "activité dans " + ((e.actor && e.actor.path) || "?");
}
// Événements de l'autoprotection. Depuis la 0.18, chaque arrêt non signalé de
// la protection est expliqué d'après le journal de Windows (kind, title, severity, cause).
const STOP_KIND = {
  pc_restart: ["Ordinateur redémarré", "info"],
  planned: ["Relance prévue", "info"],
  pc_unexpected: ["Arrêt inattendu du PC", "warn"],
  service_crashed: ["Plantage de la protection", "warn"],
  service_killed: ["Arrêt forcé de la protection", "bad"],
  recovered: ["Protection relancée", "warn"],
  harden_failed: ["Autoprotection partielle", "warn"],
};
function causeHtml(c) {
  if (!c) return "";
  const rows = (c.details || []).filter((d) => d[1]).map((d) => `<li><span class="muted">${esc(d[0])} :</span> ${esc(d[1])}</li>`).join("");
  return `<div class="cause"><span class="muted small-text">Journal de Windows, ${fmtDate(c.time)} · événement ${c.id} (${esc(c.provider)})</span>${rows ? `<ul class="reasons">${rows}</ul>` : ""}</div>`;
}
function selfProtectionHtml(e) {
  const [label, tone] = STOP_KIND[e.kind] || ["Autoprotection", "warn"];
  const cls = tone === "info" ? "tag ok" : tone === "bad" ? "tag" : "tag warn";
  const old = e.kind === "recovered";
  return `
    <li data-sp-time="${e.time}">
      <div class="when">${fmtDate(e.time)}</div>
      <div class="what">
        <span class="${cls}">${esc(label)}</span> ${e.title ? `<strong>${esc(e.title)}</strong>` : ""}
        <div>${esc(e.detail)}</div>
        ${causeHtml(e.cause)}
        ${old ? `<div class="explain-old"><button class="link" data-explain-old="${e.time}">Expliquer avec le journal de Windows</button><span class="muted small-text"> (alerte d'une version précédente, qui ne savait pas encore distinguer un redémarrage d'un arrêt forcé)</span></div>` : ""}
      </div>
    </li>`;
}
document.addEventListener("click", async (ev) => {
  const b = ev.target.closest("[data-explain-old]");
  if (!b) return;
  const box = b.parentElement;
  box.innerHTML = '<span class="muted small-text">Lecture du journal de Windows…</span>';
  try {
    const d = await invoke("explain_old_stop", { time: Number(b.dataset.explainOld) }, 30000);
    const tone = d.severity === "grave" ? "bad" : d.severity === "info" ? "info" : "warn";
    box.innerHTML = `<div class="explained ${tone}"><strong>${esc(d.title)}</strong><div>${esc(d.detail)}</div>${causeHtml(d.cause)}</div>`;
  } catch (e) {
    box.innerHTML = `<span class="msg error">Journal de Windows illisible : ${esc(errText(e))}</span>`;
  }
});
function renderEvent(e) {
  if (["decoy_touched", "logon_attack", "posture_changed", "learned"].includes(e.event) && window.shieldEventHtml) {
    const h = window.shieldEventHtml(e);
    return `<li><div class="when">${fmtDate(e.time)}</div><div class="what">${h.replace(/^<li[^>]*>/, "").replace(/<\/li>$/, "").replace(/<span class="when">[^<]*<\/span>/, "")}</div></li>`;
  }
  if (e.event === "exploit_behavior" || e.event === "risky_file" || e.event === "files_restored" || e.event === "script_threat") {
    return `<li><div class="when">${fmtDate(e.time)}</div><div class="what">${advEventHtml(e)}</div></li>`;
  }
  if (e.event === "self_protection") return selfProtectionHtml(e);
  if (e.event === "behavior") {
    const lvl = e.level === "block" ? '<span class="tag">Rançongiciel bloqué</span>' : '<span class="tag warn">Comportement suspect</span>';
    return `
    <li>
      <div class="when">${fmtDate(e.time)}</div>
      <div class="what">
        ${lvl} <strong>${esc(behaviorWho(e))}</strong> <span class="muted">score ${e.score}</span>
        <ul class="reasons">${(e.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
        ${(e.actions || []).length ? `<div class="actions">${(e.actions || []).map(esc).join(" · ")}</div>` : ""}
        ${(e.samples || []).length ? `<div class="mono">${esc(e.samples[0])}</div>` : ""}
      </div>
    </li>`;
  }
  return `
    <li>
      <div class="when">${fmtDate(e.time)}</div>
      <div class="what">
        <span class="tag">${esc((e.detections || []).map((d) => d.rule).join(", "))}</span>
        ${(e.detections || []).some((d) => d.author) ? `<span class="muted small-text">règle de ${esc([...new Set((e.detections || []).map((d) => d.author).filter(Boolean))].join(", "))}</span>` : ""}
        ${e.quarantine_id ? '<span class="tag ok">En quarantaine</span>' : ""}
        <div class="mono">${esc(e.path)}</div>
      </div>
    </li>`;
}
async function loadJournal() {
  try {
    const items = await invoke("recent_events", { limit: 200 });
    $("#j-empty").hidden = items.length > 0;
    $("#j-list").innerHTML = items.map(renderEvent).join("");
  } catch (e) {
    $("#j-empty").hidden = false;
    $("#j-list").innerHTML = "";
    $("#j-empty p").textContent = "Journal illisible : " + (e && e.message ? e.message : e);
  }
}

/* Bandeau d'alerte : comportement suspect dans les dernières 24 h. */
async function refreshAlert() {
  try {
    const items = await invoke("recent_events", { limit: 50 });
    const now = Date.now() / 1000;
    const b = items.find((e) => e.event === "behavior" && now - e.time < 86400);
    const tp = items.find((e) => e.event === "self_protection" && ["recovered", "service_killed", "service_crashed", "pc_unexpected"].includes(e.kind) && now - e.time < 86400);
    const on = serviceState === "running";
    setMod("self", !on ? "warn" : tp ? "bad" : "ok", !on ? "Inactive (fonctionne avec la protection en temps réel)"
      : tp ? `${tp.title || "Arrêt anormal"} le ${fmtDate(tp.time)} : protection relancée` : "Active · service verrouillé, relancé automatiquement");
    $("#behavior-alert").hidden = !b && !tp;
    if (!b && tp) {
      $("#ba-title").textContent = tp.title || "Arrêt anormal de la protection";
      $("#ba-text").textContent = tp.kind === "recovered"
        ? `${fmtDate(tp.time)}. La protection s'est arrêtée sans prévenir puis a été relancée. Ouvrez le journal pour savoir, d'après Windows, si c'était un redémarrage, une mise à jour ou un arrêt forcé.`
        : `${fmtDate(tp.time)}. ${tp.detail || ""}`;
    }
    if (b) {
      $("#ba-title").textContent = b.level === "block" ? "Rançongiciel bloqué" : "Comportement suspect détecté";
      $("#ba-text").textContent = `${behaviorWho(b)} — ${fmtDate(b.time)}. ${(b.actions || []).join(", ")}`;
    }
  } catch (_) {}
}
$("#ba-more").addEventListener("click", () => show("journal"));

refreshStatus();
refreshAlert();
loadFeedHistory();
loadThreatStats();
setInterval(loadThreatStats, 60000);
setTimeout(liveTick, 400);
setInterval(() => { if ($("#view-home").classList.contains("active")) { refreshStatus(); refreshAlert(); liveTick(); } }, 5000);

/* ---------- carte des menaces ---------- */
const W = window.WORLD;
const cname = (cc) => (cc && W.countries[cc] ? W.countries[cc].n : cc || "inconnu");
let mapData = null;
let mapSel = null;
let mapBusy = false;
let mapTimer = null;
let osintStatus = null;
let osintAutoDone = false;

function initWorld(svg) {
  if (svg.dataset.ready) return false;
  svg.setAttribute("viewBox", `0 0 ${W.w} ${W.h}`);
  const paths = Object.entries(W.countries).filter(([, c]) => c.d)
    .map(([cc, c]) => `<path class="cty" data-cc="${cc}" d="${c.d}"/>`).join("");
  svg.innerHTML = `<rect class="sea" width="${W.w}" height="${W.h}"/><g class="w-land">${paths}</g><g class="w-arcs"></g><g class="w-dots"></g>`;
  svg.dataset.ready = "1";
  return true;
}

// Dessine pays colorés, liaisons depuis « chez moi » et points sur une carte du monde.
function paintWorld(svg, m, sel) {
  const byCc = Object.fromEntries(m.countries.map((c) => [c.code, c]));
  const max = Math.max(1, ...m.countries.map((c) => c.endpoints));
  const level = (n) => (n <= 0 ? 0 : Math.min(4, 1 + Math.floor((Math.log(n) / Math.log(max + 1)) * 4)));
  svg.querySelectorAll(".w-land .cty").forEach((p) => {
    const cc = p.dataset.cc, st = byCc[cc];
    p.setAttribute("class", "cty" + (st ? " l" + level(st.endpoints) : "") + (st && st.blocked ? " blk" : "") +
      (cc === m.home ? " home" : "") + (cc === sel ? " sel" : ""));
  });
  const home = m.home && W.countries[m.home] ? W.countries[m.home].c : null;
  let arcs = "", dots = "";
  for (const c of [...m.countries].reverse()) {
    const w = W.countries[c.code];
    if (!w) continue;
    const [x, y] = w.c;
    const bad = c.blocked > 0;
    const cls = (bad ? " blk" : "") + (c.code === sel ? " sel" : "");
    if (home && c.code !== m.home) {
      const [hx, hy] = home;
      const dx = x - hx, dy = y - hy, d = Math.hypot(dx, dy) || 1;
      const cx = (hx + x) / 2 + (dy / d) * d * 0.18, cy = (hy + y) / 2 - Math.abs(dx / d) * d * 0.18 - d * 0.05;
      const sw = (0.6 + Math.log2(1 + c.endpoints) * 0.45).toFixed(2);
      const path = `M${hx},${hy} Q${cx.toFixed(1)},${cy.toFixed(1)} ${x},${y}`;
      arcs += `<path class="arc${cls}" style="stroke-width:${sw}" d="${path}"/>`;
      // Paquet lumineux qui voyage le long de la liaison.
      const dur = (2.2 + (d / 400)).toFixed(1);
      arcs += `<circle class="packet${cls}" r="${bad ? 2.4 : 1.6}"><animateMotion dur="${dur}s" repeatCount="indefinite" path="${path}" begin="-${(Math.random() * dur).toFixed(1)}s"/></circle>`;
    }
    const r = (2 + Math.sqrt(c.endpoints) * 1.1).toFixed(1);
    dots += `<circle class="dot${cls}" data-cc="${c.code}" cx="${x}" cy="${y}" r="${r}"/>`;
    if (bad) dots += `<circle class="pulse" cx="${x}" cy="${y}" r="${r}"/>`;
  }
  if (home) dots += `<circle class="homept" cx="${home[0]}" cy="${home[1]}" r="4"/><circle class="pulse home" cx="${home[0]}" cy="${home[1]}" r="4"/>`;
  svg.querySelector(".w-arcs").innerHTML = arcs;
  svg.querySelector(".w-dots").innerHTML = dots;
  return home;
}

function buildWorld() {
  const svg = $("#world");
  if (!initWorld(svg)) return;
  const tip = $("#map-tip");
  svg.addEventListener("mousemove", (ev) => {
    const cc = ev.target.dataset && ev.target.dataset.cc;
    if (!cc) { tip.hidden = true; return; }
    const st = mapData && mapData.countries.find((c) => c.code === cc);
    const home = mapData && mapData.home === cc;
    tip.innerHTML = `<strong>${esc(cname(cc))}</strong>` + (home ? " · chez moi" : "") +
      (st ? `<br>${st.endpoints} machine(s), ${st.connections} connexion(s)${st.bytes ? ", " + fmtBytes(st.bytes) : ""}` +
        (st.blocked ? `<br><b class="bad">${st.blocked} adresse(s) listée(s)</b>` : "") : "<br>aucune communication");
    const r = svg.parentElement.getBoundingClientRect();
    tip.style.left = Math.min(ev.clientX - r.left + 14, r.width - 230) + "px";
    tip.style.top = (ev.clientY - r.top + 14) + "px";
    tip.hidden = false;
  });
  svg.addEventListener("mouseleave", () => { tip.hidden = true; });
  svg.addEventListener("click", (ev) => {
    const cc = ev.target.dataset && ev.target.dataset.cc;
    selectCountry(cc && cc !== mapSel ? cc : null);
  });
  const sel = $("#map-home");
  const opts = Object.entries(W.countries).map(([cc, c]) => [cc, c.n]).sort((a, b) => a[1].localeCompare(b[1], "fr"));
  sel.innerHTML = `<option value="">Automatique (Windows)</option>` + opts.map(([cc, n]) => `<option value="${cc}">${esc(n)}</option>`).join("");
}

function selectCountry(cc) {
  mapSel = cc;
  renderMap();
}

function renderMap() {
  const m = mapData;
  if (!m) return;
  const home = paintWorld($("#world"), m, mapSel);

  const blocked = m.endpoints.filter((e) => e.blocklists.length).length;
  renderMapKpis(m, blocked);
  const nb = $("#nav-map");
  nb.textContent = blocked;
  nb.hidden = blocked === 0;
  $("#map-sel-info").textContent = home ? "" : "Choisissez « Chez moi » pour tracer les liaisons.";

  $("#map-alerts").innerHTML = m.alerts.map((a) => `
    <div class="alert"><strong>Adresse malveillante connue</strong><span>${esc(a.text)}</span>
    <button class="link" data-ip="${esc(a.ip)}">Voir</button></div>`).join("");

  const cmax = Math.max(1, ...m.countries.map((c) => c.endpoints));
  $("#map-countries tbody").innerHTML = m.countries.map((c) => `
    <tr data-cc="${c.code}" class="${c.code === mapSel ? "sel" : ""}"><td>${flag(c.code)} ${esc(cname(c.code))} <span class="muted mono">${c.code}</span></td>
    <td><span class="cell-bar"><i style="width:${(c.endpoints / cmax) * 100}%"></i><b>${c.endpoints}</b></span></td><td>${c.connections}</td><td>${c.bytes ? fmtBytes(c.bytes) : "–"}</td>
    <td>${c.blocked ? `<span class="tag">${c.blocked}</span>` : "–"}</td></tr>`).join("") ||
    `<tr><td colspan="5" class="muted">Aucune communication avec Internet dans les sources choisies.</td></tr>`;

  const eps = mapSel ? m.endpoints.filter((e) => e.country === mapSel) : m.endpoints;
  $("#map-ep-filter").innerHTML = mapSel ? `· ${esc(cname(mapSel))} <button class="link" id="map-unsel">tout afficher</button>` : "";
  $("#map-endpoints tbody").innerHTML = eps.slice(0, 250).map((e) => `
    <tr class="${e.blocklists.length ? "risk" : ""}"><td class="mono">${esc(e.ip)}</td>
    <td>${e.country ? esc(cname(e.country)) : "–"}</td>
    <td>${e.asn ? `<span class="mono">AS${e.asn}</span> ${esc(e.org || "")}` : "–"}</td>
    <td>${esc(e.processes.join(", ") || (e.sources.includes("capture") ? "(capture)" : "–"))}</td>
    <td class="mono">${esc(e.ports.slice(0, 6).join(", "))}${e.ports.length > 6 ? "…" : ""}</td>
    <td>${e.blocklists.map((h) => `<span class="tag" title="${esc(h.meaning)}">${esc(h.list)}</span>`).join(" ") || "–"}</td></tr>`).join("") ||
    `<tr><td colspan="6" class="muted">Aucune machine.</td></tr>`;
  const un = $("#map-unsel");
  if (un) un.addEventListener("click", () => selectCountry(null));
}

/* Indicateurs visuels de la carte : chaque chiffre a un verdict et une petite représentation. */
const flag = (cc) => cc && cc.length === 2 ? String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 0x1f1a5 + c.charCodeAt(0))) : "🌐";
const SHARE_COLORS = ["var(--accent)", "var(--accent-2)", "var(--ok)", "var(--warn)", "color-mix(in srgb, var(--muted) 60%, transparent)"];
function setVerdict(id, v, text) {
  const el = $(id);
  el.dataset.v = v;
  el.textContent = (v === "ok" ? "✓ " : v === "bad" ? "! " : "") + text;
  const k = el.closest(".kpi");
  if (k) k.dataset.v = v;
}
function renderMapKpis(m, blocked) {
  // Pays : barre de répartition des machines par pays (5 premiers + autres).
  countUp($("#ms-countries"), m.countries.length);
  const tot = Math.max(1, m.countries.reduce((a, c) => a + c.endpoints, 0));
  const top = [...m.countries].sort((a, b) => b.endpoints - a.endpoints).slice(0, 4);
  const rest = tot - top.reduce((a, c) => a + c.endpoints, 0);
  const parts = top.map((c, i) => ({ label: `${flag(c.code)} ${cname(c.code)}`, n: c.endpoints, col: SHARE_COLORS[i], bad: c.blocked > 0 }));
  if (rest > 0 && m.countries.length) parts.push({ label: "autres", n: rest, col: SHARE_COLORS[4] });
  $("#mx-countries").innerHTML = m.countries.length
    ? `<div class="share-bar">${parts.map((p) => `<i style="width:${(p.n / tot) * 100}%;background:${p.col}" title="${esc(p.label)} : ${p.n}"></i>`).join("")}</div>
       <ul class="share-legend">${parts.map((p) => `<li${p.bad ? ' class="bad"' : ""}><i style="background:${p.col}"></i>${esc(p.label)}<b>${Math.round((p.n / tot) * 100)} %</b></li>`).join("")}</ul>`
    : '<p class="meaning">Aucune communication avec Internet pour l\'instant.</p>';
  const abroad = m.countries.filter((c) => c.code !== m.home).length;
  setVerdict("#mv-countries", m.countries.some((c) => c.blocked) ? "bad" : abroad > 15 ? "warn" : "ok",
    m.countries.some((c) => c.blocked) ? "Pays à risque" : abroad > 15 ? "Très dispersé" : m.countries.length ? "Habituel" : "Calme");
  // Machines : programmes qui en contactent le plus.
  countUp($("#ms-endpoints"), m.endpoints.length);
  const byProc = {};
  m.endpoints.forEach((e) => (e.processes.length ? e.processes : ["(capture)"]).forEach((p) => { byProc[p] = (byProc[p] || 0) + 1; }));
  const procs = Object.entries(byProc).sort((a, b) => b[1] - a[1]).slice(0, 3);
  const pmax = Math.max(1, ...procs.map((p) => p[1]));
  $("#mx-endpoints").innerHTML = procs.map(([p, n]) => `<div class="mb"><span title="${esc(p)}">${esc(p)}</span><i style="width:${(n / pmax) * 100}%"></i><b>${n}</b></div>`).join("") ||
    '<p class="meaning">Aucune machine distante.</p>';
  $("#ms-unknown").textContent = m.unknown ? `dont ${m.unknown} de pays inconnu` : "";
  setVerdict("#mv-endpoints", m.endpoints.length > 150 ? "warn" : "ok", m.endpoints.length > 150 ? "Beaucoup" : "Normal");
  // Adresses malveillantes : compteur + jauge de danger.
  countUp($("#ms-blocked"), blocked);
  const ratio = m.endpoints.length ? blocked / m.endpoints.length : 0;
  $("#mx-meter span").style.width = blocked ? Math.max(12, Math.min(100, ratio * 400)) + "%" : "0%";
  $("#mx-blocked").innerHTML = blocked
    ? `<b>${blocked} machine${blocked > 1 ? "s" : ""}</b> figure${blocked > 1 ? "nt" : ""} sur une liste publique d'adresses malveillantes. Détails dans le tableau ci-dessous.`
    : "Aucune machine contactée ne figure sur une liste d'adresses malveillantes.";
  setVerdict("#mv-blocked", blocked ? "bad" : "ok", blocked ? "Danger" : "Aucune");
  $("#ms-blocked-card").classList.toggle("bad", blocked > 0);
}

function renderOsintStatus(s) {
  osintStatus = s;
  const total = s.lists.reduce((a, l) => a + l.entries, 0);
  countUp($("#ms-lists"), total);
  $("#ms-lists-date").textContent = s.last_update ? "à jour du " + fmtDate(s.last_update) : "jamais téléchargées";
  // Fraîcheur : pleine le jour de la mise à jour, vide après 7 jours.
  const age = s.last_update ? (Date.now() / 1000 - s.last_update) / 86400 : Infinity;
  const g = $("#mg-lists");
  g.style.width = (age === Infinity ? 4 : Math.max(4, 100 - (age / 7) * 100)) + "%";
  const lv = age < 2 ? "ok" : age < 7 || age === Infinity ? "warn" : "bad";
  g.dataset.v = lv;
  setVerdict("#mv-lists", lv, age === Infinity ? "Jamais téléchargées" : age < 2 ? "À jour" : age < 7 ? "À rafraîchir" : "Périmées");
  $("#map-geo").textContent = `DB-IP (édition ${s.geo_edition}, CC BY 4.0)`;
  $("#map-sources").textContent = s.lists.map((l) => `${l.name} : ${l.entries.toLocaleString("fr-FR")}`).join(" · ") +
    ` · opérateurs : ${s.asn_entries ? s.asn_entries.toLocaleString("fr-FR") + " plages" : "non téléchargés"}`;
  const sel = $("#map-home");
  sel.value = s.home_from === "réglages" ? s.home : "";
  if (s.home_from === "windows") sel.options[0].textContent = `Automatique (Windows : ${cname(s.home)})`;
}

async function osintUpdate(full) {
  const b = $("#btn-osint-update");
  b.disabled = true;
  showMsg($("#map-msg"), full ? "Téléchargement des listes et des bases d'opérateurs (~40 Mo)…" : "Mise à jour des listes de blocage…", false);
  try {
    const items = await invoke("osint_update", { full }, full ? 600000 : 60000);
    const bad = items.filter((i) => !i.ok);
    showMsg($("#map-msg"), bad.length
      ? "Mise à jour incomplète : " + bad.map((i) => `${i.name} (${i.error})`).join(" ; ")
      : "Listes à jour : " + items.map((i) => `${i.name} ${i.entries.toLocaleString("fr-FR")}`).join(", ") + ".", bad.length > 0);
    renderOsintStatus(await invoke("osint_status"));
    await refreshMap();
  } catch (e) {
    showMsg($("#map-msg"), "Mise à jour impossible : " + errText(e), true);
  } finally {
    b.disabled = false;
  }
}

async function refreshMap() {
  if (mapBusy) return;
  const conns = $("#map-conns").checked, capture = $("#map-capture").checked;
  if (!conns && !capture) {
    showMsg($("#map-msg"), "Choisissez au moins une source : connexions actives ou dernière capture.", true);
    return;
  }
  mapBusy = true;
  $("#btn-map").disabled = true;
  try {
    mapData = await invoke("osint_map", { connections: conns, capture }, 60000);
    if (mapData.capture_error && capture) showMsg($("#map-msg"), "Capture : " + mapData.capture_error + ".", true);
    else if ($("#map-msg").classList.contains("error") && !$("#btn-osint-update").disabled) showMsg($("#map-msg"), "", false);
    renderMap();
  } catch (e) {
    showMsg($("#map-msg"), "Construction de la carte impossible : " + errText(e), true);
  } finally {
    mapBusy = false;
    $("#btn-map").disabled = false;
  }
}

async function loadMap() {
  buildWorld();
  try {
    renderOsintStatus(await invoke("osint_status", undefined, 30000));
  } catch (e) {
    showMsg($("#map-msg"), "Lecture des bases impossible : " + errText(e), true);
  }
  await refreshMap();
  // Listes de blocage (quelques Ko) rafraîchies automatiquement une fois par jour.
  if (osintStatus && !osintAutoDone && Date.now() / 1000 - osintStatus.last_update > 86400) {
    osintAutoDone = true;
    osintUpdate(osintStatus.asn_entries === 0);
  }
}

function mapLiveTick() {
  if ($("#map-live").checked && $("#view-map").classList.contains("active")) refreshMap();
}
$("#map-live").addEventListener("change", () => {
  clearInterval(mapTimer);
  if ($("#map-live").checked) mapTimer = setInterval(mapLiveTick, 5000);
});
$("#btn-map").addEventListener("click", refreshMap);
mapTimer = setInterval(mapLiveTick, 5000);
$("#map-conns").addEventListener("change", refreshMap);
$("#map-capture").addEventListener("change", refreshMap);
$("#btn-osint-update").addEventListener("click", () => osintUpdate(true));
$("#btn-osint-custom").addEventListener("click", async () => {
  try { await invoke("osint_open_custom"); } catch (e) { showMsg($("#map-msg"), "Ouverture impossible : " + errText(e), true); }
});
$("#map-home").addEventListener("change", async (ev) => {
  try {
    renderOsintStatus(await invoke("osint_set_home", { code: ev.target.value }));
    await refreshMap();
  } catch (e) {
    showMsg($("#map-msg"), "Enregistrement impossible : " + errText(e), true);
  }
});
$("#map-countries").addEventListener("click", (ev) => {
  const tr = ev.target.closest("tr[data-cc]");
  if (tr) selectCountry(tr.dataset.cc === mapSel ? null : tr.dataset.cc);
});
$("#map-alerts").addEventListener("click", (ev) => {
  const ip = ev.target.dataset && ev.target.dataset.ip;
  const e = ip && mapData && mapData.endpoints.find((x) => x.ip === ip);
  if (e) {
    selectCountry(e.country || null);
    $("#map-endpoints").scrollIntoView({ behavior: "smooth" });
  }
});

/* ---------- confidentialité (0.12) ---------- */
let privUsage = null, privBusy = false, privPane = "ptraffic", privSettingsLoaded = false;
let privStartup = null, privUnsigned = null, privFirewall = null, privCamera = null;
const blockedSet = new Set();
const fmtB = (n) => fmtBytes(n || 0);
const baseName = (p) => String(p || "").split(/[\\/]/).pop();
const dirName = (p) => { const s = String(p || ""); const i = Math.max(s.lastIndexOf("\\"), s.lastIndexOf("/")); return i > 0 ? s.slice(0, i) : ""; };
function sigChip(sig) {
  if (!sig) return '<span class="sig unk" title="Fichier non lisible ou programme système">?</span>';
  if (sig.status === "signed") {
    const ms = /^Microsoft/.test(sig.publisher);
    return `<span class="sig ${ms ? "ms" : "ok"}" title="Signé${sig.catalog ? " (catalogue Windows)" : ""}">✓ ${esc(sig.publisher)}</span>`;
  }
  if (sig.status === "unsigned") return '<span class="sig bad" title="Aucune signature numérique : l\'origine du programme n\'est pas garantie">Non signé</span>';
  if (sig.status === "invalid") return `<span class="sig bad" title="${esc(sig.reason)}">Signature invalide</span>`;
  return `<span class="sig unk" title="${esc(sig.reason || "")}">?</span>`;
}
function sparkPath(vals, w, h) {
  const n = vals.length;
  if (n < 2) return "";
  const max = Math.max(1, ...vals);
  return "M" + vals.map((v, i) => `${((i / (n - 1)) * w).toFixed(1)},${(h - 1 - (v / max) * (h - 3)).toFixed(1)}`).join(" L");
}
function privacyPane(p) {
  privPane = p;
  if (p === "ptraffic") refreshUsage();
  if (p === "pstartup") loadStartup();
  if (p === "pcamera") loadCamera();
  if (p === "punsigned") loadUnsigned(false);
  if (p === "pfirewall") loadFirewall();
}
async function loadPrivacy() {
  refreshUsage();
  loadCamera();
  loadFirewall();
  privacyPane(privPane);
}

async function refreshUsage() {
  if (privBusy) return;
  privBusy = true;
  try {
    privUsage = await invoke("privacy_usage", {}, 20000);
    renderUsage(privUsage);
  } catch (e) {
    showMsg($("#priv-msg"), "Lecture du trafic impossible : " + errText(e), true);
  } finally {
    privBusy = false;
  }
}

function renderUsage(u) {
  const progs = (u && u.programs) || [];
  const now = (u && u.now) || Date.now() / 1000;
  if (!u || !u.available) {
    $("#ptr-empty-text").textContent = u && u.service === "running"
      ? "La protection vient de démarrer : les premiers relevés arrivent dans quelques secondes."
      : "Le suivi est fait par la protection en temps réel. Activez-la depuis l'accueil : les programmes qui communiquent apparaîtront ici en quelques secondes.";
  }
  // Indicateur 1 : envoyé / reçu sur Internet + courbe de la dernière heure.
  const sent = progs.reduce((a, p) => a + p.sent_internet, 0), recv = progs.reduce((a, p) => a + p.recv_internet, 0);
  $("#ps-sent").textContent = fmtB(sent);
  const tot = Math.max(1, sent + recv), sp = sent / tot;
  $("#px-ratio").innerHTML = `<i style="width:${sp * 100}%;background:var(--accent)"></i><i style="width:${(1 - sp) * 100}%;background:var(--accent-2)"></i>`;
  $("#px-ratio-l").innerHTML = `<li><i style="background:var(--accent)"></i>envoyé<b>${Math.round(sp * 100)} %</b></li><li title="${esc(fmtB(recv))} reçus"><i style="background:var(--accent-2)"></i>reçu<b>${Math.round((1 - sp) * 100)} %</b></li>`;
  const hist = (u && u.history) || [];
  $("#px-flow .sent").setAttribute("d", sparkPath(hist.map((h) => h[0]), 240, 46));
  $("#px-flow .recv").setAttribute("d", sparkPath(hist.map((h) => h[1]), 240, 46));
  setVerdict("#pv-sent", !u || !u.available ? "idle" : sp > 0.6 && sent > 50e6 ? "warn" : "ok", !u || !u.available ? "En attente" : sp > 0.6 && sent > 50e6 ? "Envoi élevé" : "Normal");
  // Indicateur 2 : programmes connectés + plus gros émetteurs.
  const online = progs.filter((p) => p.sent_internet + p.recv_internet > 0);
  countUp($("#ps-apps"), online.length);
  const top = [...online].sort((a, b) => b.sent_internet - a.sent_internet).slice(0, 3);
  const tmax = Math.max(1, ...top.map((p) => p.sent_internet));
  $("#px-apps").innerHTML = top.map((p) => `<div class="mb"><span title="${esc(p.exe)}">${esc(p.name)}</span><i style="width:${(p.sent_internet / tmax) * 100}%"></i><b>${esc(fmtB(p.sent_internet))}</b></div>`).join("") || '<p class="meaning">Aucun programme n\'a encore communiqué avec Internet.</p>';
  const unsigned = online.filter((p) => p.signature && p.signature.status !== "signed").length;
  $("#ps-apps-sub").textContent = unsigned ? `${plural(unsigned, "programme non signé", "programmes non signés")} sur Internet` : online.length ? "tous signés par leur éditeur" : "";
  setVerdict("#pv-apps", !online.length ? "idle" : unsigned ? "warn" : "ok", !online.length ? "Calme" : unsigned ? "Non signés" : "Signés");
  // Indicateur 3 : alertes des dernières 24 h.
  const alerts = (u && u.alerts) || [];
  const day = alerts.filter((a) => now - a.time < 86400);
  const exfil = day.filter((a) => a.event === "exfiltration_suspected" && a.severity === "high");
  const fresh = day.filter((a) => a.event === "new_program_online");
  countUp($("#ps-alerts"), exfil.length);
  $("#px-meter span").style.width = Math.min(100, exfil.length * 34) + "%";
  $("#ps-new").textContent = fresh.length ? `${plural(fresh.length, "nouveau programme", "nouveaux programmes")} sur Internet` : "aucun nouveau programme sur Internet";
  $("#px-alerts").textContent = exfil.length
    ? `${exfil[0].name} a envoyé ${fmtB(exfil[0].sent)} en ${Math.round(exfil[0].window_secs / 60)} min.`
    : "Programme qui envoie beaucoup plus qu'il ne reçoit, au-delà du seuil réglé.";
  setVerdict("#pv-alerts", exfil.length ? "bad" : "ok", exfil.length ? "À vérifier" : "Rien à signaler");
  const nb = $("#nav-priv");
  nb.hidden = !exfil.length;
  nb.textContent = exfil.length;
  // Tableau.
  if (u && u.since) $("#ptr-since").textContent = " · depuis le " + fmtDate(u.since) + (u.learning_until > now ? " · apprentissage en cours" : "");
  renderUsageTable(progs, now);
  renderPrivAlerts(alerts);
  if (u && u.settings && !privSettingsLoaded) {
    privSettingsLoaded = true;
    $("#pset-new").checked = !!u.settings.new_program_alerts;
    const sel = $("#pset-mb");
    if (![...sel.options].some((o) => +o.value === u.settings.exfil_threshold_mb)) sel.add(new Option(u.settings.exfil_threshold_mb + " Mo", u.settings.exfil_threshold_mb));
    sel.value = String(u.settings.exfil_threshold_mb);
  }
}

function renderUsageTable(progs, now) {
  const tb = $("#ptr-table tbody");
  $("#ptr-table").hidden = !progs.length;
  $("#ptr-empty").hidden = !!progs.length;
  const smax = Math.max(1, ...progs.map((p) => p.sent)), rmax = Math.max(1, ...progs.map((p) => p.recv));
  const ips = progs.map((p) => p.remotes[0] && p.remotes[0].ip).filter((ip) => ip && !ipInfo.has(ip));
  if (ips.length) invoke("osint_lookup", { ips: ips.slice(0, 80) }, 30000).then((l) => { l.forEach((i) => ipInfo.set(i.ip, i)); renderUsageTable(progs, now); }).catch(() => {});
  tb.innerHTML = progs.map((p) => {
    const r = p.remotes[0];
    const info = r ? ipInfo.get(r.ip) || {} : {};
    const share = p.sent_internet + p.recv_internet ? p.sent_internet / (p.sent_internet + p.recv_internet) : 0;
    const hist = p.history || [];
    const blocked = blockedSet.has(p.exe.toLowerCase());
    const canBlock = /^[a-zA-Z]:\\/.test(p.exe);
    const fresh = p.first_online && now - p.first_online < 86400;
    return `<tr${blocked ? ' class="dim"' : ""}>
      <td class="prog"><div class="prog-in"><span class="app-ic">${esc((p.name || "?")[0].toUpperCase())}</span><div><b title="${esc(p.exe)}">${esc(p.name)}</b>${fresh ? ' <span class="tag info">nouveau</span>' : ""}<br>${sigChip(p.signature)}</div></div></td>
      <td class="io"><div class="io-in"><span class="cell-bar"><i style="width:${Math.max(2, (p.sent / smax) * 70)}px"></i><b>↑ ${esc(fmtB(p.sent))}</b></span><span class="cell-bar rcv"><i style="width:${Math.max(2, (p.recv / rmax) * 70)}px"></i><b>↓ ${esc(fmtB(p.recv))}</b></span></div></td>
      <td><span class="dir-meter${share > 0.75 && p.sent_internet > 5e6 ? " hi" : ""}" title="${Math.round(share * 100)} % envoyé"><i style="width:${share * 100}%"></i></span></td>
      <td><svg class="row-spark" viewBox="0 0 90 22" preserveAspectRatio="none"><path class="recv" d="${sparkPath(hist.map((h) => h[1]), 90, 22)}"/><path class="sent" d="${sparkPath(hist.map((h) => h[0]), 90, 22)}"/></svg></td>
      <td class="nowrap">${r ? `${info.country ? flag(info.country) + " " : ""}<span class="mono">${esc(r.ip)}</span>${info.org ? `<br><span class="muted small-text">${esc(info.org)}</span>` : ""}${p.remotes.length > 1 ? ` <span class="muted small-text">+${p.remotes.length - 1}</span>` : ""}` : "–"}</td>
      <td class="nowrap">${p.first_online ? esc(ago(p.first_online)) : '<span class="muted">réseau local</span>'}</td>
      <td class="actions">${canBlock ? `<button class="btn ${blocked ? "" : "danger"} small" data-fw="${esc(p.exe)}" data-block="${blocked ? "0" : "1"}">${blocked ? "Débloquer" : "Bloquer"}</button>` : ""}</td>
    </tr>`;
  }).join("");
}

const PRIV_ALERT_TEXT = {
  new_program_online: (a) => [`<b>${esc(a.name)}</b> accède à Internet pour la première fois`, `vers ${esc(a.remote)}`, "info"],
  exfiltration_suspected: (a) => [`<b>${esc(a.name)}</b> a envoyé ${esc(fmtB(a.sent))} en ${Math.round(a.window_secs / 60)} min (reçu ${esc(fmtB(a.received))})`, a.severity === "info" ? "logiciel de synchronisation connu" : "fuite de données possible : vérifiez ce programme", a.severity === "info" ? "warn" : "bad"],
};
function renderPrivAlerts(alerts) {
  const ul = $("#ptr-alerts");
  ul.innerHTML = alerts.slice(0, 30).map((a) => {
    const [t, sub, tone] = (PRIV_ALERT_TEXT[a.event] || (() => [esc(a.event), "", "info"]))(a);
    return `<li class="fi pa-${tone}"><span class="fi-dot"></span><div><p>${t}</p><span class="muted small-text">${esc(sub)} · ${esc(ago(a.time))}</span>${/^[a-zA-Z]:\\/.test(a.exe) && !blockedSet.has(a.exe.toLowerCase()) ? ` <button class="link" data-fw="${esc(a.exe)}" data-block="1">Bloquer</button>` : ""}</div></li>`;
  }).join("");
  $("#ptr-alerts-empty").hidden = alerts.length > 0;
  ul.hidden = !alerts.length;
}

async function firewallSet(program, block, msgEl) {
  try {
    await invoke("firewall_set", { program, block }, 0);
    showMsg(msgEl, (block ? "Bloqué : " : "Débloqué : ") + baseName(program), false);
    await loadFirewall();
    if (privUsage) renderUsage(privUsage);
  } catch (e) {
    showMsg(msgEl, "Pare-feu : " + errText(e), true);
  }
}
document.getElementById("view-privacy").addEventListener("click", (ev) => {
  const b = ev.target.closest("[data-fw]");
  if (!b) return;
  const block = b.dataset.block === "1";
  // Blocage en deux clics : le premier demande confirmation.
  if (block && b.dataset.armed !== "1") {
    b.dataset.armed = "1";
    const txt = b.textContent;
    b.textContent = "Confirmer le blocage ?";
    setTimeout(() => { b.dataset.armed = ""; b.textContent = txt; }, 4000);
    return;
  }
  firewallSet(b.dataset.fw, block, privPane === "pfirewall" ? $("#pfw-msg") : $("#priv-msg"));
});

$("#btn-pset").addEventListener("click", async () => {
  try {
    await invoke("privacy_save_settings", { newApps: $("#pset-new").checked, exfilMb: +$("#pset-mb").value }, 0);
    showMsg($("#pset-msg"), "Enregistré (appliqué dans la minute).", false);
  } catch (e) {
    showMsg($("#pset-msg"), errText(e), true);
  }
});

/* Démarrage */
const SRC_LABEL = { run: "Registre", runonce: "Une fois", startup: "Dossier Démarrage", task: "Tâche planifiée", service: "Service" };
async function loadStartup() {
  try {
    privStartup = await invoke("privacy_startup", {}, 60000);
    renderStartup();
  } catch (e) {
    $("#pst-empty").innerHTML = `<p>Lecture impossible : ${esc(errText(e))}</p>`;
  }
}
function renderStartup() {
  const l = privStartup || [];
  const on = l.filter((e) => e.enabled).length;
  const uns = l.filter((e) => e.enabled && e.signature && e.signature.status !== "signed").length;
  const bySrc = {};
  l.forEach((e) => { bySrc[e.source] = (bySrc[e.source] || 0) + 1; });
  $("#pt-startup").textContent = on;
  $("#pst-strip").innerHTML = `
    <div class="strip-item"><span class="v">${on}</span><span>actifs</span><div class="gauge"><span style="width:${l.length ? (on / l.length) * 100 : 0}%"></span></div></div>
    <div class="strip-item"><span class="v">${l.length - on}</span><span>désactivés</span></div>
    <div class="strip-item${uns ? " bad" : ""}"><span class="v">${uns}</span><span>actifs non signés</span></div>
    <div class="strip-item wide"><div class="share-bar">${Object.entries(bySrc).map(([k, n], i) => `<i style="width:${(n / Math.max(1, l.length)) * 100}%;background:${SHARE_COLORS[i % 5]}" title="${esc(SRC_LABEL[k] || k)} : ${n}"></i>`).join("")}</div>
      <ul class="share-legend">${Object.entries(bySrc).map(([k, n], i) => `<li><i style="background:${SHARE_COLORS[i % 5]}"></i>${esc(SRC_LABEL[k] || k)}<b>${n}</b></li>`).join("")}</ul></div>`;
  $("#pst-table").hidden = !l.length;
  $("#pst-empty").hidden = !!l.length;
  if (!l.length) $("#pst-empty").innerHTML = '<svg><use href="#i-power"/></svg><p>Aucun programme lancé automatiquement.</p>';
  const order = (e) => (e.enabled ? 0 : 1) * 10 + (e.signature && e.signature.status === "signed" ? 1 : 0);
  $("#pst-table tbody").innerHTML = [...l].sort((a, b) => order(a) - order(b) || a.name.localeCompare(b.name)).map((e) => `
    <tr${e.enabled ? "" : ' class="dim"'}>
      <td>${e.can_toggle ? `<label class="switch" title="${e.needs_admin ? "Demande les droits administrateur" : ""}"><input type="checkbox" data-id="${esc(e.id)}" ${e.enabled ? "checked" : ""}><span></span></label>` : '<span class="muted small-text" title="Les services se règlent dans services.msc">–</span>'}</td>
      <td class="prog"><div class="prog-in"><span class="app-ic">${esc((e.name || "?")[0].toUpperCase())}</span><div><b>${esc(e.name)}</b><br><span class="muted small-text">${e.scope === "user" ? "cet utilisateur" : "tous les utilisateurs"}${e.trigger ? " · " + esc(e.trigger) : ""}</span></div></div></td>
      <td><span class="proto">${esc(SRC_LABEL[e.source] || e.source)}</span></td>
      <td>${e.image ? sigChip(e.signature) : "–"}</td>
      <td class="details mono" title="${esc(e.location)}">${esc(e.command)}</td>
    </tr>`).join("");
}
$("#pst-table").addEventListener("change", async (ev) => {
  const i = ev.target.closest("input[data-id]");
  if (!i) return;
  i.disabled = true;
  try {
    await invoke("privacy_startup_set", { id: i.dataset.id, enabled: i.checked }, 0);
    const e = privStartup.find((x) => x.id === i.dataset.id);
    if (e) e.enabled = i.checked;
    renderStartup();
  } catch (e) {
    i.checked = !i.checked;
    i.disabled = false;
    showMsg($("#priv-msg"), "Modification impossible : " + errText(e), true);
  }
});

/* Caméra et micro */
async function loadCamera() {
  try {
    privCamera = await invoke("privacy_camera", {}, 15000);
  } catch (_) { return; }
  const now = Date.now() / 1000;
  let busy = [];
  for (const cap of ["webcam", "microphone"]) {
    const list = privCamera.accesses.filter((a) => a.capability === cap);
    const using = list.filter((a) => a.in_use);
    busy = busy.concat(using);
    const g = (privCamera.global.find((x) => x[0] === cap) || [])[1];
    const light = $("#pl-" + cap);
    light.dataset.state = using.length ? "on" : g === false ? "off" : "idle";
    light.querySelector("span").textContent = using.length ? "● " + using.map((a) => a.app).join(", ") : g === false ? "désactivé" : list[0] && list[0].last_start ? ago(list[0].last_start) : "jamais utilisé";
    const card = $("#pc-" + cap);
    card.querySelector(".cam-state").innerHTML = using.length ? '<span class="tag">● en cours</span>' : g === false ? '<span class="tag ok">désactivé dans Windows</span>' : "";
    const recent = list.filter((a) => a.last_start);
    const span = 30 * 86400;
    card.querySelector(".cam-list").innerHTML = recent.length ? recent.slice(0, 14).map((a) => {
      const age = Math.min(span, Math.max(0, now - a.last_start));
      const dur = a.in_use ? now - a.last_start : a.last_stop && a.last_stop > a.last_start ? a.last_stop - a.last_start : 0;
      return `<li class="${a.in_use ? "on" : ""}"><span class="app-ic">${esc(a.app[0].toUpperCase())}</span><div class="cam-app"><b title="${esc(a.path || a.app)}">${esc(a.app)}</b><span class="muted small-text">${a.in_use ? "en cours depuis " + fmtDur(dur) : esc(ago(a.last_start)) + (dur ? " · " + fmtDur(dur) : "")}${a.allowed === false ? " · refusé" : ""}</span></div>
        <div class="recency" title="Dernière utilisation sur 30 jours"><i style="left:${100 - (age / span) * 100}%"></i></div></li>`;
    }).join("") : '<li class="empty-li">Aucune application n\'a utilisé cet appareil.</li>';
  }
  setVerdict("#pv-cam", busy.length ? "warn" : "ok", busy.length ? "En cours" : "Libres");
  const last = privCamera.accesses.filter((a) => a.last_start).sort((a, b) => b.last_start - a.last_start)[0];
  $("#ps-cam").textContent = last ? `dernier : ${last.app} (${ago(last.last_start)})` : "aucun accès enregistré";
}

/* Logiciels non signés */
async function loadUnsigned(force) {
  if (privUnsigned && !force) return renderUnsigned();
  $("#sig-empty").hidden = false;
  $("#sig-table").hidden = true;
  try {
    privUnsigned = await invoke("privacy_unsigned", {}, 120000);
    renderUnsigned();
  } catch (e) {
    $("#sig-empty").innerHTML = `<p>Vérification impossible : ${esc(errText(e))}</p>`;
  }
}
function renderUnsigned() {
  const r = privUnsigned;
  const other = r.signed - r.microsoft, bad = r.untrusted.length, unk = Math.max(0, r.checked - r.signed - bad);
  $("#pt-unsigned").textContent = bad || "";
  $("#sig-total").textContent = r.checked;
  const parts = [["Microsoft", r.microsoft, "var(--accent)"], ["Autres éditeurs", other, "var(--ok)"], ["Sans signature valide", bad, "var(--bad)"], ["Non lisibles", unk, "color-mix(in srgb, var(--muted) 60%, transparent)"]].filter((p) => p[1] > 0);
  const tot = Math.max(1, r.checked);
  let a0 = -Math.PI / 2;
  $("#sig-donut").innerHTML = parts.map(([, n, col]) => {
    const a1 = a0 + (n / tot) * Math.PI * 2 - 0.0001;
    const large = a1 - a0 > Math.PI ? 1 : 0;
    const p = (a) => `${(60 + 48 * Math.cos(a)).toFixed(2)},${(60 + 48 * Math.sin(a)).toFixed(2)}`;
    const d = `M${p(a0)} A48,48 0 ${large} 1 ${p(a1)}`;
    a0 = a1 + 0.0001;
    return `<path d="${d}" stroke="${col}" />`;
  }).join("");
  $("#sig-legend").innerHTML = parts.map(([l, n, col]) => `<li${l.startsWith("Sans") ? ' class="bad"' : ""}><i style="background:${col}"></i>${esc(l)}<b>${n}</b></li>`).join("");
  const pubs = r.publishers.slice(0, 6), pmax = Math.max(1, ...pubs.map((p) => p[1]));
  $("#sig-pubs").innerHTML = pubs.map(([p, n]) => `<div class="mb"><span title="${esc(p)}">${esc(p)}</span><i style="width:${(n / pmax) * 100}%"></i><b>${n}</b></div>`).join("");
  $("#sig-table").hidden = !bad;
  $("#sig-empty").hidden = !!bad;
  if (!bad) $("#sig-empty").innerHTML = '<svg><use href="#i-check"/></svg><p>Tous les programmes en cours dont le fichier est lisible sont signés par leur éditeur.</p>';
  $("#sig-table tbody").innerHTML = r.untrusted.map((c) => `<tr>
    <td class="prog"><div class="prog-in"><span class="app-ic bad">${esc(baseName(c.path)[0].toUpperCase())}</span><b>${esc(baseName(c.path))}</b></div></td>
    <td class="details mono">${esc(dirName(c.path))}</td>
    <td>${sigChip(c.signature)}</td>
    <td class="actions">${blockedSet.has(c.path.toLowerCase()) ? '<span class="tag ok">bloqué</span>' : `<button class="btn danger small" data-fw="${esc(c.path)}" data-block="1">Bloquer sur le réseau</button>`}</td></tr>`).join("");
}
$("#btn-sig-refresh").addEventListener("click", () => loadUnsigned(true));

/* Pare-feu */
async function loadFirewall() {
  try {
    privFirewall = await invoke("firewall_status", {}, 15000);
  } catch (_) { return; }
  blockedSet.clear();
  privFirewall.blocked.forEach((b) => blockedSet.add(b.program.toLowerCase()));
  $("#pt-firewall").textContent = privFirewall.blocked.length || "";
  $("#pfw-profiles").innerHTML = privFirewall.profiles.map(([name, on]) => `<div class="strip-item ${on === false ? "bad" : on ? "ok" : ""}"><span class="light"></span><span>Pare-feu Windows · réseau ${esc(name)}</span><b>${on === false ? "désactivé" : on ? "actif" : "inconnu"}</b></div>`).join("");
  $("#pfw-table").hidden = !privFirewall.blocked.length;
  $("#pfw-empty").hidden = !!privFirewall.blocked.length;
  $("#pfw-table tbody").innerHTML = privFirewall.blocked.map((b) => `<tr${b.active ? "" : ' class="dim"'}>
    <td class="prog"><div class="prog-in"><span class="app-ic bad">${esc((b.name || "?")[0].toUpperCase())}</span><b>${esc(b.name)}</b></div></td>
    <td class="details mono">${esc(dirName(b.program))}</td>
    <td>${b.directions.map((d) => `<span class="proto">${d === "out" ? "sortant" : "entrant"}</span>`).join(" ")}</td>
    <td class="actions"><button class="btn small" data-fw="${esc(b.program)}" data-block="0">Débloquer</button></td></tr>`).join("");
  if (privUnsigned && privPane === "punsigned") renderUnsigned();
}
$("#btn-fw-add").addEventListener("click", async () => {
  const f = await T.dialog.open({ directory: false, multiple: false, title: "Programme à bloquer", filters: [{ name: "Programmes", extensions: ["exe"] }] });
  if (f) firewallSet(Array.isArray(f) ? f[0] : f, true, $("#pfw-msg"));
});

// Rafraîchissement automatique : trafic toutes les 5 s, caméra et micro toutes les 10 s.
setInterval(() => {
  if (document.hidden || !$("#view-privacy").classList.contains("active")) return;
  if (privPane === "ptraffic") refreshUsage();
}, 5000);
setInterval(() => {
  if (document.hidden || !$("#view-privacy").classList.contains("active")) return;
  loadCamera();
}, 10000);

/* ---------- fond : nouveaux appareils, icône près de l'horloge ---------- */
T.event.listen("devices-new", (ev) => {
  (ev.payload || []).forEach((x) => feedPush("threat", `Nouvel appareil sur votre réseau : <b>${esc(x.ip)}</b>${x.name ? " (" + esc(x.name) + ")" : ""}`));
  renderFeed();
  refreshDeviceBadge().then((d) => { if (d && $("#pane-inventory").classList.contains("active")) renderInventory(d); });
});
T.event.listen("service-events", () => { refreshAlert(); if ($("#view-journal").classList.contains("active")) loadJournal(); });
T.event.listen("tray-action", (ev) => { if (ev.payload === "quick") { show("scan"); startQuick(); } });

/* ---------- réglages ---------- */
let uiSet = null;
async function loadSettings() {
  try { uiSet = await invoke("ui_settings", undefined, 5000); } catch { return; }
  document.querySelectorAll("[data-set]").forEach((c) => { c.checked = !!uiSet[c.dataset.set]; });
  $("#set-self-state").textContent = serviceState === "running"
    ? "✓ Active : la protection en temps réel est en marche."
    : "Inactive : activez la protection en temps réel depuis l'accueil.";
}
async function saveSettings(patch) {
  uiSet = { ...(uiSet || await invoke("ui_settings", undefined, 5000)), ...patch };
  try {
    await invoke("ui_settings_save", { settings: uiSet }, 5000);
    showMsg($("#set-msg"), "Réglages enregistrés.", false);
    setTimeout(() => showMsg($("#set-msg"), "", false), 2500);
  } catch (e) { showMsg($("#set-msg"), errText(e), true); }
}
document.querySelectorAll("[data-set]").forEach((c) => c.addEventListener("change", () => saveSettings({ [c.dataset.set]: c.checked })));
$("#btn-test-notif").addEventListener("click", () => invoke("notify_test").then(
  () => showMsg($("#set-msg"), "Notification envoyée : elle apparaît en bas à droite de l'écran.", false),
  (e) => showMsg($("#set-msg"), errText(e), true)));
$("#btn-rerun-wizard").addEventListener("click", () => openWizard());

/* ---------- assistant de premier lancement ---------- */
let wzStep = 0;
function wzShow(n) {
  wzStep = n;
  document.querySelectorAll(".wz-page").forEach((p) => { p.hidden = +p.dataset.step !== n; });
  document.querySelectorAll(".wz-steps i").forEach((d, i) => d.classList.toggle("on", i <= n));
  $("#wz-prev").hidden = n === 0;
  $("#wz-next").hidden = n === 3;
  $("#wz-next").textContent = n === 0 ? "Commencer" : "Suivant";
}
function openWizard() { $("#wizard").hidden = false; wzShow(0); }
async function closeWizard(quick) {
  const patch = { first_run_done: true };
  document.querySelectorAll("[data-wz]").forEach((c) => { patch[c.dataset.wz] = c.checked; });
  await saveSettings(patch);
  $("#wizard").hidden = true;
  if (quick) { show("scan"); startQuick(); }
}
$("#wz-next").addEventListener("click", () => wzShow(Math.min(3, wzStep + 1)));
$("#wz-prev").addEventListener("click", () => wzShow(Math.max(0, wzStep - 1)));
$("#wz-skip").addEventListener("click", () => closeWizard(false));
$("#wz-quick").addEventListener("click", () => closeWizard(true));
$("#wz-protect").addEventListener("click", async () => {
  const b = $("#wz-protect");
  b.disabled = true;
  $("#wz-protect-state").textContent = "Activation… acceptez la demande de Windows.";
  try {
    await invoke("set_protection", { enabled: true }, 0);
    $("#wz-protect-state").textContent = "✓ Protection en temps réel active.";
    refreshStatus();
  } catch (e) {
    $("#wz-protect-state").textContent = "Non activée : " + errText(e) + " Vous pourrez l'activer depuis l'accueil.";
    b.disabled = false;
  }
});
$("#wz-net").addEventListener("click", async () => {
  try {
    const added = await invoke("net_scope_add_local", undefined, 15000);
    $("#wz-net-state").textContent = added.length ? "✓ Ajouté : " + added.join(", ") : "✓ Votre réseau local est déjà dans le périmètre.";
  } catch (e) { $("#wz-net-state").textContent = errText(e); }
});
invoke("ui_settings", undefined, 5000).then((st) => { uiSet = st; if (!st.first_run_done) openWizard(); }).catch(() => {});

/* ---------- mise à jour de l'application ---------- */
let updInfo = null;
async function checkAppUpdate(quiet) {
  if (!quiet) { setVerdict("#upd-verdict", "idle", "Vérification…"); }
  try {
    updInfo = await invoke("app_update_check", undefined, 30000);
  } catch (e) {
    if (!quiet) { setVerdict("#upd-verdict", "warn", "Hors ligne"); $("#upd-latest").textContent = "inconnue"; $("#upd-notes").innerHTML = `<li class="muted">${esc(errText(e))}</li>`; }
    return;
  }
  const a = updInfo.available;
  $("#upd-current").textContent = updInfo.current;
  $("#upd-latest").textContent = a ? a.version : updInfo.current;
  $("#upd-date").textContent = a && a.date ? "publiée le " + a.date.split("-").reverse().join("/") : "";
  $("#btn-upd-install").hidden = !a;
  $("#upd-notes").innerHTML = a ? a.notes.map((n) => `<li>${esc(n)}</li>`).join("") : "";
  setVerdict("#upd-verdict", a ? "warn" : "ok", a ? "Mise à jour disponible" : "À jour");
  $("#update-alert").hidden = !a;
  if (a) $("#ua-text").textContent = `NGUBA ${a.version} est disponible (vous avez la ${updInfo.current}).`;
}
$("#btn-upd-check").addEventListener("click", () => checkAppUpdate(false));
$("#ua-more").addEventListener("click", () => show("settings"));
$("#btn-upd-install").addEventListener("click", async () => {
  const b = $("#btn-upd-install");
  b.disabled = true;
  b.textContent = "Téléchargement…";
  $("#upd-bar").hidden = false;
  try {
    const v = await invoke("app_update_install", undefined, 0);
    b.textContent = "Version " + v + " installée : redémarrage…";
  } catch (e) {
    showMsg($("#set-msg"), errText(e), true);
    b.disabled = false;
    b.textContent = "Installer la mise à jour";
    $("#upd-bar").hidden = true;
  }
});
T.event.listen("app-update-progress", (ev) => {
  const [d, t] = ev.payload;
  $("#upd-bar span").style.width = (t ? (100 * d) / t : 0) + "%";
  if (d === t) $("#btn-upd-install").textContent = "Installation (autorisation administrateur)…";
});
setTimeout(() => checkAppUpdate(true), 20000);
setInterval(() => checkAppUpdate(true), 6 * 3600 * 1000);


/* ---------- protection avancée ---------- */
let adv = null, advBusy = false, advPaneName = "aover", vaultTimer = null, advSetLoaded = false;
const ADV_SEV = { critique: "#dc2626", haute: "#f97316", moyenne: "#eab308" };
const ADV_SEV_LABEL = { critique: "critique", haute: "haute", moyenne: "moyenne" };
const advStopped = (e) => (e.actions || []).some((a) => /arrêté/.test(a) && !/non arrêté/.test(a));
function advEventHtml(e) {
  if (e.event === "exploit_behavior") {
    const tag = advStopped(e) ? '<span class="tag">Attaque bloquée</span>' : e.severity === "moyenne" ? '<span class="tag warn">À vérifier</span>' : '<span class="tag">Lancement suspect</span>';
    return `${tag} <strong>${esc(e.title)}</strong> <span class="sev-tag" style="background:${ADV_SEV[e.severity] || "var(--muted)"}">${esc(ADV_SEV_LABEL[e.severity] || e.severity)}</span> <span class="muted small-text">${esc(e.mitre)}</span>
      <div class="chain"><span>${esc(baseName(e.parent_image) || "?")}</span><b>→</b><span>${esc(baseName(e.image))}</span></div>
      <p class="small-text">${esc(e.explanation)}</p>
      ${e.cmdline ? `<div class="mono">${esc(e.cmdline.slice(0, 300))}</div>` : ""}
      ${(e.actions || []).length ? `<div class="actions">${e.actions.map(esc).join(" · ")}</div>` : ""}`;
  }
  if (e.event === "script_threat") {
    const stopped = advStopped(e);
    return `<span class="tag ${e.score >= 80 ? "" : "warn"}">${stopped ? "Script dangereux arrêté" : "Script suspect"} ${e.score}/100</span> <strong>${esc(baseName(e.image) || e.app || "programme")}</strong>${e.content_name ? ` <span class="muted small-text">${esc(e.content_name)}</span>` : ""}
      <ul class="reasons">${[...(e.reasons || []), ...(e.rules || []).map((r) => "règle reconnue : " + r)].slice(0, 5).map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
      ${e.excerpt ? `<div class="mono">${esc(e.excerpt.slice(0, 300))}</div>` : ""}
      ${(e.actions || []).length ? `<div class="actions">${e.actions.map(esc).join(" · ")}</div>` : ""}`;
  }
  if (e.event === "risky_file") {
    return `<span class="tag ${e.score >= 75 ? "" : "warn"}">Programme à risque ${e.score}/100</span> <strong>${esc(baseName(e.path))}</strong>${e.quarantine_id ? ' <span class="tag ok">En quarantaine</span>' : ""}
      <ul class="reasons">${(e.reasons || []).slice(0, 4).map((r) => `<li>${esc(r)}</li>`).join("")}</ul><div class="mono">${esc(e.path)}</div>`;
  }
  if (e.event === "files_restored") {
    return `<span class="tag ok">Fichiers récupérés</span> <strong>${plural(e.restored || 0, "fichier remis", "fichiers remis")} en état</strong>${e.image ? ` <span class="muted">après l'arrêt de ${esc(baseName(e.image))}</span>` : ""}
      ${e.set_aside ? `<p class="small-text">${plural(e.set_aside, "copie chiffrée ou note de rançon mise", "copies chiffrées ou notes de rançon mises")} de côté dans le coffre.</p>` : ""}
      ${e.failed ? `<p class="small-text">${plural(e.failed, "échec", "échecs")} : ${esc((e.errors || []).slice(0, 2).join(" ; "))}</p>` : ""}
      ${(e.samples || []).length ? `<div class="mono">${esc(e.samples.slice(0, 3).join(" · "))}</div>` : ""}`;
  }
  if (e.event === "behavior") {
    return `<span class="tag ${e.level === "block" ? "" : "warn"}">${e.level === "block" ? "Rançongiciel bloqué" : "Comportement suspect"}</span> <strong>${esc(behaviorWho(e))}</strong> <span class="muted">score ${e.score}</span>
      <ul class="reasons">${(e.reasons || []).map((r) => `<li>${esc(r)}</li>`).join("")}</ul>${(e.actions || []).length ? `<div class="actions">${e.actions.map(esc).join(" · ")}</div>` : ""}`;
  }
  if (e.event === "vault_ready") {
    return `<span class="tag info">Coffre prêt</span> <strong>${plural(e.files || 0, "document sauvegardé", "documents sauvegardés")}</strong> <span class="muted">${fmtBytes(e.bytes || 0)} en ${Math.round(e.seconds || 0)} s</span>`;
  }
  return esc(e.event);
}

function advPane(p) {
  advPaneName = p;
  if (p === "avault") loadVault();
  if (p === "aexploit") renderExploit();
  if (p === "arisk") renderRiskRecent();
  if (p === "aset") renderAdvSettings(true);
}

async function loadAdvanced() {
  if (advBusy) return;
  advBusy = true;
  try {
    adv = await invoke("advanced_overview", {}, 20000);
    renderAdvanced();
    advPane(advPaneName);
  } catch (e) {
    showMsg($("#adv-msg"), "Lecture impossible : " + errText(e), true);
  } finally {
    advBusy = false;
  }
}

function drawAdvRings(states) {
  const svg = $("#adv-rings");
  const C = { ok: "var(--ok)", warn: "var(--warn)", bad: "var(--bad)", idle: "var(--muted)" };
  const names = ["sig", "risk", "exploit", "ransom", "vault"];
  let h = "";
  names.forEach((n, i) => {
    const r = 140 - i * 24;
    const st = states[n] || "idle";
    h += `<circle cx="150" cy="150" r="${r}" fill="none" stroke="${C[st]}" stroke-opacity="${st === "ok" ? 0.85 : 0.35}" stroke-width="9" stroke-dasharray="${st === "ok" ? "none" : "6 8"}" class="adv-ring" style="animation-delay:${i * 0.12}s"><title>${n}</title></circle>`;
  });
  h += `<g transform="translate(150 150)"><path d="M0-34l28 10v20c0 18-12 28-28 32-16-4-28-14-28-32v-20z" fill="color-mix(in srgb, var(--accent) 25%, transparent)" stroke="var(--accent)" stroke-width="2.5"/><path d="M-10 0l7 7 14-15" fill="none" stroke="var(--ok)" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/></g>`;
  svg.innerHTML = h;
}

function renderAdvanced() {
  if (!adv) return;
  const on = adv.service === "running";
  const s = adv.settings || {};
  const v = adv.vault || {};
  const now = adv.now || Date.now() / 1000;
  const month = (adv.events || []).filter((e) => now - e.time < 30 * 86400);
  const exploits = month.filter((e) => e.event === "exploit_behavior");
  const blocks = month.filter((e) => e.event === "behavior" && e.level === "block");
  const restored = month.filter((e) => e.event === "files_restored").reduce((a, e) => a + (e.restored || 0), 0);
  const risky = month.filter((e) => e.event === "risky_file");
  showMsg($("#adv-msg"), on ? "" : "La protection en temps réel est désactivée : ces protections ne fonctionnent qu'avec elle. Activez-la depuis l'accueil.", false);

  // 1. Anti-rançongiciel
  const ransomOn = on && adv.behavior;
  countUp($("#as-ransom"), blocks.length);
  setVerdict("#av-ransom", !ransomOn ? "warn" : blocks.length ? "bad" : "ok", !ransomOn ? "Inactif" : blocks.length ? "Attaque bloquée" : "Actif");
  $("#as-ransom-sub").textContent = `${plural(blocks.length, "attaque bloquée", "attaques bloquées")} · ${plural(restored, "fichier récupéré", "fichiers récupérés")} (30 j)`;
  $("#ak-ransom").dataset.v = blocks.length ? "bad" : "";

  // 2. Coffre
  const vaultOn = on && s.vault && s.vault.enabled;
  $("#as-vault").textContent = (v.files || 0).toLocaleString("fr-FR");
  const fill = v.max_bytes ? Math.min(1, (v.bytes || 0) / v.max_bytes) : 0;
  const g = $("#ag-vault");
  g.style.width = Math.max(2, fill * 100) + "%";
  g.dataset.v = fill > 0.9 ? "warn" : "";
  $("#as-vault-sub").textContent = `${fmtBytes(v.bytes || 0)} sur ${fmtBytes(v.max_bytes || 0)} · dernière copie ${v.last_backup ? ago(v.last_backup) : "jamais"}`;
  setVerdict("#av-vault", !vaultOn ? "warn" : v.files ? "ok" : "idle", !vaultOn ? "Inactif" : v.files ? "Sauvegardé" : "En préparation");
  const exts = v.by_ext || [];
  const tot = exts.reduce((a, x) => a + x[1], 0) || 1;
  $("#ax-ext").innerHTML = exts.map((x, i) => `<i style="width:${(100 * x[1]) / tot}%;background:${SHARE_COLORS[i % SHARE_COLORS.length]}" title=".${esc(x[0])} : ${x[1]}"></i>`).join("");
  $("#ax-ext-l").innerHTML = exts.slice(0, 4).map((x, i) => `<li><i style="background:${SHARE_COLORS[i % SHARE_COLORS.length]}"></i>.${esc(x[0] || "?")}<b>${x[1]}</b></li>`).join("");
  $("#at-vault").textContent = v.files ? v.files.toLocaleString("fr-FR") : "";

  // 3. Anti-exploit
  const exOn = on && s.exploit_guard;
  const sev = { critique: 0, haute: 0, moyenne: 0 };
  exploits.forEach((e) => { sev[e.severity] = (sev[e.severity] || 0) + 1; });
  const stopped = exploits.filter(advStopped).length;
  countUp($("#as-exploit"), exploits.length);
  setVerdict("#av-exploit", !exOn ? "warn" : sev.critique ? "bad" : exploits.length ? "warn" : "ok", !exOn ? "Inactive" : sev.critique ? "Attaque arrêtée" : exploits.length ? "À vérifier" : "Rien à signaler");
  const total = exploits.length;
  $("#ax-exploit").innerHTML = total
    ? ["critique", "haute", "moyenne"].filter((k) => sev[k]).map((k) => `<i style="width:${(100 * sev[k]) / total}%;background:${ADV_SEV[k]}" title="${sev[k]} ${k}"></i>`).join("")
    : `<i style="width:100%;background:var(--ok);opacity:.6"></i>`;
  $("#as-exploit-sub").textContent = `${plural(stopped, "lancement arrêté", "lancements arrêtés")} · arrêt auto : ${s.exploit_block ? (s.exploit_block_high ? "critique + haute" : "critique") : "désactivé"}`;
  $("#at-exploit").textContent = total || "";
  $("#ak-exploit").dataset.v = sev.critique ? "bad" : "";

  // 4. Risque
  countUp($("#as-risk"), risky.length);
  const riskOn = on && s.risk_scoring;
  setVerdict("#av-risk", !riskOn ? "warn" : risky.length ? "warn" : "ok", !riskOn ? "Inactif" : risky.length ? "À vérifier" : "Aucun");
  $("#as-risk-sub").textContent = `alerte à partir de ${s.risk_alert_score || 60}/100 · ${s.risk_quarantine_score ? "quarantaine à " + s.risk_quarantine_score : "pas de quarantaine automatique"}`;

  // Couches + badge du menu
  const states = { sig: on ? "ok" : "warn", risk: riskOn ? "ok" : "warn", exploit: exOn ? "ok" : "warn", ransom: ransomOn ? "ok" : "warn", vault: vaultOn ? (v.files ? "ok" : "idle") : "warn" };
  drawAdvRings(states);
  const LBL = {
    sig: on ? "Menaces connues : actif" : "Inactif",
    risk: riskOn ? `Actif · ${plural(risky.length, "programme signalé", "programmes signalés")}` : "Désactivé",
    exploit: exOn ? `Actif · ${plural(total, "alerte", "alertes")} (30 j)` : "Désactivée",
    ransom: ransomOn ? `Actif · fichiers-pièges${adv.kill_ransomware ? " + arrêt automatique" : ""}` : "Inactif",
    vault: vaultOn ? `${(v.files || 0).toLocaleString("fr-FR")} documents · ${fmtBytes(v.bytes || 0)}` : "Désactivé",
  };
  Object.entries(states).forEach(([k, st]) => {
    const li = document.querySelector(`#adv-mods li[data-mod="${k}"]`);
    if (li) { li.dataset.state = st; li.querySelector("span").textContent = LBL[k]; }
  });
  const alerts = sev.critique + blocks.length;
  $("#nav-adv").hidden = !alerts;
  $("#nav-adv").textContent = alerts || "";

  const list = month.filter((e) => e.event !== "vault_ready" || true).slice(0, 40);
  $("#adv-events").innerHTML = list.map((e) => `<li><div class="when">${fmtDate(e.time)}</div><div class="what">${advEventHtml(e)}</div></li>`).join("");
  $("#adv-events-empty").hidden = list.length > 0;
}

/* Coffre */
async function loadVault() {
  try {
    const items = await invoke("vault_list", { filter: $("#vault-filter").value.trim(), limit: 300 }, 20000);
    const tb = $("#vault-table tbody");
    tb.innerHTML = items.map((h, i) => {
      const last = h.versions[h.versions.length - 1] || {};
      const opts = h.versions.map((ver, j) => `<option value="${j + 1}">${fmtDate(ver.saved)} · ${fmtBytes(ver.size)}</option>`).reverse().join("");
      return `<tr data-i="${i}"><td><strong>${esc(baseName(h.path))}</strong></td><td class="path">${esc(dirName(h.path))}</td>
        <td><span class="ver-dots">${h.versions.map(() => "<i></i>").join("")}</span> ${h.versions.length}</td>
        <td class="date">${fmtDate(last.saved)}</td><td>${fmtBytes(last.size || 0)}</td>
        <td class="actions"><select class="ver-sel">${opts}</select><button class="btn small" data-act="restore">Restaurer</button><button class="btn small ghost" data-act="copy">Copie à côté</button></td></tr>`;
    }).join("");
    tb.querySelectorAll("button").forEach((b) => b.addEventListener("click", async () => {
      const tr = b.closest("tr");
      const h = items[+tr.dataset.i];
      const version = +tr.querySelector(".ver-sel").value;
      let to = null;
      if (b.dataset.act === "copy") {
        const p = String(h.path);
        const dot = p.lastIndexOf(".");
        to = dot > p.lastIndexOf("\\") ? `${p.slice(0, dot)} (restauré)${p.slice(dot)}` : p + " (restauré)";
      } else if (b.dataset.confirm !== "1") {
        b.dataset.confirm = "1";
        b.textContent = "Remplacer le fichier actuel ?";
        setTimeout(() => { b.dataset.confirm = ""; b.textContent = "Restaurer"; }, 4000);
        return;
      }
      b.disabled = true;
      try {
        await invoke("vault_restore", { path: h.path, version, to }, 0);
        showMsg($("#vault-msg"), to ? `Copie créée : ${to}` : `Restauré : ${h.path}`, false);
      } catch (e) {
        showMsg($("#vault-msg"), errText(e), true);
      } finally {
        b.disabled = false;
        b.textContent = b.dataset.act === "copy" ? "Copie à côté" : "Restaurer";
        b.dataset.confirm = "";
      }
    }));
    $("#vault-table").hidden = items.length === 0;
    $("#vault-empty").hidden = items.length > 0;
    const v = (adv && adv.vault) || {};
    $("#vault-info").textContent = v.files ? `${plural(v.files, "fichier", "fichiers")} · ${plural(v.versions || 0, "version", "versions")} · ${fmtBytes(v.bytes || 0)}` : "";
    const folders = (adv && adv.folders) || [];
    $("#vault-folders").textContent = folders.length ? "Dossiers protégés : " + folders.join(" · ") : "";
  } catch (e) {
    showMsg($("#vault-msg"), "Lecture du coffre impossible : " + errText(e), true);
  }
}
$("#vault-filter").addEventListener("input", () => { clearTimeout(vaultTimer); vaultTimer = setTimeout(loadVault, 300); });

/* Anti-exploit */
const EXPLOIT_RULES = [
  ["critique", "Document piégé", "Word, Excel, Outlook ou un lecteur PDF qui lance PowerShell, cmd, mshta, certutil…"],
  ["critique", "Suppression des sauvegardes", "vssadmin, wmic, wbadmin ou bcdedit utilisés pour empêcher la récupération (préparation d'un rançongiciel)."],
  ["critique", "Désactivation de l'antivirus", "Tentative de couper AMSI ou d'ajouter des exclusions à Microsoft Defender."],
  ["critique", "Faux programme Windows", "svchost.exe, lsass.exe… lancés hors du dossier de Windows."],
  ["critique", "Vol de mots de passe", "Copie de la mémoire de lsass (comsvcs MiniDump, procdump)."],
  ["haute", "PowerShell qui télécharge et exécute", "« download cradle », surtout en mode caché ou encodé."],
  ["haute", "Outils Windows détournés", "certutil, mshta, regsvr32, rundll32, bitsadmin, msiexec utilisés pour télécharger ou exécuter du code distant."],
  ["haute", "Page Web ou script qui lance un outil système", "Navigateur ou pièce jointe .js/.vbs qui démarre PowerShell, mshta…"],
  ["haute", "Démarrage automatique suspect", "Tâche planifiée créée pour un programme placé dans Temp ou Téléchargements."],
  ["moyenne", "Commande PowerShell encodée", "Illisible pour un humain : à vérifier."],
];
function renderExploit() {
  const ev = ((adv && adv.events) || []).filter((e) => e.event === "exploit_behavior");
  $("#exp-table tbody").innerHTML = ev.map((e) => `<tr class="${e.severity === "critique" ? "risk" : ""}"><td class="date">${fmtDate(e.time)}</td>
    <td><span class="sev-tag" style="background:${ADV_SEV[e.severity]}">${esc(e.severity)}</span></td>
    <td><strong>${esc(e.title)}</strong><div class="details">${esc(e.explanation)}</div>${e.cmdline ? `<div class="mono details">${esc(e.cmdline.slice(0, 200))}</div>` : ""}</td>
    <td><div class="chain"><span>${esc(baseName(e.parent_image) || "?")}</span><b>→</b><span>${esc(baseName(e.image))}</span></div><span class="muted small-text">${esc(e.mitre)}</span></td>
    <td>${advStopped(e) ? '<span class="tag ok">Arrêté</span>' : '<span class="tag warn">Alerte</span>'}<div class="details">${esc((e.actions || []).join(" · "))}</div></td></tr>`).join("");
  $("#exp-table").hidden = ev.length === 0;
  $("#exp-empty").hidden = ev.length > 0;
  $("#exp-rules").innerHTML = EXPLOIT_RULES.map(([s, t, d]) => `<li><span class="sev-tag" style="background:${ADV_SEV[s]}">${s}</span><div><strong>${esc(t)}</strong><span>${esc(d)}</span></div></li>`).join("");
}
$("#btn-exp-test").addEventListener("click", async () => {
  const cmd = $("#exp-cmd").value.trim();
  if (!cmd) return;
  const first = (cmd.match(/^\s*"([^"]+)"|^\s*(\S+)/) || [])[1] || (cmd.match(/^\s*(\S+)/) || [])[1] || "";
  let exe = first.toLowerCase();
  if (!/\.exe$/.test(exe)) exe += ".exe";
  const image = exe.includes("\\") ? exe : "C:\\Windows\\System32\\" + exe;
  try {
    const r = await invoke("exploit_check", { image, parent: $("#exp-parent").value, cmdline: cmd });
    $("#exp-result").innerHTML = r.length
      ? r.map((f) => `<li><span class="sev-tag" style="background:${ADV_SEV[f.severity]}">${esc(f.severity)}</span> <strong>${esc(f.title)}</strong><p class="small-text">${esc(f.explanation)}</p></li>`).join("")
      : `<li><span class="tag ok">Rien de suspect</span> <span class="muted">Aucune règle ne correspond. Restez prudent : ne lancez jamais une commande qu'un inconnu vous demande de coller.</span></li>`;
  } catch (e) {
    $("#exp-result").innerHTML = `<li class="muted">${esc(errText(e))}</li>`;
  }
});

/* Score de risque */
const RISK_TEXT = { faible: "Risque faible", moyen: "Risque moyen", eleve: "Risque élevé" };
const RISK_GRADE = { faible: "A", moyen: "C", eleve: "E" };
// Avis du modèle d'apprentissage : jauge de probabilité avec les deux seuils calibrés.
const ML_ABOUT = {
  "EMBER2024": "1,2 million de programmes de 2023-2024",
  "SOREL-20M": "1,2 million de programmes de 2017-2018 (Sophos-ReversingLabs)",
};
function mlBar(m) {
  const pct = Math.min(99, Math.floor(m.probability * 100));
  const cls = { eleve: "bad", moyen: "warn" }[m.level] || "ok";
  const word = { eleve: "très suspect", moyen: "suspect" }[m.level] || "rassurant";
  return `<div class="ml-model ${cls}"><div class="ml-gauge-top"><span>${esc(m.name)} <small class="muted">${esc(ML_ABOUT[m.name] || "")}</small></span><strong>${pct} % · ${word}</strong></div>
    <div class="ml-bar"><i style="width:${Math.max(2, m.probability * 100).toFixed(1)}%"></i><em style="left:${(m.threshold_medium * 100).toFixed(1)}%" title="seuil « suspect »"></em><em style="left:${(m.threshold_high * 100).toFixed(1)}%" title="seuil « très suspect »"></em></div></div>`;
}
function mlGauge(ml) {
  if (!ml) return "";
  const models = ml.models && ml.models.length ? ml.models : [{ name: ml.model || "EMBER2024", probability: ml.probability, level: ml.level, threshold_medium: 0.967, threshold_high: 0.996 }];
  const lvl = { eleve: ["bad", "Très semblable à des logiciels malveillants connus"], moyen: ["warn", "Semblable à des logiciels malveillants connus"] }[ml.level] || ["ok", "Ne ressemble pas aux logiciels malveillants connus"];
  return `<div class="ml-gauge ${lvl[0]}"><div class="ml-gauge-top"><span>Modèles d'apprentissage</span><strong>${lvl[1]}</strong></div>
    ${models.map(mlBar).join("")}
    <p class="small-text">Deux modèles entraînés sur des programmes différents. Chacun se trompe environ 1 fois sur 1 000 avec les programmes sains au seuil « suspect » ; l’avis retenu est le plus inquiet des deux.</p></div>`;
}
function renderRisk(path, r) {
  const out = $("#risk-out");
  if (!r) {
    out.innerHTML = `<div class="empty-state"><p>« ${esc(baseName(path))} » n'est pas un programme Windows (.exe, .dll) lisible.</p></div>`;
    return;
  }
  const grade = RISK_GRADE[r.level] || "C";
  out.innerHTML = `<div class="risk-head">${gradeRing(r.score, grade, RISK_TEXT[r.level]).replace(`<b>${grade}</b>`, `<b>${r.score}</b>`).replace(`${r.score}/100<br>`, "sur 100<br>")}
      <div><strong class="risk-name">${esc(baseName(path))}</strong><div class="mono">${esc(dirName(path))}</div>
      <p class="small-text">${r.signed ? `<span class="tag ok">Signé</span> ${esc(r.signer || "")}` : '<span class="tag warn">Non signé</span>'} · ${r.sections} sections · ${r.imports} fonctions importées</p>
      <p class="mono small-text">SHA-256 ${esc(r.sha256)}</p></div></div>
    ${mlGauge(r.ml)}
    <ul class="risk-reasons">${r.reasons.map((x) => `<li class="${x.points < 0 ? "good" : x.points >= 20 ? "bad" : ""}"><b>${x.points > 0 ? "+" : ""}${x.points}</b><span>${esc(x.text)}</span></li>`).join("")}</ul>`;
  animateRings(out);
}
$("#btn-risk-pick").addEventListener("click", async () => {
  const f = await T.dialog.open({ directory: false, multiple: false, title: "Programme à examiner", filters: [{ name: "Programmes", extensions: ["exe", "dll", "scr", "com", "cpl", "sys"] }, { name: "Tous les fichiers", extensions: ["*"] }] });
  if (!f) return;
  const path = typeof f === "string" ? f : f.path;
  $("#risk-out").innerHTML = '<div class="empty-state"><div class="spinner"></div><p>Examen en cours…</p></div>';
  try {
    renderRisk(path, await invoke("risk_analyze", { path }, 60000));
  } catch (e) {
    $("#risk-out").innerHTML = `<div class="empty-state"><p>${esc(errText(e))}</p></div>`;
  }
});
function renderRiskRecent() {
  const ev = ((adv && adv.events) || []).filter((e) => e.event === "risky_file").slice(0, 20);
  $("#risk-recent").innerHTML = ev.map((e) => `<li><span class="tag ${e.score >= 75 ? "" : "warn"}">${e.score}/100</span> <strong>${esc(baseName(e.path))}</strong> <span class="muted small-text">${fmtDate(e.time)}</span><div class="mono">${esc(dirName(e.path))}</div></li>`).join("");
  $("#risk-recent-empty").hidden = ev.length > 0;
}

/* Réglages */
function renderAdvSettings(force) {
  if (!adv || (advSetLoaded && !force)) return;
  const s = adv.settings || {};
  $("#as-exploit-on").checked = !!s.exploit_guard;
  $("#as-exploit-block").value = !s.exploit_block ? "off" : s.exploit_block_high ? "haute" : "critique";
  $("#as-risk-on").checked = !!s.risk_scoring;
  const pick = (sel, val) => { const o = [...sel.options].map((x) => +x.value); sel.value = String(o.reduce((a, b) => Math.abs(b - val) < Math.abs(a - val) ? b : a, o[0])); };
  pick($("#as-risk-alert"), s.risk_alert_score || 60);
  pick($("#as-risk-q"), s.risk_quarantine_score || 0);
  $("#as-vault-on").checked = !!(s.vault && s.vault.enabled);
  $("#as-restore-on").checked = !!(s.vault && s.vault.auto_restore);
  pick($("#as-vault-gb"), Math.round(((s.vault && s.vault.max_total_mb) || 5120) / 1024));
  advSetLoaded = true;
}
$("#btn-adv-save").addEventListener("click", async () => {
  const b = $("#btn-adv-save");
  b.disabled = true;
  try {
    await invoke("advanced_save", {
      exploitGuard: $("#as-exploit-on").checked,
      exploitBlock: $("#as-exploit-block").value,
      risk: $("#as-risk-on").checked,
      riskAlert: +$("#as-risk-alert").value,
      riskQuarantine: +$("#as-risk-q").value,
      vault: $("#as-vault-on").checked,
      vaultGb: +$("#as-vault-gb").value,
      autoRestore: $("#as-restore-on").checked,
    }, 0);
    showMsg($("#adv-set-msg"), "Enregistré. Appliqué au prochain démarrage de la protection.", false);
    advSetLoaded = false;
    loadAdvanced();
  } catch (e) {
    showMsg($("#adv-set-msg"), errText(e), true);
  } finally {
    b.disabled = false;
  }
});
setInterval(() => { if ($("#view-advanced").classList.contains("active") && advPaneName !== "aset") loadAdvanced(); }, 10000);
