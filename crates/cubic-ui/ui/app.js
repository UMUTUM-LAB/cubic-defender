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
  if (view === "journal") loadJournal();
}
document.querySelectorAll(".nav").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));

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
      $("#st-rules").textContent = s.rules.toLocaleString("fr-FR");
      $("#st-rules-v").textContent = "version " + s.rules_version;
    }
    $("#st-threats").textContent = s.threats_total;
    $("#st-q").textContent = s.quarantine_count;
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
$("#btn-quick-home").addEventListener("click", () => { show("scan"); startQuick(); });

/* ---------- analyse ---------- */
let scanning = false;
async function runScan(targets) {
  if (scanning || !targets.length) return;
  scanning = true;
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
    $("#scan-run").hidden = true;
    refreshStatus();
  }
}
async function startQuick() {
  try {
    runScan(await invoke("quick_scan_paths"));
  } catch (e) {
    renderResult(null, String(e));
  }
}
$("#btn-quick").addEventListener("click", startQuick);
$("#btn-folder").addEventListener("click", async () => {
  const dir = await T.dialog.open({ directory: true, multiple: false, title: "Dossier à analyser" });
  if (dir) runScan([dir]);
});
let paused = false;
function setPaused(p) {
  paused = p;
  $("#btn-pause").textContent = p ? "Reprendre" : "Pause";
  $("#run-title").textContent = p ? "Analyse en pause" : "Analyse en cours…";
  $("#scan-run .run-head").classList.toggle("paused", p);
}
$("#btn-pause").addEventListener("click", () => {
  setPaused(!paused);
  invoke("pause_scan", { paused }).catch(() => {});
});
$("#btn-cancel").addEventListener("click", () => { setPaused(false); invoke("cancel_scan").catch(() => {}); });
$("#btn-again").addEventListener("click", () => { $("#scan-result").hidden = true; $("#scan-start").hidden = false; });
T.event.listen("scan-progress", (ev) => {
  $("#run-count").textContent = ev.payload.scanned.toLocaleString("fr-FR");
  $("#run-threats").textContent = ev.payload.threats;
  $("#run-current").textContent = ev.payload.current;
});

function renderResult(r, error) {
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
    $("#q-empty").hidden = items.length > 0;
    $("#q-table").hidden = items.length === 0;
    $("#q-table tbody").innerHTML = items.map((e) => `
      <tr>
        <td class="date">${fmtDate(e.quarantined_at)}</td>
        <td class="path">${esc(e.original_path)}</td>
        <td><span class="tag">${esc(e.rules.map((r) => r.split(":").pop()).join(", ") || "manuel")}</span></td>
        <td class="actions">
          <button class="btn small" data-act="restore" data-id="${esc(e.id)}">Restaurer</button>
          <button class="btn small danger" data-act="delete" data-id="${esc(e.id)}">Supprimer</button>
        </td>
      </tr>`).join("");
  } catch (e) {
    showMsg($("#q-msg"), "Erreur : " + e, true);
  }
}
$("#q-table").addEventListener("click", async (ev) => {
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

/* ---------- journal ---------- */
function behaviorWho(e) {
  if (e.actor && e.actor.kind === "process") {
    const img = e.image ? e.image.split(/[\\/]/).pop() : "?";
    return `${img} (processus ${e.actor.pid})`;
  }
  return "activité dans " + ((e.actor && e.actor.path) || "?");
}
function renderEvent(e) {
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
    $("#behavior-alert").hidden = !b;
    if (b) {
      $("#ba-title").textContent = b.level === "block" ? "Rançongiciel bloqué" : "Comportement suspect détecté";
      $("#ba-text").textContent = `${behaviorWho(b)} — ${fmtDate(b.time)}. ${(b.actions || []).join(", ")}`;
    }
  } catch (_) {}
}
$("#ba-more").addEventListener("click", () => show("journal"));

refreshStatus();
refreshAlert();
setInterval(() => { if ($("#view-home").classList.contains("active")) { refreshStatus(); refreshAlert(); } }, 5000);
