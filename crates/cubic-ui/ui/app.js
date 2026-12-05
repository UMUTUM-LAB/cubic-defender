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
  if (view === "network") loadNetwork();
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


/* ---------- réseau ---------- */
let netBusy = false;
let netHosts = [];
let netSelected = null;
let netOverview = null;
const errText = (e) => (e && e.message ? e.message : String(e));

document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x === t));
  document.querySelectorAll(".pane").forEach((p) => p.classList.toggle("active", p.id === "pane-" + t.dataset.pane));
  if (t.dataset.pane === "conns") loadConnections();
  if (t.dataset.pane === "audit") loadAudit();
  if (t.dataset.pane === "scope") loadNetwork();
  if (t.dataset.pane === "capture") checkCapture();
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
    showMsg($("#net-msg"), `${r.hosts.length} appareil(s) trouvé(s) en ${r.seconds.toFixed(1)} s` + (r.cancelled ? " (arrêté)" : "") + ".", false);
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
  netRunning(true, "Scan des ports de " + target + "…");
  try {
    const r = await invoke("net_scan", { target, ports, udp: $("#net-udp").checked ? "top" : "", versions: $("#net-versions").checked }, 0);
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
  const weak = r.hosts.reduce((a, h) => a + h.open.filter((o) => o.weakness).length + h.udp.filter((u) => u.weakness).length, 0);
  const head = `<div class="result-banner ${weak ? "bad" : n ? "" : "ok"}"><strong>${n} port${n > 1 ? "s" : ""} ouvert${n > 1 ? "s" : ""} sur ${esc(target)}` +
    (weak ? ` · ${weak} faiblesse${weak > 1 ? "s" : ""} constatée${weak > 1 ? "s" : ""}` : "") + `</strong>` +
    `<span>${r.probes.toLocaleString("fr-FR")} ports testés en ${r.seconds.toFixed(1)} s${r.cancelled ? " · scan arrêté" : ""}</span></div>`;
  const tlsText = (t) => t ? `${esc(t.version)}${t.subject ? " · certificat " + esc(t.subject) : ""}${t.issuer && !t.self_signed ? " (émis par " + esc(t.issuer) + ")" : ""}${t.self_signed ? " · auto-signé" : ""}${t.not_after ? " · expire le " + esc(t.not_after) : ""}` : "";
  const notes = (o) => [o.weakness ? `<span class="tag">${esc(o.weakness)}</span>` : "", o.risk ? `<span class="tag warn">${esc(o.risk)}</span>` : ""].join(" ");
  box.innerHTML = head + r.hosts.map((h) => `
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
    </div>`).join("");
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
        <td title="${esc(c.path || "")}">${esc(c.process || "?")}</td>
        <td class="mono">${c.pid}</td>
        <td>${c.proto}</td>
        <td class="mono">${esc(addr(c.local_ip, c.local_port))}</td>
        <td class="mono">${c.remote_ip ? esc(addr(c.remote_ip, c.remote_port)) : "–"}</td>
        <td class="state-${c.state}">${esc(c.state.replace("_", " "))}</td>
      </tr>`).join("");
  } catch (e) {
    $("#conn-count").textContent = "Lecture impossible : " + errText(e);
  }
}
$("#btn-conns").addEventListener("click", loadConnections);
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
  capTimer = setInterval(() => {
    const el = Math.floor((Date.now() - t0) / 1000);
    $("#cap-bar").style.width = Math.min(100, (100 * el) / seconds) + "%";
    $("#cap-run-text").textContent = el < seconds ? `${el} s / ${seconds} s` : "Analyse des paquets…";
  }, 500);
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

function countList(items, empty) {
  return items.length ? `<ul class="paths">${items.map((c) => `<li>${esc(c.name)} <span class="muted">× ${c.count}</span></li>`).join("")}</ul>` : `<p class="muted small-text">${empty}</p>`;
}

function renderCapture(r) {
  const a = r.analysis;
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
