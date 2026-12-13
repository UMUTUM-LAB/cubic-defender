// Vue « Intelligence réseau » : anomalies expliquées, programmes, domaines,
// riposte simulée puis appliquée. Utilise les fonctions communes de app.js.
(() => {
  const SEV = {
    critical: ["critique", "var(--bad)"],
    high: ["élevée", "color-mix(in srgb, var(--bad) 70%, var(--warn))"],
    medium: ["moyenne", "var(--warn)"],
    low: ["faible", "var(--accent-2)"],
    info: ["info", "var(--muted)"],
  };
  const LEVEL_TXT = {
    calme: "Aucune anomalie récente : vos programmes se comportent comme d'habitude.",
    surveillance: "Quelques comportements inhabituels à vérifier. Rien d'alarmant pour l'instant.",
    eleve: "Un comportement typique d'un logiciel malveillant a été repéré. Lisez l'explication et ripostez si besoin.",
    critique: "Un programme communique avec un serveur malveillant connu. Agissez maintenant.",
  };
  const KIND_ICON = {
    blocklisted: "☠", suspicious_port: "⚠", beaconing: "📡", fan_out: "🕸", lateral_movement: "🖧", new_country: "🌍", new_port: "🔌",
    new_listener: "🚪", untrusted_location: "📂", dga_domain: "🎲", dns_tunnel: "🕳", dyn_dns: "🔁",
  };
  let ov = null, active = null, filter = "open", busy = false, pane = "ialerts";
  const opened = new Set();
  let regionFr = null;
  try { regionFr = new Intl.DisplayNames(["fr"], { type: "region" }); } catch (_) {}
  const country = (cc) => { if (!cc) return ""; try { return regionFr ? regionFr.of(cc) : cc; } catch (_) { return cc; } };
  const since = (t) => (t ? ago(t) : "–");
  const minutes = (s) => (s >= 3600 ? Math.floor(s / 3600) + " h " + String(Math.round((s % 3600) / 60)).padStart(2, "0") : Math.max(1, Math.round(s / 60)) + " min");

  async function load() {
    if (busy) return;
    busy = true;
    try {
      ov = await invoke("intel_overview", {}, 15000);
      render();
    } catch (e) {
      showMsg($("#in-msg"), "Lecture de l'intelligence réseau impossible : " + errText(e), true);
    } finally {
      busy = false;
    }
  }
  async function loadActive() {
    try { active = await invoke("intel_active", {}, 15000); } catch (_) { active = null; }
    renderActive();
  }
  window.loadIntel = () => { load(); loadActive(); };

  function render() {
    if (!ov) return;
    // Jauge.
    const g = $("#in-gauge");
    g.dataset.level = ov.level;
    countUp($("#in-score"), ov.score);
    $("#in-level").textContent = ov.level_label;
    const C = 2 * Math.PI * 80;
    const ring = $("#in-ring-val");
    ring.style.strokeDasharray = C;
    ring.style.strokeDashoffset = C * (1 - Math.max(0.02, ov.score / 100));
    $("#in-level-txt").textContent = LEVEL_TXT[ov.level] || "";
    const lt = $("#in-learn");
    lt.hidden = !ov.learning;
    if (ov.learning) {
      const total = 3600;
      $("#in-learn-txt").textContent = `Apprentissage du comportement normal : encore ${minutes(ov.learning_left)}`;
      $("#in-learn-bar").style.width = `${Math.min(100, 100 * (1 - ov.learning_left / total))}%`;
    }
    // Indicateur 1 : anomalies ouvertes par gravité.
    countUp($("#is-open"), ov.open);
    const order = ["critique", "élevée", "moyenne", "faible"];
    const colors = { critique: SEV.critical[1], élevée: SEV.high[1], moyenne: SEV.medium[1], faible: SEV.low[1] };
    const tot = Math.max(1, ov.open);
    $("#ix-sev").innerHTML = ov.open ? order.map((k) => `<i style="width:${((ov.by_severity[k] || 0) / tot) * 100}%;background:${colors[k]}"></i>`).join("") : `<i style="width:100%;background:color-mix(in srgb, var(--ok) 45%, transparent)"></i>`;
    $("#ix-sev-l").innerHTML = order.map((k) => `<li class="${(k === "critique" || k === "élevée") && ov.by_severity[k] ? "bad" : ""}"><i style="background:${colors[k]}"></i>${k}<b>${ov.by_severity[k] || 0}</b></li>`).join("");
    const worst = ov.by_severity["critique"] ? "bad" : ov.by_severity["élevée"] ? "bad" : ov.open ? "warn" : "ok";
    setVerdict("#iv-open", worst, worst === "ok" ? "Rien à signaler" : worst === "bad" ? "Agir" : "À vérifier");
    // Indicateur 2 : programmes suivis, les plus à risque.
    countUp($("#is-progs"), ov.programs.length);
    const top = ov.programs.slice(0, 2);
    $("#ix-progs").innerHTML = top.map((p) => `<div class="mb"><span title="${esc(p.exe)}">${esc(p.name)}</span><i style="width:${Math.max(4, p.risk)}%;${p.risk >= 25 ? "background:var(--bad)" : p.risk ? "background:var(--warn)" : ""}"></i><b>${p.risk ? p.risk + "/100" : "sain"}</b></div>`).join("") || '<p class="meaning">Aucun programme observé pour l\'instant.</p>';
    const risky = ov.programs.filter((p) => p.risk >= 25).length;
    setVerdict("#iv-progs", !ov.programs.length ? "idle" : risky ? "bad" : "ok", !ov.programs.length ? "En attente" : risky ? `${risky} à risque` : ov.learning ? "En apprentissage" : "Normaux");
    // Indicateur 3 : domaines.
    countUp($("#is-dns"), ov.stats.dns_names);
    const sus = ov.domains.filter((d) => d.dga >= 65 || d.dyndns || d.long_label).length;
    $("#ix-dns").innerHTML = sus ? `<b>${sus}</b> nom(s) suspect(s) à vérifier (onglet Domaines).` : "Aucun nom suspect parmi ceux demandés par l'ordinateur.";
    setVerdict("#iv-dns", !ov.stats.dns_names ? "idle" : sus ? "warn" : "ok", !ov.stats.dns_names ? "En attente" : sus ? "À vérifier" : "Normaux");
    // Badge du menu et module de l'accueil.
    const grave = (ov.by_severity["critique"] || 0) + (ov.by_severity["élevée"] || 0);
    const badge = $("#nav-intel");
    badge.hidden = !grave;
    badge.textContent = grave;
    if (typeof setMod === "function") {
      setMod("intel", ov.level === "critique" || ov.level === "eleve" ? "bad" : ov.level === "surveillance" ? "warn" : "ok",
        ov.learning ? `Apprentissage en cours (${minutes(ov.learning_left)}) · ${ov.programs.length} programmes observés`
          : ov.open ? `${ov.open} anomalie(s) à examiner · ${ov.level_label}` : `${ov.programs.length} programmes suivis · comportement normal`);
    }
    $("#it-alerts").textContent = ov.open || "";
    renderFindings();
    if (pane === "iprogs") renderPrograms();
    if (pane === "idns") renderDomains();
    $("#in-learn-info").textContent = ov.learning
      ? `NGUBA apprend encore ce qui est normal sur cet ordinateur (${minutes(ov.learning_left)} restantes). Pendant ce temps, seules les menaces évidentes sont signalées.`
      : `Comportement normal appris depuis le ${fmtDate(ov.started)} : ${ov.stats.samples.toLocaleString("fr-FR")} observations, ${ov.stats.connections.toLocaleString("fr-FR")} connexions analysées.`;
  }

  function remoteLine(f) {
    if (!f.remote && !f.domain) return "";
    const parts = [];
    if (f.domain) parts.push(`<b>${esc(f.domain)}</b>`);
    if (f.remote) parts.push(`<span class="mono">${esc(f.remote)}${f.remote_port ? ":" + f.remote_port : ""}</span>`);
    if (f.country) parts.push(`${flag(f.country)} ${esc(country(f.country))}`);
    if (f.org) parts.push(esc(f.org));
    return `<div class="in-remote">${parts.join(" · ")}</div>`;
  }

  function actionBtns(f) {
    const b = [];
    for (const a of f.actions) {
      if (a.action === "block_program") b.push(`<button class="btn small danger" data-act='${esc(JSON.stringify(a))}'>Bloquer ${esc(f.program || "le programme")}</button>`);
      if (a.action === "block_ip") b.push(`<button class="btn small" data-act='${esc(JSON.stringify(a))}'>Bloquer l'adresse</button>`);
      if (a.action === "isolate_internet") b.push(`<button class="btn small" data-act='${esc(JSON.stringify(a))}'>Couper Internet</button>`);
    }
    if (f.status !== "allowed") b.push(`<button class="btn small ghost" data-set="allow" data-id="${f.id}">C'est normal</button>`);
    if (f.status === "open") b.push(`<button class="btn small ghost" data-set="ack" data-id="${f.id}">Vu</button>`);
    else b.push(`<button class="btn small ghost" data-set="open" data-id="${f.id}">Rouvrir</button>`);
    return b.join("");
  }

  function renderFindings() {
    const list = ov.findings.filter((f) => filter === "all" || f.status === "open");
    const ul = $("#in-list");
    $("#in-empty").hidden = !!list.length;
    $("#in-empty-txt").textContent = filter === "open" && ov.findings.length
      ? "Tout a été examiné. NGUBA continue d'observer vos connexions."
      : ov.learning ? "Aucune anomalie. L'apprentissage est en cours : seules les menaces évidentes (adresses malveillantes connues, ports d'attaque, balises, balayages) sont signalées pour l'instant."
      : "Aucune anomalie. NGUBA continue d'observer vos connexions.";
    ul.innerHTML = list.map((f) => {
      const [label, color] = SEV[f.severity] || SEV.info;
      const e = f.explanation;
      const open = opened.has(f.id);
      return `<li class="in-f ${open ? "open" : ""}" data-sev="${f.severity}" data-status="${f.status}" style="--sc:${color}">
        <button class="in-f-head" data-toggle="${f.id}">
          <span class="in-f-ic">${KIND_ICON[f.kind.type] || "•"}</span>
          <span class="in-f-main"><strong>${esc(f.title)}</strong>${remoteLine(f)}</span>
          <span class="in-f-meta"><span class="sev-chip">${label}</span><span class="muted small-text">${f.count > 1 ? f.count + " fois · " : ""}${since(f.last_seen)}</span></span>
        </button>
        <div class="in-f-body">
          <div class="in-f-grid">
            <section><h3>Ce qui se passe</h3><p>${esc(e.what)}</p></section>
            <section><h3>Pourquoi c'est suspect</h3><p>${esc(e.why)}</p></section>
            <section class="benign"><h3>Explications sans danger possibles</h3><p>${esc(e.benign)}</p></section>
            <section class="todo"><h3>Que faire</h3><ol>${e.todo.map((t) => `<li>${esc(t)}</li>`).join("")}</ol></section>
          </div>
          <div class="in-f-foot">
            <span class="in-f-tags">${f.attack ? `<span class="att" title="${esc(f.attack.name)}">MITRE ATT&amp;CK ${esc(f.attack.id)}</span>` : ""}<span class="conf"><i style="width:${f.confidence}%"></i></span><span class="muted small-text">confiance ${f.confidence} %</span>${f.signed === true ? '<span class="tag ok">signé</span>' : f.signed === false ? '<span class="tag">non signé</span>' : ""}</span>
            <span class="in-f-acts">${actionBtns(f)}</span>
          </div>
          ${f.exe && f.exe.includes("\\") ? `<p class="mono muted small-text">${esc(f.exe)}</p>` : ""}
        </div>
      </li>`;
    }).join("");
  }

  function renderPrograms() {
    const tb = $("#ip-table tbody");
    $("#ip-empty").hidden = !!ov.programs.length;
    $("#ip-table").hidden = !ov.programs.length;
    tb.innerHTML = ov.programs.map((p) => `<tr>
      <td><strong>${esc(p.name)}</strong><div class="mono muted small-text in-path">${esc(p.exe)}</div></td>
      <td><div class="in-risk" title="${p.findings} anomalie(s)"><i style="width:${Math.max(3, p.risk)}%;background:${p.risk >= 25 ? "var(--bad)" : p.risk ? "var(--warn)" : "var(--ok)"}"></i></div><span class="small-text">${p.risk ? p.risk + "/100" : "aucun écart"}</span></td>
      <td class="flags">${p.countries.map(([c, n]) => `<span title="${esc(country(c))} · ${n}">${flag(c)}</span>`).join("") || '<span class="muted">local</span>'}</td>
      <td>${p.ports.map(([port]) => `<span class="port">${port}</span>`).join("")}${p.listens.length ? `<div class="small-text muted">écoute : ${p.listens.join(", ")}</div>` : ""}</td>
      <td>${p.current ? `<b>${p.current}</b> en cours` : '<span class="muted">aucune</span>'}</td>
      <td class="date">${since(p.first_seen)}</td>
      <td>${p.risk >= 25 ? '<span class="verdict" data-v="bad">à risque</span>' : p.risk ? '<span class="verdict" data-v="warn">à vérifier</span>' : p.learning ? '<span class="verdict" data-v="idle">apprentissage</span>' : '<span class="verdict" data-v="ok">connu</span>'}</td>
    </tr>`).join("");
  }

  function renderDomains() {
    const tb = $("#id-table tbody");
    $("#id-empty").hidden = !!ov.domains.length;
    $("#id-table").hidden = !ov.domains.length;
    tb.innerHTML = ov.domains.map((d) => {
      const tags = [];
      if (d.dga >= 65) tags.push(`<span class="tag">nom aléatoire ${d.dga} %</span>`);
      if (d.dyndns) tags.push('<span class="tag warn">DNS dynamique</span>');
      if (d.long_label) tags.push('<span class="tag">libellé très long</span>');
      return `<tr><td class="mono">${esc(d.name)}</td><td>${tags.join(" ") || '<span class="tag ok">normal</span>'}</td><td class="small-text" title="${esc((d.programs || []).join("\n"))}">${esc((d.programs || []).map((p) => p.split(/[\\/]/).pop()).join(", ") || "–")}</td><td class="mono small-text">${esc((d.ips || []).slice(0, 3).join(", "))}</td><td class="date">${since(d.last_seen)}</td></tr>`;
    }).join("");
  }

  function renderActive() {
    const iso = active && active.isolation;
    $("#in-iso").dataset.iso = iso || "none";
    const chip = $("#in-iso-chip");
    chip.dataset.v = iso ? "bad" : "ok";
    chip.textContent = iso === "total" ? "Isolé" : iso === "internet" ? "Internet coupé" : "Connecté";
    $("#in-iso-off").hidden = !iso;
    $("#in-iso-net").hidden = !!iso;
    $("#in-iso-total").hidden = iso === "total";
    const ips = (active && active.blocked_ips) || [], progs = (active && active.blocked_programs) || [];
    $("#in-ips").innerHTML = ips.map((ip) => `<li><span class="mono">${esc(ip)}</span><button class="link" data-act='${esc(JSON.stringify({ action: "unblock_ip", ip }))}'>Débloquer</button></li>`).join("") || '<li class="muted">Aucune adresse bloquée.</li>';
    $("#in-progs").innerHTML = progs.map((p) => `<li><span class="mono">${esc(p)}</span><button class="link" data-act='${esc(JSON.stringify({ action: "unblock_program", exe: p }))}'>Débloquer</button></li>`).join("") || '<li class="muted">Aucun programme bloqué.</li>';
    $("#is-resp").textContent = iso ? (iso === "total" ? "Isolé" : "Hors ligne") : `${ips.length + progs.length}`;
    $("#ix-resp").textContent = iso ? "L'ordinateur est isolé. « Fin de l'isolement » dans l'onglet Riposte." : `${ips.length} adresse(s) et ${progs.length} programme(s) bloqué(s). Chaque riposte est simulée avant d'être appliquée.`;
    setVerdict("#iv-resp", iso ? "bad" : "ok", iso ? "Isolement actif" : "Prête");
  }

  /* Simulation puis application d'une riposte. */
  let pending = null;
  async function simulate(action) {
    try {
      const plan = await invoke("intel_plan", { action });
      pending = action;
      $("#in-m-title").textContent = plan.title;
      $("#in-m-effects").innerHTML = plan.effects.map((e) => `<li>${esc(e)}</li>`).join("");
      showMsg($("#in-m-warn"), plan.warning ? "Attention : " + plan.warning : "", false);
      $("#in-m-cmds").textContent = plan.commands.map((c) => "netsh " + c.join(" ")).join("\n");
      $("#in-m-undo").textContent = "Pour annuler : " + plan.undo;
      showMsg($("#in-m-res"), "", false);
      $("#in-m-apply").disabled = false;
      $("#in-modal").hidden = false;
    } catch (e) {
      showMsg($("#in-msg"), "Simulation impossible : " + errText(e), true);
    }
  }
  $("#in-m-close").addEventListener("click", () => { $("#in-modal").hidden = true; pending = null; });
  $("#in-modal").addEventListener("click", (e) => { if (e.target.id === "in-modal") { $("#in-modal").hidden = true; pending = null; } });
  $("#in-m-apply").addEventListener("click", async () => {
    if (!pending) return;
    const b = $("#in-m-apply");
    b.disabled = true;
    showMsg($("#in-m-res"), "Confirmez la demande d'autorisation de Windows…", false);
    try {
      const out = await invoke("intel_apply", { action: pending }, 120000);
      showMsg($("#in-m-res"), out.trim() || "Fait.", false);
      pending = null;
      setTimeout(() => { $("#in-modal").hidden = true; }, 1500);
    } catch (e) {
      showMsg($("#in-m-res"), "Non appliqué : " + errText(e), true);
      b.disabled = false;
    }
    loadActive();
  });

  document.addEventListener("click", async (ev) => {
    const t = ev.target.closest("[data-toggle],[data-act],[data-set]");
    if (!t || !t.closest("#view-intel")) return;
    if (t.dataset.toggle) {
      const id = t.dataset.toggle;
      opened.has(id) ? opened.delete(id) : opened.add(id);
      t.closest(".in-f").classList.toggle("open", opened.has(id));
      return;
    }
    if (t.dataset.act) return simulate(JSON.parse(t.dataset.act));
    if (t.dataset.set) {
      try { await invoke("intel_set", { id: t.dataset.id, status: t.dataset.set }); } catch (e) { showMsg($("#in-msg"), errText(e), true); }
      load();
    }
  });
  document.querySelectorAll("#view-intel .chip-btn").forEach((b) => b.addEventListener("click", () => {
    filter = b.dataset.f;
    document.querySelectorAll("#view-intel .chip-btn").forEach((x) => x.classList.toggle("active", x === b));
    if (ov) renderFindings();
  }));
  document.querySelectorAll("#view-intel .tab").forEach((t) => t.addEventListener("click", () => {
    pane = t.dataset.pane;
    if (!ov) return;
    if (pane === "iprogs") renderPrograms();
    if (pane === "idns") renderDomains();
    if (pane === "iresp") loadActive();
  }));
  $("#in-iso-net").addEventListener("click", () => simulate({ action: "isolate_internet" }));
  $("#in-iso-total").addEventListener("click", () => simulate({ action: "isolate_total" }));
  $("#in-iso-off").addEventListener("click", () => simulate({ action: "release" }));
  $("#in-ip-btn").addEventListener("click", () => { const ip = $("#in-ip").value.trim(); if (ip) simulate({ action: "block_ip", ip }); });
  $("#in-to-fw").addEventListener("click", () => { show("privacy"); const t = document.querySelector('#view-privacy .tab[data-pane="pfirewall"]'); if (t) t.click(); });
  $("#in-reset").addEventListener("click", async () => {
    try { await invoke("intel_reset"); } catch (e) { showMsg($("#in-msg"), errText(e), true); }
    load();
  });
  document.querySelector('.nav[data-view="intel"]').addEventListener("click", () => window.loadIntel());

  // Mise à jour en direct quand la vue est ouverte, et du badge / module d'accueil sinon.
  if (T && T.event) T.event.listen("intel-findings", () => load());
  setInterval(() => {
    if (document.hidden) return;
    if ($("#view-intel").classList.contains("active") || $("#view-home").classList.contains("active")) load();
  }, 5000);
  setTimeout(() => { load(); loadActive(); }, 800);
})();
