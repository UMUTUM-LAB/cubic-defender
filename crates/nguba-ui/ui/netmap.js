// Carte du réseau : appareils, liens avec la box ET relations entre les
// appareils eux-mêmes (déduites d'une écoute passive : ARP, découverte de
// services mDNS/SSDP, DHCP, noms NetBIOS/LLMNR, échanges visibles).
// Clic : sélectionner. Clic droit : fiche complète de l'appareil.
// Remplace drawTopology() de app.js (chargé après lui).
(() => {
  const KINDS = {
    arp: { label: "Veut parler à (ARP)", cls: "r-arp", help: "L'appareil a demandé sur le réseau l'adresse matérielle de l'autre : il s'apprête à lui parler." },
    flux: { label: "Échange direct", cls: "r-flux", help: "Paquets échangés directement entre les deux appareils, vus par cet ordinateur." },
    decouverte: { label: "Découverte de service", cls: "r-disc", help: "L'un cherche un service (diffusion, impression, partage d'écran…) que l'autre propose." },
    dhcp: { label: "Adresse IP (DHCP)", cls: "r-dhcp", help: "L'appareil a obtenu ou demandé son adresse à ce serveur." },
    nom: { label: "Recherche de nom", cls: "r-name", help: "L'un a cherché le nom de l'autre (NetBIOS, LLMNR, mDNS)." },
  };
  const STORE = "nguba-netmap-relations";
  let rel = null; // { nodes, edges, time }
  const ports = new Map(); // ip -> résultat du scan de ports
  const hidden = new Set();
  try { rel = JSON.parse(localStorage.getItem(STORE) || "null"); } catch (_) { rel = null; }

  window.netmapSetRelations = (r) => {
    if (!r) return;
    rel = { nodes: r.nodes || [], edges: r.edges || [], time: Date.now() };
    try { localStorage.setItem(STORE, JSON.stringify(rel)); } catch (_) {}
    drawTopology();
  };
  window.netmapPorts = (r) => { (r.hosts || []).forEach((h) => ports.set(String(h.ip), h)); };

  const isPrivate = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(ip);
  const randomMac = (mac) => mac && /^[0-9A-F]([26AE])/i.test(mac);

  function model() {
    const nodes = new Map();
    for (const h of netHosts) nodes.set(String(h.ip), { ip: String(h.ip), host: h, info: null });
    const relNodes = rel ? rel.nodes : [];
    // Appareils vus seulement par l'écoute : gardés s'ils sont dans un réseau déjà affiché (même /24).
    const prefixes = new Set([...nodes.keys()].map((ip) => ip.split(".").slice(0, 3).join(".")));
    for (const n of relNodes) {
      const p = n.ip.split(".").slice(0, 3).join(".");
      if (!nodes.has(n.ip) && (prefixes.has(p) || !netHosts.length) && isPrivate(n.ip)) nodes.set(n.ip, { ip: n.ip, host: null, info: n });
      else if (nodes.has(n.ip)) nodes.get(n.ip).info = n;
    }
    const edges = [];
    const gw = [...nodes.values()].find((n) => n.host && n.host.is_gateway);
    if (gw) for (const n of nodes.values()) if (n !== gw) edges.push({ a: gw.ip, b: n.ip, kind: "base", count: 1 });
    for (const e of rel ? rel.edges : []) {
      if (nodes.has(e.a) && nodes.has(e.b) && !hidden.has(e.kind)) edges.push(e);
    }
    return { nodes: [...nodes.values()], edges, gw };
  }

  // Disposition par forces (déterministe : mêmes appareils = même carte).
  function layout(m, W, H) {
    const pos = new Map();
    const n = m.nodes.length;
    m.nodes.forEach((d, i) => {
      const a = (2 * Math.PI * i) / Math.max(1, n);
      pos.set(d.ip, { x: W / 2 + Math.cos(a) * W * 0.32, y: H / 2 + Math.sin(a) * H * 0.32, vx: 0, vy: 0 });
    });
    if (m.gw) Object.assign(pos.get(m.gw.ip), { x: W / 2, y: H / 2 });
    const rels = m.edges.filter((e) => e.kind !== "base");
    const ideal = Math.max(90, Math.min(210, Math.sqrt((W * H) / Math.max(1, n)) * 0.75));
    for (let it = 0; it < 260; it++) {
      const t = 1 - it / 260;
      const list = [...pos.values()];
      for (let i = 0; i < list.length; i++) {
        for (let j = i + 1; j < list.length; j++) {
          const p = list[i], q = list[j];
          let dx = p.x - q.x, dy = p.y - q.y, d2 = dx * dx + dy * dy + 0.01;
          const f = (ideal * ideal) / d2;
          const d = Math.sqrt(d2);
          dx /= d; dy /= d;
          p.vx += dx * f; p.vy += dy * f; q.vx -= dx * f; q.vy -= dy * f;
        }
      }
      const spring = (e, k, len) => {
        const p = pos.get(e.a), q = pos.get(e.b);
        if (!p || !q) return;
        const dx = q.x - p.x, dy = q.y - p.y, d = Math.sqrt(dx * dx + dy * dy) + 0.01;
        const f = (d - len) * k;
        p.vx += (dx / d) * f; p.vy += (dy / d) * f; q.vx -= (dx / d) * f; q.vy -= (dy / d) * f;
      };
      m.edges.filter((e) => e.kind === "base").forEach((e) => spring(e, 0.02, ideal * 1.6));
      rels.forEach((e) => spring(e, 0.08, ideal * 0.9));
      for (const [ip, p] of pos) {
        if (m.gw && ip === m.gw.ip) { p.vx = p.vy = 0; continue; }
        p.vx += (W / 2 - p.x) * 0.0015; p.vy += (H / 2 - p.y) * 0.0025;
        const v = Math.sqrt(p.vx * p.vx + p.vy * p.vy), lim = 18 * t + 1;
        if (v > lim) { p.vx *= lim / v; p.vy *= lim / v; }
        p.x = Math.min(W - 50, Math.max(50, p.x + p.vx));
        p.y = Math.min(H - 40, Math.max(28, p.y + p.vy));
        p.vx *= 0.5; p.vy *= 0.5;
      }
    }
    return pos;
  }

  function label(d) {
    if (d.host) return hostLabel(d.host) || (d.info && [...(d.info.names || [])][0]) || "";
    return d.info && d.info.names && d.info.names.length ? d.info.names[0] : "";
  }

  window.drawTopology = drawTopology;
  function drawTopology() {
    const svg = $("#topo");
    svg.innerHTML = "";
    const m = model();
    $("#topo-empty").hidden = m.nodes.length > 0;
    renderLegend(m);
    if (!m.nodes.length) return;
    const W = 980, H = Math.max(480, Math.min(760, 300 + m.nodes.length * 14));
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    const pos = layout(m, W, H);
    const gEdges = el("g", { class: "edges" }, svg);
    for (const e of m.edges) {
      const p = pos.get(e.a), q = pos.get(e.b);
      const cls = e.kind === "base" ? "edge" : "rel " + KINDS[e.kind].cls;
      const w = e.kind === "base" ? 1.5 : Math.min(6, 1.5 + Math.log2(1 + e.count));
      const line = el("line", { class: cls, x1: p.x, y1: p.y, x2: q.x, y2: q.y, "stroke-width": w }, gEdges);
      if (e.kind !== "base") {
        const t = el("title", {}, line);
        t.textContent = `${e.a} → ${e.b}\n${KINDS[e.kind].label} × ${e.count}${e.details && e.details.length ? "\n" + e.details.join(", ") : ""}`;
        // Flèche discrète vers la cible (relations orientées).
        if (e.kind !== "flux") {
          const mx = p.x + (q.x - p.x) * 0.62, my = p.y + (q.y - p.y) * 0.62;
          const a = Math.atan2(q.y - p.y, q.x - p.x);
          const s = 5 + w;
          el("path", { class: "arrow " + KINDS[e.kind].cls, d: `M${mx + Math.cos(a) * s},${my + Math.sin(a) * s} L${mx + Math.cos(a + 2.5) * s},${my + Math.sin(a + 2.5) * s} L${mx + Math.cos(a - 2.5) * s},${my + Math.sin(a - 2.5) * s}Z` }, gEdges);
        }
      }
    }
    for (const d of m.nodes) {
      const p = pos.get(d.ip);
      const isGw = d.host && d.host.is_gateway, isMe = d.host && d.host.is_self;
      const passive = !d.host;
      const cls = "node" + (isGw ? " gw" : "") + (isMe ? " me" : "") + (passive ? " passive" : "") + (d.ip === netSelected ? " sel" : "");
      const g = el("g", { class: cls, tabindex: "0", "data-ip": d.ip }, svg);
      el("circle", { cx: p.x, cy: p.y, r: isGw ? 20 : 13 }, g);
      const t = el("text", { x: p.x, y: p.y + (isGw ? 34 : 26) }, g);
      t.textContent = d.ip;
      const name = label(d);
      if (name) { const s2 = el("text", { class: "sub", x: p.x, y: p.y + (isGw ? 46 : 38) }, g); s2.textContent = name.length > 20 ? name.slice(0, 19) + "…" : name; }
      const tip = el("title", {}, g);
      tip.textContent = `${d.ip}${name ? "\n" + name : ""}\nClic droit : fiche complète`;
      g.addEventListener("click", () => { if (d.host) selectHost(d.ip); });
      g.addEventListener("contextmenu", (ev) => { ev.preventDefault(); openCard(d, m, ev); });
      g.addEventListener("keydown", (ev) => { if (ev.key === "ContextMenu" || (ev.shiftKey && ev.key === "F10") || ev.key === "Enter") { ev.preventDefault(); const r = g.getBoundingClientRect(); openCard(d, m, { clientX: r.right, clientY: r.top }); } });
    }
  }

  function renderLegend(m) {
    const box = $("#topo-legend");
    if (!box) return;
    const counts = {};
    for (const e of rel ? rel.edges : []) counts[e.kind] = (counts[e.kind] || 0) + 1;
    const when = rel && rel.time ? `Dernière écoute : ${new Date(rel.time).toLocaleString("fr-FR")}` : "Aucune écoute pour l'instant : seuls les liens avec la box sont dessinés.";
    box.innerHTML = `<div class="nm-lg-items">` + Object.entries(KINDS).map(([k, v]) =>
      `<label class="nm-lg ${v.cls}${counts[k] ? "" : " none"}" title="${esc(v.help)}"><input type="checkbox" data-kind="${k}" ${hidden.has(k) ? "" : "checked"}><i></i>${esc(v.label)} <b>${counts[k] || 0}</b></label>`).join("") +
      `<span class="nm-lg base"><i></i>Lien avec la box</span></div><p class="muted small-text">${esc(when)}${rel ? ` · ${m.nodes.filter((n) => !n.host).length} appareil(s) vus seulement par l'écoute (cercle pointillé)` : ""}</p>`;
    box.querySelectorAll("input[data-kind]").forEach((c) => c.addEventListener("change", () => {
      if (c.checked) hidden.delete(c.dataset.kind); else hidden.add(c.dataset.kind);
      drawTopology();
    }));
  }

  // ---------------------------------------------------------- fiche (clic droit)
  const menu = document.createElement("div");
  menu.className = "ctx-card";
  menu.hidden = true;
  menu.setAttribute("role", "dialog");
  document.body.appendChild(menu);
  const close = () => { menu.hidden = true; };
  document.addEventListener("click", (ev) => { if (!menu.contains(ev.target)) close(); });
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") close(); });
  window.addEventListener("resize", close);
  document.addEventListener("scroll", close, true);

  const fmtTime = (s) => (s ? new Date(s * 1000).toLocaleString("fr-FR") : "–");
  const row = (k, v) => (v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length) ? "" : `<tr><th>${esc(k)}</th><td>${Array.isArray(v) ? v.map(esc).join("<br>") : esc(String(v))}</td></tr>`);

  function openCard(d, m, ev) {
    const h = d.host || {}, info = d.info || {};
    const inv = (typeof invData !== "undefined" && invData && invData.devices) ? invData.devices.find((x) => x.ip === d.ip || (h.mac && x.mac === h.mac)) : null;
    const mac = h.mac || info.mac || (inv && inv.mac);
    const names = [...new Set([h.hostname, inv && inv.label, inv && inv.name, ...(info.names || [])].filter(Boolean))];
    const role = [h.is_gateway ? "Box / routeur (passerelle)" : "", h.is_self ? "Cet ordinateur" : "", ...(info.roles || [])].filter(Boolean);
    const ps = ports.get(d.ip);
    const open = ps ? [...ps.open.map((o) => `${o.port}/tcp ${o.service || ""} ${[o.product, o.version].filter(Boolean).join(" ")}`.trim()), ...ps.udp.filter((u) => u.state === "open").map((u) => `${u.port}/udp ${u.service || ""}`)] : [];
    const findings = ps && ps.findings ? ps.findings.filter((f) => f.severity !== "info").map((f) => `${f.severity} : ${f.title}`) : [];
    const os = (ps && ps.os) || h.os;
    const relList = (rel ? rel.edges : []).filter((e) => e.a === d.ip || e.b === d.ip).map((e) => {
      const other = e.a === d.ip ? e.b : e.a;
      const on = m.nodes.find((n) => n.ip === other);
      const nm = on ? label(on) : "";
      const dir = e.kind === "flux" ? "↔" : e.a === d.ip ? "→" : "←";
      return `${dir} ${other}${nm ? " (" + nm + ")" : ""} · ${KINDS[e.kind].label} × ${e.count}${e.details && e.details.length ? " · " + e.details.slice(0, 4).join(", ") : ""}`;
    });
    const title = names[0] || (h.is_gateway ? "Box / routeur" : h.is_self ? "Cet ordinateur" : "Appareil");
    menu.innerHTML = `
      <div class="cc-head"><div><strong>${esc(title)}</strong><span class="mono muted">${esc(d.ip)}</span></div><button class="btn ghost small" data-act="close" aria-label="Fermer">✕</button></div>
      <div class="cc-body"><table class="cc-table">
        ${row("Rôle", role)}
        ${row("Noms", names)}
        ${row("Adresse MAC", mac ? mac + (randomMac(mac) ? " (aléatoire : confidentialité d'un téléphone ou ordinateur récent)" : "") : null)}
        ${row("Système", os ? `${os.family}${os.confidence ? " · confiance " + os.confidence : ""}` : null)}
        ${row("Ping", h.rtt_ms != null ? h.rtt_ms + " ms" + (h.ttl ? " · TTL " + h.ttl : "") : null)}
        ${row("Logiciel annoncé", info.software || [])}
        ${row("Services proposés", info.services || [])}
        ${row("Services recherchés", info.looking_for || [])}
        ${row("Ports ouverts", ps ? (open.length ? open : ["aucun parmi les ports testés"]) : null)}
        ${row("Problèmes de sécurité", findings)}
        ${row("Relations", relList.length ? relList : rel ? ["aucune observée pendant l'écoute"] : ["lancez « Observer les relations »"])}
        ${row("Vu la première fois", inv ? fmtTime(inv.first_seen) : null)}
        ${row("Vu la dernière fois", inv ? fmtTime(inv.last_seen) : null)}
        ${row("Appareil de confiance", inv ? (inv.trusted ? "oui" : "non (pas encore validé)") : null)}
        ${row("Repéré par", d.host ? (info.ip ? "découverte et écoute" : "découverte active") : "écoute passive seulement")}
      </table></div>
      <div class="cc-actions">
        ${d.host && !h.is_self ? `<button class="btn small primary" data-act="scan">Scanner ports et failles</button>` : ""}
        <button class="btn small" data-act="trace">Traceroute</button>
        <button class="btn small" data-act="copy">Copier l'adresse</button>
      </div>`;
    menu.hidden = false;
    const r = menu.getBoundingClientRect();
    const x = Math.min(ev.clientX + 6, window.innerWidth - r.width - 8), y = Math.min(ev.clientY + 6, window.innerHeight - r.height - 8);
    menu.style.left = Math.max(8, x) + "px";
    menu.style.top = Math.max(8, y) + "px";
    menu.querySelector("[data-act=close]").focus();
    menu.onclick = (e) => {
      const b = e.target.closest("button[data-act]");
      if (!b) return;
      e.stopPropagation();
      const act = b.dataset.act;
      close();
      if (act === "scan") { selectHost(d.ip); portScan(d.ip); }
      else if (act === "trace") { $("#tr-target").value = d.ip; document.querySelector('.tab[data-pane="trace"]').click(); }
      else if (act === "copy") { navigator.clipboard && navigator.clipboard.writeText(d.ip).catch(() => {}); }
    };
  }

  // ---------------------------------------------------------- écoute des relations
  const btn = $("#btn-relations");
  if (btn) btn.addEventListener("click", async () => {
    const seconds = parseInt($("#rel-seconds").value, 10) || 60;
    const msg = $("#rel-msg");
    showMsg(msg, `Écoute passive pendant ${seconds} s (Windows va demander l'autorisation administrateur). Rien n'est envoyé sur le réseau.`, false);
    btn.disabled = true;
    try {
      const r = await invoke("net_capture", { seconds }, 0);
      window.netmapSetRelations(r.analysis.relations);
      const n = r.analysis.relations.edges.length;
      showMsg(msg, n ? `${n} relation(s) observée(s) entre appareils.` : "Aucune relation observée : réessayez plus longtemps, quand les appareils sont actifs.", false);
    } catch (e) {
      showMsg(msg, errText(e), true);
    } finally {
      btn.disabled = false;
    }
  });
  drawTopology();
})();
