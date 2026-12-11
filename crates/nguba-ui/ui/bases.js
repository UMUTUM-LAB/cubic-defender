// Vue « Bases de signatures » et onglet « Arrêts et redémarrages » du journal.
// Utilise les fonctions communes de app.js (invoke, $, esc, fmtDate, ago, showMsg, errText).
(() => {
  const n = (x) => (x == null ? "–" : Number(x).toLocaleString("fr-FR"));
  const tagDate = (t) => {
    const m = String(t || "").match(/^(\d{4})(\d{2})(\d{2})/);
    return m ? `${m[3]}/${m[2]}/${m[1]}` : t || "–";
  };
  const fresh = (secs, days) => (secs && Date.now() / 1000 - secs < days * 86400 ? "ok" : secs ? "warn" : "bad");
  const FRESH_TXT = { ok: "À jour", warn: "Ancienne", bad: "Jamais téléchargée" };
  let busy = false;

  function card({ title, tone, badge, rows, text, foot, link }) {
    return `
      <div class="card base-card" data-tone="${tone}">
        <div class="base-head">
          <strong>${title}</strong>
          <span class="verdict" data-v="${tone === "ok" ? "ok" : tone === "warn" ? "warn" : "bad"}">${esc(badge)}</span>
        </div>
        ${text ? `<p class="muted small-text">${text}</p>` : ""}
        <dl class="base-rows">${rows.filter((r) => r[1] !== undefined && r[1] !== null && r[1] !== "").map((r) => `<dt>${esc(r[0])}</dt><dd>${r[2] ? r[1] : esc(r[1])}</dd>`).join("")}</dl>
        ${foot || ""}
        ${link ? `<button class="link" data-link="${link}">Site de la source</button>` : ""}
      </div>`;
  }

  function licenceBars(lic) {
    const entries = Object.entries(lic || {}).sort((a, b) => b[1] - a[1]);
    const total = entries.reduce((a, e) => a + e[1], 0) || 1;
    return `<div class="lic-bars">${entries.map(([k, v]) => `<div class="lic"><span>${esc(k)}</span><i style="--w:${Math.max(2, Math.round((v / total) * 100))}%"></i><b>${n(v)}</b></div>`).join("")}</div>`;
  }

  function render(d) {
    const e = d.engine || {};
    $("#b-total").textContent = e.rules == null ? "Chargement…" : n(e.rules);
    const comm = (d.community || []).filter((c) => c.active && c.state).reduce((a, c) => a + (c.state.kept || 0), 0);
    $("#b-total-sub").textContent = e.rules == null ? "Les règles se compilent en arrière-plan." : `dont ${n(comm)} règles communautaires · version des règles signées ${e.version}`;
    $("#b-auto").textContent = d.update_interval_hours > 0
      ? `Vérification toutes les ${d.update_interval_hours} h par la protection en temps réel (si elle est active). Les règles NGUBA ne sont téléchargées que si une nouvelle version signée existe ; YARA Forge seulement quand une nouvelle version paraît (environ une fois par semaine, 2 Mo).`
      : "Désactivées dans la configuration (update_interval_hours = 0).";

    const s = d.signed;
    const signedTone = s.from_update ? fresh(s.installed_at, 30) : "warn";
    let rules = (s.parts || []).map((p) => card({
      title: esc(p.name),
      tone: "ok",
      badge: "Signée",
      text: esc(p.what),
      rows: [["Règles", n(p.rules)], ["Licence", p.license], ["Auteur", p.author], ["Version", String(s.version)],
        ["Provenance", s.from_update ? `mise à jour signée, installée ${s.installed_at ? ago(s.installed_at) : ""}` : "intégrée au programme"]],
      link: p.id === "rl" ? "rl" : null,
    })).join("");
    for (const c of d.community || []) {
      const st = c.state;
      const tone = !d.community_enabled ? "warn" : st && c.active ? fresh(st.fetched_at || st.checked_at, 21) : "bad";
      const badge = !d.community_enabled ? "Désactivée" : st && c.active ? (tone === "ok" ? "À jour" : "Ancienne") : "Pas encore téléchargée";
      const rows = [["Licence", c.info.license]];
      if (st) {
        rows.push(["Règles gardées", `${n(st.kept)} sur ${n(st.rules_total)}`]);
        rows.push(["Version", `${esc(st.tag)} (paquet du ${esc(st.created)})`, true]);
        rows.push(["Téléchargée", st.fetched_at ? `${fmtDate(st.fetched_at)} (${ago(st.fetched_at)})` : "–"]);
        rows.push(["Dernière vérification", st.checked_at ? fmtDate(st.checked_at) : "–"]);
        rows.push(["Écartées", `${n(st.dropped_license)} pour la licence · ${n(st.dropped_score)} trop peu sûres · ${n(st.dropped_compile)} illisibles · ${n(st.dropped_false_positive)} fausses alertes`]);
        rows.push(["Auteurs", `${n(st.authors)} chercheurs et éditeurs`]);
        rows.push(["Taille", st.download_bytes ? `${(st.download_bytes / 1048576).toFixed(1)} Mo téléchargés` : ""]);
      } else {
        rows.push(["Taille", c.info.approx_download]);
      }
      const repos = st && st.repos ? st.repos.filter((r) => r.kept > 0).sort((a, b) => b.kept - a.kept) : [];
      const foot = `
        ${st && st.last_error ? `<p class="msg error">Dernière tentative : ${esc(st.last_error)}</p>` : ""}
        ${st ? licenceBars(st.licenses) : ""}
        ${repos.length ? `<details class="repos"><summary>${repos.length} sources d'origine</summary><table class="table"><tbody>${repos.map((r) => `<tr><td>${esc(r.name)}</td><td>${n(r.kept)} / ${n(r.rules)}</td><td class="muted">${esc(r.license)}</td></tr>`).join("")}</tbody></table></details>` : ""}
        <label class="chk"><input type="checkbox" id="b-comm-toggle" ${d.community_enabled ? "checked" : ""}> Utiliser cette base</label>`;
      rules += card({ title: esc(c.info.name), tone, badge, text: esc(c.info.description), rows, foot, link: "yaraforge" });
    }
    $("#b-rules").innerHTML = rules;
    const tg = $("#b-comm-toggle");
    if (tg) tg.addEventListener("change", () => toggleCommunity(tg.checked));

    const o = d.osint || {};
    const KIND = { feodo: "Serveurs de commande de botnets (Emotet, QakBot…)", kev: "Failles activement exploitées (catalogue CISA)", asn4: "Opérateurs des adresses IPv4", asn6: "Opérateurs des adresses IPv6" };
    let lists = (o.lists || []).map((l) => card({
      title: esc(l.name),
      tone: l.updated ? fresh(l.updated, 7) : "bad",
      badge: l.updated ? FRESH_TXT[fresh(l.updated, 7)] : FRESH_TXT.bad,
      text: esc(KIND[l.id] || (l.custom ? "Votre liste personnelle." : "")),
      rows: [["Entrées", n(l.entries)], ["Licence", l.license], ["Mise à jour", l.updated ? `${fmtDate(l.updated)} (${ago(l.updated)})` : "jamais"]],
      link: l.id === "feodo" ? "feodo" : l.id === "kev" ? "kev" : null,
    })).join("");
    lists += card({
      title: "Géolocalisation des adresses (DB-IP)",
      tone: "ok",
      badge: "Intégrée",
      text: "Pays de chaque adresse, pour la carte et l'intelligence réseau. Fournie avec le programme.",
      rows: [["Édition", o.geo_edition], ["Licence", "CC BY 4.0"], ["Attribution", o.geo_attribution]],
      link: "dbip",
    });
    lists += `<div class="card base-card base-note"><p class="muted small-text">La liste des serveurs malveillants se met à jour toute seule une fois par jour quand NGUBA est ouvert (quelques Ko). Le catalogue des failles et les bases d'opérateurs (environ 40 Mo) se mettent à jour à la demande, depuis la vue Carte.</p><button class="btn" id="b-lists-update">Mettre à jour les listes maintenant</button></div>`;
    $("#b-lists").innerHTML = lists;
    const lu = $("#b-lists-update");
    if (lu) lu.addEventListener("click", () => updateLists(true));

    const H = { rules_updated: "Règles NGUBA mises à jour", sources_updated: "Base communautaire mise à jour", update_failed: "Échec de mise à jour" };
    $("#b-history").innerHTML = (d.history || []).length
      ? d.history.map((h) => `<li><div class="when">${fmtDate(h.time)}</div><div class="what"><span class="tag ${h.event === "update_failed" ? "warn" : "ok"}">${H[h.event] || h.event}</span> ${
        h.event === "rules_updated" ? `version ${h.from} → ${h.to}` : h.event === "sources_updated" ? `${esc(h.source)} : version ${esc(h.tag)}, ${n(h.kept)} règles gardées sur ${n(h.total)}` : esc(h.error)}</div></li>`).join("")
      : `<li><div class="what muted">Aucune mise à jour enregistrée par la protection pour l'instant (elle vérifie une minute après son démarrage, puis toutes les ${d.update_interval_hours} h).</div></li>`;

    $("#b-excluded").innerHTML = (d.excluded || []).map((x) => `<tr><td><strong>${esc(x.name)}</strong></td><td>${esc(x.license)}</td><td class="muted">${esc(x.reason)}</td></tr>`).join("");

    const P = d.paths || {};
    const prow = (label, path, which, what) => `<tr><td><strong>${label}</strong><div class="muted small-text">${what}</div></td><td class="mono">${esc(path)}</td><td>${which ? `<button class="link" data-open-folder="${which}">Ouvrir</button>` : ""}</td></tr>`;
    $("#b-paths").innerHTML = [
      prow("Règles mises à jour", P.rules, "rules", "Paquet signé NGUBA (rules-bundle.json et sa signature)."),
      prow("Bases communautaires", P.sources, "sources", "YARA Forge filtrée (fichier .yar lisible) et son état (.json)."),
      prow("Listes de serveurs et données réseau", P.osint, "osint", "Feodo Tracker, CISA KEV, opérateurs, vos listes personnelles."),
      prow("Quarantaine", P.quarantine, null, "Fichiers isolés (rendus inoffensifs)."),
      prow("Données de NGUBA", P.data, "data", "Configuration, journal des événements, coffre de documents."),
    ].join("");

    const badgeEl = $("#nav-bases");
    const stale = (d.community || []).some((c) => d.community_enabled && (!c.state || !c.active));
    badgeEl.hidden = !stale;
    badgeEl.textContent = stale ? "!" : "";
  }

  async function load() {
    if (busy) return;
    busy = true;
    try {
      render(await invoke("signature_bases", undefined, 20000));
    } catch (e) {
      showMsg($("#b-msg"), "Lecture des bases impossible : " + errText(e), true);
    } finally {
      busy = false;
    }
  }
  window.loadBases = load;

  // Listes de blocage : une fois par jour, sans rien demander (petites, sans droits administrateur).
  let listsBusy = false;
  async function updateLists(manual) {
    if (listsBusy) return;
    listsBusy = true;
    if (manual) showMsg($("#b-msg"), "Mise à jour des listes…", false);
    try {
      const items = await invoke("osint_update", { full: false }, 120000);
      const bad = items.filter((i) => !i.ok);
      if (manual) showMsg($("#b-msg"), bad.length ? "Mise à jour incomplète : " + bad.map((i) => `${i.name} (${i.error})`).join(" ; ") : "Listes à jour.", !!bad.length);
    } catch (e) {
      if (manual) showMsg($("#b-msg"), errText(e), true);
    }
    listsBusy = false;
    if ($("#view-bases").classList.contains("active")) load();
  }
  async function autoLists() {
    try {
      const s = await invoke("osint_status", undefined, 20000);
      const daily = (s.lists || []).filter((l) => !l.custom && l.id === "feodo");
      if (daily.some((l) => !l.updated || Date.now() / 1000 - l.updated > 86400)) updateLists(false);
    } catch (_) {}
  }

  async function runUpdate() {
    const b = $("#b-update");
    b.disabled = true;
    b.textContent = "Mise à jour…";
    showMsg($("#b-msg"), "Windows va vous demander l'autorisation administrateur. Le téléchargement et l'essai des règles peuvent prendre une à deux minutes.", false);
    try {
      const out = await invoke("update_rules", undefined, 0);
      showMsg($("#b-msg"), out.trim().split("\n").filter(Boolean).slice(-3).join(" · ") || "Bases à jour.", false);
    } catch (e) {
      showMsg($("#b-msg"), errText(e), true);
    }
    b.disabled = false;
    b.textContent = "Mettre à jour maintenant";
    load();
  }

  async function toggleCommunity(on) {
    showMsg($("#b-msg"), on ? "Activation : Windows va demander l'autorisation administrateur, puis la base sera téléchargée (2 Mo)." : "Retrait de la base : Windows va demander l'autorisation administrateur.", false);
    try {
      const out = await invoke("set_community_rules", { enabled: on }, 0);
      showMsg($("#b-msg"), out.trim().split("\n").filter(Boolean).slice(-2).join(" · ") || "C'est fait.", false);
    } catch (e) {
      showMsg($("#b-msg"), errText(e), true);
    }
    load();
  }

  $("#b-update").addEventListener("click", runUpdate);
  $("#b-open-rules").addEventListener("click", () => invoke("open_bases_folder", { which: "rules" }).catch((e) => showMsg($("#b-msg"), errText(e), true)));
  document.addEventListener("click", (ev) => {
    const b = ev.target.closest("[data-open-folder]");
    if (b) invoke("open_bases_folder", { which: b.dataset.openFolder }).catch((e) => showMsg($("#b-msg"), errText(e), true));
  });

  // ------------------------------------------- arrêts et redémarrages ----
  const SEV = { grave: ["Grave", "bad"], attention: ["À vérifier", "warn"], info: ["Normal", "ok"] };
  const ICON = {
    restart_requested: "↻", shutdown_requested: "⏻", unexpected_shutdown: "⚡", bluescreen: "■", boot: "▶", clean_shutdown: "⏻",
    update_installed: "⬇", update_failed: "⚠", service_crashed: "✖", app_crashed: "✖",
  };
  let sysCache = null;

  function renderSys() {
    const all = $("#sys-all").checked;
    const list = (sysCache || []).filter((e) => all || !["boot", "clean_shutdown", "update_installed"].includes(e.kind));
    const count = (k) => (sysCache || []).filter((e) => k(e)).length;
    const restarts = count((e) => e.kind === "restart_requested" || e.kind === "shutdown_requested");
    const wu = count((e) => (e.kind === "restart_requested" || e.kind === "shutdown_requested") && /Windows Update/.test(e.title));
    const unexpected = count((e) => e.kind === "unexpected_shutdown" && e.id === 41);
    const bsod = count((e) => e.kind === "bluescreen" && e.id === 1001);
    const crashes = count((e) => e.kind === "app_crashed" || e.kind === "service_crashed");
    const box = (v, label, tone) => `<div class="sys-k" data-tone="${tone}"><b>${v}</b><span>${label}</span></div>`;
    $("#sys-summary").innerHTML =
      box(restarts, `arrêts ou redémarrages demandés${wu ? `, dont ${wu} par Windows Update` : ""}`, "ok") +
      box(unexpected, "arrêts inattendus (courant, bouton, gel)", unexpected ? "warn" : "ok") +
      box(bsod, "écrans bleus", bsod ? "bad" : "ok") +
      box(crashes, "plantages de NGUBA", crashes ? "warn" : "ok");
    const serious = count((e) => e.severity === "grave" && Date.now() / 1000 - e.time < 7 * 86400);
    const badge = $("#jsys-badge");
    badge.hidden = !serious;
    badge.textContent = serious || "";
    $("#sys-list").innerHTML = list.length
      ? list.map((e) => {
        const [lab, tone] = SEV[e.severity] || SEV.info;
        const rows = (e.details || []).filter((d) => d[1]).map((d) => `<li><span class="muted">${esc(d[0])} :</span> ${esc(d[1])}</li>`).join("");
        return `<li class="sys-ev" data-sev="${e.severity}">
          <div class="when">${fmtDate(e.time)}</div>
          <div class="what">
            <span class="sys-ic">${ICON[e.kind] || "•"}</span>
            <span class="tag ${tone === "ok" ? "ok" : tone === "bad" ? "" : "warn"}">${lab}</span>
            <strong>${esc(e.title)}</strong>
            <div>${esc(e.explanation)}</div>
            ${rows ? `<ul class="reasons">${rows}</ul>` : ""}
            <div class="muted small-text">Événement ${e.id} · ${esc(e.provider)}</div>
          </div></li>`;
      }).join("")
      : `<li><div class="what muted">Rien à signaler sur cette période${all ? "" : " (cochez la case pour voir aussi les démarrages et arrêts normaux)"}.</div></li>`;
  }

  async function loadSys() {
    $("#sys-msg").hidden = true;
    try {
      sysCache = await invoke("system_events", { days: Number($("#sys-days").value) }, 30000);
      renderSys();
    } catch (e) {
      showMsg($("#sys-msg"), "Journal de Windows illisible : " + errText(e), true);
    }
  }
  window.loadSysEvents = loadSys;
  $("#sys-days").addEventListener("change", loadSys);
  $("#sys-all").addEventListener("change", renderSys);

  // Badge du menu et de l'onglet dès le lancement.
  setTimeout(() => { load(); loadSys(); }, 1500);
  setTimeout(autoLists, 20000);
  setInterval(autoLists, 3 * 3600 * 1000);
})();
