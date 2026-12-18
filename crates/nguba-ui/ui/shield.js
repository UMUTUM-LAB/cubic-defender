// Vue « Bouclier IA » : attaques automatisées (ARTEX), agents d'IA,
// fichiers pièges, posture adaptative, rapport comportemental imprimable.
(() => {
  let data = null, busy = false, setLoaded = false;
  const LEVEL = {
    normal: ["normal", "Aucune attaque en cours : réglages habituels."],
    vigilance: ["vigilance", "Des signes d'attaque ont été vus : NGUBA arrête désormais aussi les lancements suspects de gravité haute."],
    alerte: ["alerte", "Attaque probable : réactions renforcées. Lisez les alertes ci-dessous."],
    siege: ["siège", "Attaque en cours : envisagez d'isoler l'ordinateur d'Internet (Intelligence > Riposte)."],
  };
  const RULE_LABEL = {
    agent_recon_burst: "Reconnaissance à vitesse de machine", agent_secret_sweep: "Balayage de secrets", agent_retry_loop: "Essais répétés",
    webshell_exec: "Porte dérobée Web", agent_staging: "Dépôt d'attaque automatisée", oob_exfil: "Service de collecte", tunnel_tool: "Tunnel caché",
    agentic_framework: "Cadre d'attaque par IA", ad_attack: "Vol d'identifiants", offensive_tool: "Outil d'attaque", ai_agent_hijack: "Agent d'IA détourné",
    learned_threat: "Programme déjà reconnu dangereux",
  };
  const KIND = { exe_path: "programme", exe_sha256: "empreinte", ip: "adresse IP", domain: "domaine" };
  const sevOf = (e) => e.severity || (e.event === "decoy_touched" ? "critique" : "moyenne");

  async function load() {
    if (busy) return;
    busy = true;
    try {
      data = await invoke("shield_overview", {}, 20000);
      render();
    } catch (e) {
      showMsg($("#sh-msg"), "Lecture impossible : " + errText(e), true);
    } finally {
      busy = false;
    }
  }
  window.loadShield = load;

  function eventHtml(e) {
    const when = `<span class="when">${fmtDate(e.time)}</span>`;
    const acts = (e.actions || []).length ? `<div class="actions">${e.actions.map(esc).join(" · ")}</div>` : "";
    if (e.event === "exploit_behavior") {
      const who = e.culprit ? baseName(e.culprit) : baseName(e.image);
      return `<li data-sev="${esc(e.severity)}">${when}<span class="tag">${esc(RULE_LABEL[e.rule] || e.rule)}</span> <strong>${esc(e.title)}</strong> <span class="muted small-text">${esc(e.mitre || "")}</span>
        <p>${esc(e.explanation)}</p><div class="mono">${esc(who)} · ${esc(baseName(e.parent_image) || "?")} → ${esc(baseName(e.image))}${e.cmdline ? " · " + esc(e.cmdline.slice(0, 200)) : ""}</div>${acts}</li>`;
    }
    if (e.event === "decoy_touched") {
      return `<li data-sev="${esc(e.severity)}">${when}<span class="tag">Piège déclenché</span> <strong>${esc(e.title)}</strong><p>${esc(e.explanation)}</p><div class="mono">${esc(e.image)} → ${esc(e.path)}</div>${acts}</li>`;
    }
    if (e.event === "logon_attack") {
      return `<li data-sev="${esc(e.severity)}">${when}<span class="tag">Connexions</span> <strong>${esc(e.title)}</strong><p>${esc(e.explanation)}</p>${(e.users || []).length ? `<div class="mono">comptes visés : ${esc(e.users.join(", "))}</div>` : ""}${acts}</li>`;
    }
    if (e.event === "posture_changed") {
      const up = ["normal", "vigilance", "alerte", "siege"].indexOf(e.to) > ["normal", "vigilance", "alerte", "siege"].indexOf(e.from);
      return `<li data-sev="${up ? "moyenne" : "info"}">${when}<span class="tag ${up ? "warn" : "ok"}">Posture</span> <strong>${esc((LEVEL[e.from] || [e.from])[0])} → ${esc((LEVEL[e.to] || [e.to])[0])}</strong> <span class="muted small-text">${esc(e.cause || "")}</span>
        ${(e.measures || []).length ? `<div class="actions">${e.measures.map(esc).join(" · ")}</div>` : ""}</li>`;
    }
    if (e.event === "learned") {
      return `<li data-sev="info">${when}<span class="tag info">Appris</span> <strong>${esc(KIND[e.kind] || e.kind)}</strong> <span class="mono">${esc(e.value)}</span> <span class="muted small-text">${esc(e.reason)}</span></li>`;
    }
    if (e.event === "decoys_ready") {
      return `<li data-sev="info">${when}<span class="tag info">Pièges</span> <strong>${plural((e.created || []).length, "fichier piège mis", "fichiers pièges mis")} en place</strong></li>`;
    }
    return "";
  }
  window.shieldEventHtml = eventHtml;

  function render() {
    if (!data) return;
    const now = data.now || Date.now() / 1000;
    const on = data.service === "running";
    const s = data.settings || {};
    showMsg($("#sh-msg"), on ? (s.exploit_guard === false ? "La garde anti-exploit est désactivée (Protection avancée > Réglages) : la détection des attaques automatisées en dépend." : "") : "La protection en temps réel est désactivée : le Bouclier IA ne fonctionne qu'avec elle. Activez-la depuis l'accueil.", false);
    // Posture.
    const p = data.posture || {};
    const lvl = p.level || "normal";
    $("#sh-posture").dataset.level = lvl;
    $("#sh-level").textContent = (LEVEL[lvl] || [lvl])[0];
    $("#sh-level-txt").textContent = s.adaptive === false ? "Posture adaptative désactivée dans les réglages." : (LEVEL[lvl] || ["", ""])[1];
    const lastCh = (data.events || []).find((e) => e.event === "posture_changed");
    $("#sh-measures").innerHTML = lastCh && lvl !== "normal" ? (lastCh.measures || []).map((m) => `<li>${esc(m)}</li>`).join("") : "";
    // Indicateurs.
    const month = (data.events || []).filter((e) => now - e.time < 30 * 86400);
    const agentEv = month.filter((e) => e.event === "exploit_behavior");
    countUp($("#ss-agent"), agentEv.length);
    const stopped = agentEv.filter((e) => (e.actions || []).some((a) => /arrêté/.test(a) && !/non arrêté/.test(a))).length;
    $("#ss-agent-sub").textContent = `${plural(stopped, "arrêtée", "arrêtées")} sur 30 jours`;
    setVerdict("#sv-agent", !on || s.agent_guard === false ? "warn" : agentEv.length ? "bad" : "ok", !on ? "Inactif" : s.agent_guard === false ? "Désactivé" : agentEv.length ? "Attaques vues" : "Actif");
    const hits = month.filter((e) => e.event === "decoy_touched");
    const decoys = data.decoys || [];
    countUp($("#ss-decoy"), decoys.length);
    $("#ss-decoy-sub").textContent = hits.length ? `${plural(hits.length, "piège déclenché", "pièges déclenchés")} (30 j)` : `${data.decoys_total || 0} sur l'ordinateur, jamais ouverts`;
    setVerdict("#sv-decoy", s.decoys === false ? "warn" : hits.length ? "bad" : decoys.length ? "ok" : "idle", s.decoys === false ? "Désactivés" : hits.length ? "Déclenché" : decoys.length ? "En place" : "En attente");
    const ai = data.ai || { servers: [], risks: [] };
    const apps = new Set([...(ai.servers || []).map((x) => x.app), ...(ai.risks || []).map((x) => x.app)]);
    const highRisk = (ai.risks || []).filter((r) => r.severity === "haute").length;
    const medRisk = (ai.risks || []).filter((r) => r.severity === "moyenne").length;
    countUp($("#ss-ai"), apps.size);
    $("#ss-ai-sub").textContent = `${plural((ai.servers || []).length, "outil MCP", "outils MCP")} · ${plural(highRisk + medRisk, "réglage risqué", "réglages risqués")}`;
    setVerdict("#sv-ai", highRisk ? "bad" : medRisk ? "warn" : apps.size ? "ok" : "idle", highRisk ? "À corriger" : medRisk ? "À vérifier" : apps.size ? "Sains" : "Aucun");
    const logons = month.filter((e) => e.event === "logon_attack");
    const blocked = Object.keys(data.blocked || {}).length;
    countUp($("#ss-logon"), logons.reduce((a, e) => a + (e.failures || 0), 0));
    $("#ss-logon-sub").textContent = `${plural(logons.length, "attaque", "attaques")} · ${plural(blocked, "adresse bloquée", "adresses bloquées")}`;
    setVerdict("#sv-logon", s.logon_watch === false ? "warn" : logons.some((e) => e.severity === "critique") ? "bad" : logons.length ? "warn" : "ok", s.logon_watch === false ? "Désactivé" : logons.length ? "Attaques vues" : "Rien");
    // Alertes.
    const list = (data.events || []).filter((e) => e.event !== "decoys_ready" || now - e.time < 7 * 86400);
    $("#sh-list").innerHTML = list.map(eventHtml).join("");
    $("#sh-empty").hidden = list.length > 0;
    const alerts = month.filter((e) => ["exploit_behavior", "decoy_touched", "logon_attack"].includes(e.event)).length;
    $("#st-alerts").textContent = alerts ? String(alerts) : "";
    const badge = $("#nav-shield");
    const fresh = (data.events || []).filter((e) => ["decoy_touched", "logon_attack", "exploit_behavior"].includes(e.event) && now - e.time < 86400).length;
    badge.hidden = !fresh;
    badge.textContent = fresh;
    // Agents d'IA.
    $("#sh-risks").innerHTML = (ai.risks || []).length
      ? ai.risks.map((r) => `<li data-sev="${esc(r.severity)}"><strong>${esc(r.app)}</strong>${r.server ? ` · ${esc(r.server)}` : ""} : ${esc(r.text)}<div class="mono muted">${esc(r.file)}</div></li>`).join("")
      : '<li class="muted">Aucun réglage risqué trouvé.</li>';
    $("#sh-servers tbody").innerHTML = (ai.servers || []).map((x) => `<tr><td>${esc(x.app)}</td><td><strong>${esc(x.name)}</strong></td><td class="mono">${esc(x.url || [x.command, ...(x.args || [])].join(" "))}</td><td class="mono">${esc((x.env_keys || []).join(", "))}</td></tr>`).join("") || '<tr><td colspan="4" class="muted">Aucun outil MCP configuré.</td></tr>';
    $("#sh-changes").innerHTML = (data.ai_changes || []).map((c) => `<li><span class="muted small-text">${fmtDate(c.time)}</span> <strong>${esc(c.title)}</strong>${c.detail ? `<div class="small-text">${esc(c.detail)}</div>` : ""}</li>`).join("") || '<li class="muted">Aucun changement depuis la première vérification.</li>';
    // Apprentissage.
    const learned = (p.learned || []).slice().sort((a, b) => b.last - a.last);
    $("#sh-learned tbody").innerHTML = learned.map((l) => `<tr><td>${esc(KIND[l.kind] || l.kind)}</td><td class="mono">${esc(l.value)}</td><td>${esc(l.reason)}</td><td>${l.hits}</td><td>${fmtDate(l.last)}</td><td><button class="btn small" data-forget-kind="${esc(l.kind)}" data-forget-value="${esc(l.value)}">Oublier</button></td></tr>`).join("") || '<tr><td colspan="6" class="muted">Rien d\'appris pour l\'instant : aucune attaque arrêtée.</td></tr>';
    $("#sh-history").innerHTML = (p.history || []).slice().reverse().slice(0, 40).map((c) => `<li><span class="muted small-text">${fmtDate(c.time)}</span> ${esc((LEVEL[c.from] || [c.from])[0])} → <strong>${esc((LEVEL[c.to] || [c.to])[0])}</strong> <span class="muted small-text">${esc(c.cause)}</span></li>`).join("") || '<li class="muted">Toujours au niveau normal.</li>';
    $("#sh-decoys").innerHTML = decoys.map((d) => `<li><span class="mono">${esc(d.path)}</span> <span class="muted small-text">${esc(d.kind)} · placé le ${fmtDate(d.created)}</span></li>`).join("") || '<li class="muted">Aucun fichier piège dans votre profil (protection désactivée ou service arrêté).</li>';
    if (!setLoaded) {
      $("#sh-set-agent").checked = s.agent_guard !== false;
      $("#sh-set-decoys").checked = s.decoys !== false;
      $("#sh-set-logon").checked = s.logon_watch !== false;
      $("#sh-set-adaptive").checked = s.adaptive !== false;
      $("#sh-set-block").checked = s.auto_block_attackers !== false;
      setLoaded = true;
    }
  }

  document.addEventListener("click", async (ev) => {
    const b = ev.target.closest("[data-forget-kind]");
    if (!b) return;
    b.disabled = true;
    try {
      await invoke("shield_forget", { kind: b.dataset.forgetKind, value: b.dataset.forgetValue }, 0);
      showMsg($("#sh-msg"), "Indicateur oublié (appliqué par la protection dans la minute).", false);
      setTimeout(load, 1500);
    } catch (e) {
      showMsg($("#sh-msg"), errText(e), true);
      b.disabled = false;
    }
  });

  $("#btn-sh-save").addEventListener("click", async () => {
    const b = $("#btn-sh-save");
    b.disabled = true;
    try {
      await invoke("shield_save", {
        agentGuard: $("#sh-set-agent").checked,
        decoys: $("#sh-set-decoys").checked,
        logonWatch: $("#sh-set-logon").checked,
        autoBlock: $("#sh-set-block").checked,
        adaptive: $("#sh-set-adaptive").checked,
      }, 0);
      showMsg($("#sh-set-msg"), "Enregistré. Appliqué au prochain démarrage de la protection.", false);
      setLoaded = false;
      load();
    } catch (e) {
      showMsg($("#sh-set-msg"), errText(e), true);
    } finally {
      b.disabled = false;
    }
  });

  function verdictHtml(a, path) {
    const label = { dangereux: "Dangereux pour un agent d'IA", suspect: "Suspect", sain: "Rien de suspect" }[a.level] || a.level;
    return `<div class="sh-verdict" data-l="${esc(a.level)}"><strong>${esc(label)} · ${a.score}/100</strong>${path ? ` <span class="mono">${esc(path)}</span>` : ""}
      ${(a.reasons || []).length ? `<ul>${a.reasons.map((r) => `<li>${esc(r.text)}</li>`).join("")}</ul>` : ""}
      ${a.hidden_text ? `<div class="small-text"><strong>Texte invisible décodé :</strong></div><div class="mono">${esc(a.hidden_text)}</div>` : ""}
      ${(a.excerpts || []).length ? `<div class="small-text"><strong>Extraits :</strong></div>${a.excerpts.map((x) => `<div class="mono">« ${esc(x)} »</div>`).join("")}` : ""}</div>`;
  }
  async function checkPath(dir) {
    const f = await T.dialog.open({ directory: dir, multiple: false, title: dir ? "Dossier à vérifier (projet, documents…)" : "Fichier à vérifier" });
    if (!f) return;
    const out = $("#sh-check-out");
    out.innerHTML = '<p class="muted"><span class="spinner sm"></span> Vérification…</p>';
    try {
      const r = await invoke("ai_check_path", { path: f }, 0);
      if (r.dir) {
        out.innerHTML = `<p class="small-text">${plural(r.checked, "fichier vérifié", "fichiers vérifiés")} · ${plural(r.results.length, "fichier suspect", "fichiers suspects")}.</p>` + (r.results.map((x) => verdictHtml(x.analysis, x.path)).join("") || verdictHtml({ level: "sain", score: 0, reasons: [] }, f));
      } else {
        out.innerHTML = r.results.map((x) => verdictHtml(x.analysis, x.path)).join("");
      }
    } catch (e) {
      out.innerHTML = `<p class="msg error">${esc(errText(e))}</p>`;
    }
  }
  $("#btn-sh-file").addEventListener("click", () => checkPath(false));
  $("#btn-sh-dir").addEventListener("click", () => checkPath(true));
  $("#btn-sh-text").addEventListener("click", async () => {
    const t = $("#sh-text").value;
    if (!t.trim()) return;
    try {
      $("#sh-check-out").innerHTML = verdictHtml(await invoke("ai_check_text", { text: t }, 20000));
    } catch (e) {
      $("#sh-check-out").innerHTML = `<p class="msg error">${esc(errText(e))}</p>`;
    }
  });

  $("#btn-sh-report").addEventListener("click", async () => {
    const b = $("#btn-sh-report");
    b.disabled = true;
    const old = b.innerHTML;
    b.innerHTML = '<span class="spinner sm"></span> Rapport…';
    try {
      const path = await invoke("behavior_report", { days: +$("#sh-days").value }, 0);
      showMsg($("#sh-report-msg"), "Rapport ouvert dans votre navigateur : " + path, false);
    } catch (e) {
      showMsg($("#sh-report-msg"), errText(e), true);
    } finally {
      b.disabled = false;
      b.innerHTML = old;
    }
  });

  T.event.listen("ai-agents-changed", () => { if ($("#view-shield").classList.contains("active")) load(); });
  setInterval(() => { if ($("#view-shield").classList.contains("active")) load(); }, 10000);
  setTimeout(load, 4000);
})();
