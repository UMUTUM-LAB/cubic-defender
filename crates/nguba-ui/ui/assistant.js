// Assistant vocal « façon Jarvis » : conversation, micro, voix, réglages.
// La compréhension et les réponses sont calculées par le Rust (nguba-voice) ;
// ici on affiche, on parle et on exécute les actions par les mêmes chemins
// que les boutons de l'interface.
(() => {
  let ov = null;          // état renvoyé par assistant_overview
  let voices = [];
  let voiceScan = false;  // une analyse lancée à la voix sera annoncée à la fin
  let floatTimer = null;
  const tz = () => -new Date().getTimezoneOffset();
  const settings = () => (ov && ov.settings) || { enabled: false, wake_word: true, model: "small", speak: true, voice: "", rate: 1, mic: "", paused: false };
  const activeView = () => (document.querySelector(".view.active") || {}).id;

  /* ---------- état visuel ---------- */
  function setState(state, label) {
    const core = $("#va-core");
    if (core) core.dataset.state = state;
    if (label) $("#va-state").textContent = label;
    const dot = $("#nav-va");
    if (dot) { dot.hidden = !(ov && ov.listening); dot.dataset.state = state; }
  }
  function idleLabel() {
    const s = settings();
    if (!s.enabled) return ["off", "Désactivé", "Activez l'assistant dans les Réglages pour lui parler, ou écrivez-lui ci-dessous."];
    if (!ov.mic_supported) return ["idle", "Prêt (écrit)", "Le micro n'est disponible que sous Windows. Écrivez vos questions ci-dessous."];
    const m = (ov.models || []).find((x) => x.info.id === s.model);
    if (m && !m.present) return ["off", "Modèle à télécharger", "Téléchargez le modèle de transcription dans les Réglages pour parler à NGUBA."];
    if (ov.starting) return ["busy", "Démarrage…", "Chargement du modèle de transcription."];
    if (s.paused) return ["off", "En pause", "Cliquez sur le micro pour que je vous écoute à nouveau."];
    if (ov.error) return ["off", "Micro indisponible", ov.error];
    if (!ov.listening) return ["off", "Micro fermé", "Cliquez sur le micro pour réessayer."];
    return ["idle", "À l'écoute", s.wake_word ? "Dites « Nguba » puis votre question, ou cliquez sur le micro." : "Cliquez sur le micro puis parlez."];
  }
  function renderIdle() {
    if (!ov) return;
    const [st, label, hint] = idleLabel();
    setState(st, label);
    $("#va-hint").textContent = hint;
    $("#va-off").hidden = settings().enabled;
  }

  /* ---------- conversation ---------- */
  const CALLER = { owner: "Vous · voix reconnue", guest: "Voix inconnue", unsure: "Voix non vérifiée", unverified: "Vous", local: "Vous" };
  function addMsg(who, text, extra, caller) {
    const log = $("#va-log");
    const d = document.createElement("div");
    d.className = "va-msg " + who + (extra ? " " + extra : "") + (caller ? " c-" + caller : "");
    d.innerHTML = `<b>${who === "me" ? esc(CALLER[caller] || "Vous") : "NGUBA"}</b><p>${esc(text)}</p>`;
    log.appendChild(d);
    while (log.children.length > 80) log.removeChild(log.firstChild);
    log.scrollTop = log.scrollHeight;
  }

  function showFloat(heard, say) {
    if (activeView() === "view-assistant" || !say) return;
    $("#va-float-heard").textContent = heard ? "« " + heard + " »" : "";
    $("#va-float-say").textContent = say.length > 260 ? say.slice(0, 257) + "…" : say;
    $("#va-float").hidden = false;
    clearTimeout(floatTimer);
    floatTimer = setTimeout(() => { $("#va-float").hidden = true; }, Math.min(30000, 5000 + say.length * 60));
  }

  /* ---------- voix ---------- */
  function loadVoices() {
    if (!window.speechSynthesis) return;
    voices = speechSynthesis.getVoices().filter((v) => v.lang && v.lang.toLowerCase().startsWith("fr") && v.localService !== false);
    const sel = $("#va-voice");
    if (!sel) return;
    const cur = settings().voice;
    sel.innerHTML = voices.length
      ? voices.map((v) => `<option value="${esc(v.name)}"${v.name === cur ? " selected" : ""}>${esc(v.name.replace(/^Microsoft /, "").replace(/ - .*$/, ""))}</option>`).join("")
      : `<option value="">Aucune voix française installée</option>`;
    $("#va-voice-note").textContent = voices.length
      ? "Voix de Windows, sur l'ordinateur (aucune voix en ligne n'est utilisée)."
      : "Ajoutez une voix française : Paramètres Windows > Heure et langue > Voix.";
  }
  if (window.speechSynthesis) {
    loadVoices();
    speechSynthesis.onvoiceschanged = loadVoices;
  }
  function speak(text, force) {
    const s = settings();
    if (!text || !window.speechSynthesis || (!s.speak && !force)) return;
    speechSynthesis.cancel();
    const u = new SpeechSynthesisUtterance(text);
    u.lang = "fr-FR";
    u.rate = s.rate || 1;
    const v = voices.find((x) => x.name === s.voice) || voices[0];
    if (v) u.voice = v;
    // Pendant que NGUBA parle, le micro ignore ce qu'il entend (sa propre voix).
    u.onstart = () => { setState("speak", "Je parle…"); invoke("assistant_speaking", { on: true }, 3000).catch(() => {}); };
    const done = () => { invoke("assistant_speaking", { on: false }, 3000).catch(() => {}); renderIdle(); };
    u.onend = done;
    u.onerror = done;
    speechSynthesis.speak(u);
  }

  /* ---------- actions ---------- */
  async function run(action) {
    if (!action) return;
    switch (action.do) {
      case "navigate": show(action.view); break;
      case "quick_scan": voiceScan = true; show("scan"); startProfile("quick"); break;
      case "full_scan": voiceScan = true; show("scan"); startProfile("full"); break;
      case "update_rules": $("#btn-update").click(); break;
      case "enable_protection": if (serviceState !== "running") $("#btn-protect").click(); break;
      case "report": show("shield"); break;
      case "silence": if (window.speechSynthesis) speechSynthesis.cancel(); renderIdle(); break;
      case "stop_listening": setTimeout(refresh, 800); break;
      case "weaken": await weaken(action.kind); break;
      case "respond":
        try {
          await invoke("intel_apply", { action: action.action }, 120000);
          const t = action.action.action === "isolate_internet"
            ? "C'est fait : l'ordinateur n'a plus accès à Internet. Le réseau local reste disponible. Rétablissez Internet depuis l'écran Intelligence."
            : "C'est fait : ce programme ne peut plus utiliser Internet. Vous pouvez le débloquer depuis l'écran Intelligence.";
          addMsg("bot", t); speak(t); showFloat("", t);
        } catch (e) {
          const t = "L'action n'a pas pu être faite : " + errText(e);
          addMsg("bot", t, "err"); speak(t); showFloat("", t);
        }
        break;
    }
  }
  // Actions qui affaiblissent la protection : demandées par le propriétaire et
  // confirmées ; chacune passe par la fenêtre d'autorisation administrateur de Windows.
  async function weaken(kind) {
    const tell = (t, bad) => { addMsg("bot", t, bad ? "err" : ""); speak(t); showFloat("", t); };
    try {
      if (kind === "disable_protection") {
        await invoke("set_protection", { enabled: false }, 0);
        tell("La protection en temps réel est désactivée. Dites « active la protection » pour la relancer.");
        refreshStatus();
      } else if (kind === "restore_internet") {
        await invoke("intel_apply", { action: { action: "release" } }, 120000);
        tell("Internet est rétabli.");
      } else if (kind === "restore") {
        const q = await invoke("list_quarantine", {}, 10000);
        if (!q.length) return tell("La quarantaine est vide : il n'y a rien à restaurer.");
        await invoke("quarantine_action", { id: q[0].id, action: "restore" }, 0);
        tell(`Le fichier ${baseName(q[0].original_path)} est sorti de la quarantaine et remis à sa place.`);
      } else if (kind === "unblock") {
        const a = await invoke("intel_active", {}, 15000);
        const progs = (a && a.blocked_programs) || [];
        if (progs.length === 1) {
          await invoke("intel_apply", { action: { action: "unblock_program", exe: progs[0] } }, 120000);
          tell(`Le programme ${baseName(progs[0])} peut de nouveau utiliser Internet.`);
        } else {
          show("intel");
          tell(progs.length ? `${progs.length} programmes sont bloqués : choisissez celui à débloquer dans l'écran Intelligence.` : "Aucun programme n'est bloqué par NGUBA.");
        }
      }
    } catch (e) {
      tell("Ce n'est pas fait : " + errText(e) + " (l'autorisation de Windows a peut-être été refusée).", true);
    }
  }

  window.onScanResult = (r, error) => {
    if (!voiceScan) return;
    voiceScan = false;
    let t;
    if (error) t = "L'analyse a échoué : " + error;
    else {
      const n = r.threats.length;
      t = `Analyse terminée : ${r.scanned.toLocaleString("fr-FR")} fichiers vérifiés en ${Math.round(r.seconds)} secondes. ` +
        (n === 0 ? "Aucune menace trouvée." : `${n} menace${n > 1 ? "s" : ""} trouvée${n > 1 ? "s" : ""} : ${r.threats.slice(0, 3).map((x) => baseName(x.path)).join(", ")}. Dites « explique la dernière alerte » pour le détail.`);
    }
    addMsg("bot", t); speak(t); showFloat("", t);
  };

  function onReply(r, fromMic) {
    if (!r || r.ignored) return;
    if (r.heard) addMsg("me", r.heard, fromMic ? "voice" : "", r.caller);
    if (r.say) addMsg("bot", r.say, r.intent && r.intent.intent === "weaken" ? "warn" : "");
    if (fromMic) showFloat(r.heard, r.say);
    const bar = $("#va-confirm");
    bar.hidden = !r.confirm;
    if (r.confirm) $("#va-confirm-txt").textContent = r.confirm;
    if (r.say) speak(r.say); else renderIdle();
    if (r.listening) setState("listen", "Je vous écoute…");
    run(r.action);
  }

  async function ask(text) {
    text = String(text || "").trim();
    if (!text) return;
    try {
      onReply(await invoke("assistant_ask", { text, spoken: false, tz: tz() }, 20000), false);
    } catch (e) {
      addMsg("bot", "Je n'ai pas pu répondre : " + errText(e), "err");
    }
  }

  /* ---------- événements du micro ---------- */
  T.event.listen("assistant-reply", (ev) => onReply(ev.payload, true));
  T.event.listen("assistant-busy", (ev) => { if (ev.payload) setState("think", "Je réfléchis…"); else renderIdle(); });
  T.event.listen("assistant-level", (ev) => {
    const orb = $("#va-orb");
    if (orb) orb.style.setProperty("--lvl", Math.min(1, ev.payload * 1.6).toFixed(2));
  });
  T.event.listen("assistant-error", (ev) => showMsg($("#va-msg"), String(ev.payload), true));
  T.event.listen("assistant-state", () => refresh());
  T.event.listen("assistant-download", (ev) => {
    const p = ev.payload;
    const bar = $("#va-dl-bar");
    bar.hidden = p.got >= p.total;
    bar.firstElementChild.style.width = Math.round((p.got / p.total) * 100) + "%";
    const st = $(`#va-models [data-id="${p.id}"] .va-m-state`);
    if (st) st.textContent = `Téléchargement… ${Math.round(p.got / 1048576)} / ${Math.round(p.total / 1048576)} Mo`;
  });

  /* ---------- vue ---------- */
  async function refresh() {
    try {
      ov = await invoke("assistant_overview", { tz: tz() }, 8000);
    } catch (e) {
      return;
    }
    renderIdle();
    if (activeView() === "view-settings") renderSettings();
  }
  window.loadAssistant = refresh;

  $("#va-form").addEventListener("submit", (e) => { e.preventDefault(); const t = $("#va-text").value; $("#va-text").value = ""; ask(t); });
  $("#va-chips").addEventListener("click", (e) => { const b = e.target.closest(".chip"); if (b) ask(b.textContent); });
  $("#va-yes").addEventListener("click", async () => { $("#va-confirm").hidden = true; try { onReply(await invoke("assistant_resolve", { confirm: true }, 10000), false); } catch (e) { addMsg("bot", errText(e), "err"); } });
  $("#va-no").addEventListener("click", async () => { $("#va-confirm").hidden = true; try { onReply(await invoke("assistant_resolve", { confirm: false }, 10000), false); } catch (e) { addMsg("bot", errText(e), "err"); } });
  $("#va-go-settings").addEventListener("click", () => { show("settings"); setTimeout(() => $("#va-set").scrollIntoView({ behavior: "smooth", block: "center" }), 150); });
  $("#va-float").addEventListener("click", () => { $("#va-float").hidden = true; show("assistant"); });
  $("#va-mic").addEventListener("click", async () => {
    if (!settings().enabled) { $("#va-go-settings").click(); return; }
    if (window.speechSynthesis) speechSynthesis.cancel();
    try {
      ov = await invoke("assistant_wake", {}, 8000);
      if (ov.listening) { setState("listen", "Je vous écoute…"); $("#va-hint").textContent = "Parlez maintenant, sans dire « Nguba »."; setTimeout(renderIdle, 8000); }
      else renderIdle();
    } catch (e) { showMsg($("#va-msg"), errText(e), true); }
  });

  /* ---------- réglages ---------- */
  function renderSettings() {
    if (!ov) return;
    const s = settings();
    document.querySelectorAll("[data-va]").forEach((c) => { c.checked = !!s[c.dataset.va]; });
    $("#va-rate").value = s.rate || 1;
    const mics = $("#va-mic-sel");
    mics.innerHTML = `<option value="">Micro par défaut</option>` + (ov.microphones || []).map((m) => `<option${m === s.mic ? " selected" : ""}>${esc(m)}</option>`).join("");
    $("#va-models").innerHTML = (ov.models || []).map((m) => {
      const sel = m.info.id === s.model;
      return `<label class="va-model${sel ? " sel" : ""}" data-id="${esc(m.info.id)}"><input type="radio" name="va-model" value="${esc(m.info.id)}"${sel ? " checked" : ""}>
        <span><strong>${esc(m.info.label)}${m.info.id === "small" ? " · recommandé" : ""}</strong><small>${esc(m.info.detail)}</small>
        <em class="va-m-state">${m.present ? "✓ Installé" : "Non téléchargé"}</em></span>
        ${m.present ? "" : `<button class="btn small${sel ? " primary" : ""}" data-dl="${esc(m.info.id)}">Télécharger</button>`}</label>`;
    }).join("");
    loadVoices();
    renderOwner();
    const v = $("#va-verdict");
    const st = $("#va-set-state");
    if (!s.enabled) { v.dataset.v = "idle"; v.textContent = "Désactivé"; st.textContent = "L'assistant est désactivé : le micro n'est jamais ouvert."; }
    else if (ov.listening) { v.dataset.v = "ok"; v.textContent = s.paused ? "En pause" : "À l'écoute"; st.textContent = s.wake_word ? "Le micro est ouvert : dites « Nguba » puis votre question." : "Cliquez sur le micro de la vue Assistant vocal puis parlez."; }
    else { v.dataset.v = "warn"; v.textContent = ov.starting ? "Démarrage…" : "Micro fermé"; st.textContent = ov.error || (ov.mic_supported ? "Téléchargez le modèle de transcription pour utiliser le micro." : "Le micro n'est disponible que sous Windows."); }
  }
  window.loadVoiceSettings = async () => { await refresh(); renderSettings(); };

  /* ---------- voix du propriétaire ---------- */
  let enrollCount = 0;
  function renderOwner() {
    const o = ov.owner;
    const vm = ov.voice_model || { present: false };
    $("#va-owner-txt").textContent = o
      ? `Voix enregistrée : ${o.name || "propriétaire"} (${o.phrases} phrases, le ${fmtDate(o.created)}). Vous seul pouvez tout demander ; ce qui affaiblit la protection passe toujours par l'autorisation administrateur de Windows. Les autres voix n'obtiennent que des réponses simples.`
      : "Enregistrez votre voix : vous seul pourrez tout demander à l'assistant ; les actions qui affaiblissent la protection passeront toujours par l'autorisation administrateur de Windows. Les autres voix n'obtiendront que des réponses simples.";
    $("#va-spk-dl").hidden = !!vm.present;
    $("#va-enroll").hidden = !vm.present || ov.enrolling != null;
    $("#va-enroll").textContent = o ? "Réenregistrer ma voix" : "Enregistrer ma voix";
    $("#va-enroll-box").hidden = ov.enrolling == null;
    if (ov.enrolling != null) renderEnroll(ov.enrolling);
  }
  function renderEnroll(n) {
    enrollCount = n;
    const ph = ov.phrases || [];
    const done = n >= ph.length;
    $("#va-phrase").textContent = done ? "Merci ! Votre voix est prête à être enregistrée." : `« ${ph[n]} »`;
    $("#va-steps").innerHTML = ph.map((_, i) => `<i class="${i < n ? "ok" : i === n ? "cur" : ""}"></i>`).join("");
    $("#va-enroll-end").hidden = n < 4;
    $("#va-enroll-save").textContent = done ? "Enregistrer (autorisation Windows)" : `Terminer avec ${n} phrases (autorisation Windows)`;
  }
  T.event.listen("assistant-enroll", (ev) => {
    const p = ev.payload;
    $("#va-enroll-heard").textContent = p.ok ? `✓ Entendu : « ${p.heard} »` : `Trop court ou pas clair (« ${p.heard} ») : relisez la phrase.`;
    renderEnroll(p.count);
  });
  $("#va-spk-dl").addEventListener("click", async () => {
    const b = $("#va-spk-dl");
    b.disabled = true; b.textContent = "Téléchargement…";
    $("#va-dl-bar").hidden = false;
    try { ov = await invoke("assistant_download", { id: ov.voice_model.info.id }, 0); } catch (e) { showMsg($("#set-msg"), errText(e), true); }
    $("#va-dl-bar").hidden = true; b.disabled = false; b.textContent = "Télécharger l'empreinte vocale (27 Mo)";
    setTimeout(refresh, 3000);
    renderSettings();
  });
  $("#va-enroll").addEventListener("click", async () => {
    try {
      ov = await invoke("assistant_enroll_start", {}, 8000);
      $("#va-enroll-heard").innerHTML = "&nbsp;";
      renderSettings();
    } catch (e) { showMsg($("#set-msg"), errText(e), true); }
  });
  $("#va-enroll-cancel").addEventListener("click", async () => { ov = await invoke("assistant_enroll_cancel", {}, 8000); renderSettings(); });
  $("#va-enroll-save").addEventListener("click", async () => {
    const b = $("#va-enroll-save");
    b.disabled = true;
    try {
      ov = await invoke("assistant_enroll_finish", { name: $("#va-owner-name").value || "" }, 0);
      showMsg($("#set-msg"), "Votre voix est enregistrée : l'assistant vous reconnaît désormais comme propriétaire.", false);
    } catch (e) { showMsg($("#set-msg"), errText(e), true); ov = await invoke("assistant_overview", { tz: tz() }, 8000); }
    b.disabled = false;
    renderSettings();
  });

  async function saveVoice(patch) {
    const s = { ...settings(), ...patch };
    try {
      ov = await invoke("assistant_save", { settings: s }, 15000);
      renderSettings();
      renderIdle();
    } catch (e) { showMsg($("#set-msg"), errText(e), true); }
  }
  document.querySelectorAll("[data-va]").forEach((c) => c.addEventListener("change", () => saveVoice({ [c.dataset.va]: c.checked, ...(c.dataset.va === "enabled" && c.checked ? { paused: false } : {}) })));
  $("#va-voice").addEventListener("change", (e) => saveVoice({ voice: e.target.value }));
  $("#va-rate").addEventListener("change", (e) => saveVoice({ rate: parseFloat(e.target.value) }));
  $("#va-mic-sel").addEventListener("change", (e) => saveVoice({ mic: e.target.value }));
  $("#va-test-voice").addEventListener("click", () => speak("Bonjour, je suis NGUBA. Votre ordinateur est sous bonne garde.", true));
  $("#va-models").addEventListener("change", (e) => { if (e.target.name === "va-model") saveVoice({ model: e.target.value }); });
  $("#va-models").addEventListener("click", async (e) => {
    const b = e.target.closest("[data-dl]");
    if (!b) return;
    e.preventDefault();
    b.disabled = true;
    b.textContent = "Téléchargement…";
    $("#va-dl-bar").hidden = false;
    try {
      ov = await invoke("assistant_download", { id: b.dataset.dl }, 0);
      if (settings().model !== b.dataset.dl) await saveVoice({ model: b.dataset.dl });
    } catch (err) {
      showMsg($("#set-msg"), errText(err), true);
    }
    $("#va-dl-bar").hidden = true;
    renderSettings();
    renderIdle();
  });

  refresh();
})();
