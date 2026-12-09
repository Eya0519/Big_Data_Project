// Logs en direct : WebSocket /ws/live (nouveaux événements + compteurs), reconnexion automatique, filtres, pause,
// tampon circulaire, alertes visuelles (notification du bureau, pastille dans l'onglet, son, clignotement de la barre).
// Tout texte venant des événements est inséré avec textContent.
(function () {
  const $ = (id) => document.getElementById(id);
  const MAX_ROWS = 200, POINTS = 60;
  const LEVEL = { eleve: ["Élevé", "bad"], moyen: ["Moyen", "warn"], faible: ["Faible", "ok"] };
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const baseTitle = document.title;
  let ws, retry = 0, paused = false, unseen = 0, pending = [], timer = null, chart;
  const rows = [];                                   // tampon circulaire des événements reçus (plus récent en premier)

  // ---------- connexion
  function setConn(text, cls) { const c = $("conn"); c.textContent = text; c.className = "pill " + cls; }
  function connect() {
    setConn(retry ? "Reconnexion…" : "Connexion…", "warn");
    ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws/live");
    ws.onopen = () => { retry = 0; };
    ws.onmessage = (e) => {
      let m; try { m = JSON.parse(e.data); } catch (_) { return; }
      if (m.type === "hello") { setConn("Connecté", "ok"); $("msg").hidden = true; }
      else if (m.type === "logs") receive(m.events);
      else if (m.type === "metrics") metrics(m);
      else if (m.type === "error") { $("msg").textContent = m.message; $("msg").hidden = false; }
    };
    ws.onclose = () => {
      setConn("Déconnecté", "bad");
      const wait = Math.min(15000, 1000 * Math.pow(2, retry++));
      clearTimeout(timer); timer = setTimeout(connect, wait);
    };
    ws.onerror = () => { try { ws.close(); } catch (_) {} };
  }

  // ---------- compteurs et graphique
  function metrics(m) {
    $("m-rate").textContent = Number(m.logs_per_sec).toFixed(1).replace(".", ",");
    $("m-err").textContent = m.errors_last_min; $("m-users").textContent = m.clients; $("m-active").textContent = m.active_requests;
    $("m-streamed").textContent = m.streamed + " reçu(s) depuis l'ouverture";
    if (!chart) return;
    const d = chart.data;
    d.labels.push(new Date().toLocaleTimeString("fr-FR")); d.datasets[0].data.push(m.logs_per_sec);
    if (d.labels.length > POINTS) { d.labels.shift(); d.datasets[0].data.shift(); }
    chart.update();
  }
  function initChart() {
    if (!window.Chart) return;
    chart = new Chart($("rate-chart"), { type: "line",
      data: { labels: [], datasets: [{ label: "Logs par seconde", data: [], borderColor: "#2563eb", backgroundColor: "rgba(37,99,235,.12)", fill: true, tension: .35, pointRadius: 0 }] },
      options: { maintainAspectRatio: false, animation: { duration: 400 }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } }, x: { ticks: { maxTicksLimit: 6 } } }, plugins: { legend: { display: false } } } });
  }

  // ---------- flux
  const passes = (ev) => {
    const lv = $("f-level").value, sv = $("f-service").value.trim().toLowerCase(), tx = $("f-text").value.trim().toLowerCase();
    if (lv && ev.niveau !== lv) return false;
    if (sv && !String(ev.service || "").toLowerCase().includes(sv)) return false;
    if (tx && !(String(ev.description || "") + " " + String(ev.ip_source || "") + " " + String(ev.utilisateur || "")).toLowerCase().includes(tx)) return false;
    return true;
  };
  const hour = (iso) => { const d = new Date(iso); return isNaN(d) ? "–" : d.toLocaleTimeString("fr-FR"); };
  function line(ev) {
    const tr = el("tr", undefined, "lvl-" + (LEVEL[ev.niveau] ? ev.niveau : "faible")), [label, cls] = LEVEL[ev.niveau] || [ev.niveau, "ok"], td = el("td");
    td.append(el("span", label, "pill " + cls));
    tr.append(el("td", hour(ev.timestamp)), td, el("td", ev.service || "–"), el("td", ev.ip_source || "–"), el("td", ev.description || "–", "small-cell"));
    return tr;
  }
  function receive(events) {
    const kept = events.filter(passes);
    if (!kept.length) return;
    if (paused) { pending = kept.concat(pending).slice(0, MAX_ROWS); $("buffered").textContent = pending.length + " événement(s) en attente"; return; }
    add(kept);
    alertVisual(kept);
  }
  function add(events) {
    const tb = $("rows"); if (!rows.length) tb.replaceChildren();
    events.forEach((ev) => { rows.unshift(1); tb.insertBefore(line(ev), tb.firstChild); });
    while (tb.children.length > MAX_ROWS) { tb.removeChild(tb.lastChild); rows.pop(); }
  }

  // ---------- alertes visuelles
  let ctx, last = 0;
  function beep() {
    try {
      ctx = ctx || new (window.AudioContext || window.webkitAudioContext)();
      const o = ctx.createOscillator(), g = ctx.createGain(); o.frequency.value = 880; g.gain.value = 0.05;
      o.connect(g); g.connect(ctx.destination); o.start(); o.stop(ctx.currentTime + 0.15);
    } catch (_) {}
  }
  function alertVisual(events) {
    const high = events.filter((e) => e.niveau === "eleve");
    if (!high.length) return;
    document.querySelector(".topbar, header, .main")?.classList.add("flash");
    setTimeout(() => document.querySelector(".topbar, header, .main")?.classList.remove("flash"), 900);
    if (document.hidden) { unseen += high.length; document.title = "(" + unseen + ") " + baseTitle; }
    const now = Date.now();
    if (now - last < 5000) return; last = now;                       // au plus une alerte sonore ou notification toutes les 5 s
    if ($("o-sound").checked) beep();
    if ($("o-notif").checked && "Notification" in window && Notification.permission === "granted") {
      new Notification("SecureLog : événement à gravité élevée", { body: String(high[0].description || "").slice(0, 120) });
    }
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) { unseen = 0; document.title = baseTitle; } });
  $("o-notif").addEventListener("change", (e) => {
    if (e.target.checked && "Notification" in window && Notification.permission === "default") Notification.requestPermission().then((p) => { if (p !== "granted") e.target.checked = false; });
    else if (e.target.checked && !("Notification" in window && Notification.permission === "granted")) e.target.checked = false;
  });

  // ---------- commandes
  $("pause").addEventListener("click", () => {
    paused = !paused; $("pause").textContent = paused ? "Reprendre" : "Pause";
    if (!paused && pending.length) { add(pending.slice().reverse()); pending = []; $("buffered").textContent = ""; }
  });
  $("clear").addEventListener("click", () => { rows.length = 0; pending = []; $("buffered").textContent = ""; $("rows").replaceChildren(); });
  setInterval(() => { if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: "ping" })); }, 20000);
  initChart(); connect();
})();
