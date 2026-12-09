// Tableau de bord : charge /api/v1/stats et /api/v1/logs puis remplit la page.
// Tout le texte venant des logs est inséré avec textContent (jamais innerHTML) : pas d'injection possible.
(function () {
  const $ = (id) => document.getElementById(id);
  const LEVELS = { critique: ["Critique", "bad"], elevee: ["Élevée", "bad"], moyenne: ["Moyenne", "warn"], faible: ["Faible", "ok"] };
  const fmt = (n) => Number(n).toLocaleString("fr-FR");

  function fail(msg) { const e = $("error"); e.textContent = msg; e.hidden = false; }
  async function getJSON(url) {
    const r = await fetch(url, { headers: { Accept: "application/json" }, credentials: "same-origin" });
    if (r.status === 401) { location.href = "/login?next=/dashboard"; throw new Error("401"); }
    if (!r.ok) throw new Error(url + " : " + r.status);
    return r.json();
  }
  function el(tag, text, cls) { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; }
  function date(ts) { const d = new Date(ts); return isNaN(d) ? String(ts || "") : d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" }); }

  function cards(s) {
    $("k-events").textContent = fmt(s.totals.events);
    $("k-events-sub").textContent = fmt(s.totals.today) + " aujourd'hui";
    $("k-files").textContent = fmt(s.files.total);
    $("k-files-sub").textContent = fmt(s.files.by_status.indexed || 0) + " indexés";
    $("k-fail").textContent = fmt(s.totals.failed_auth);
    $("k-rate").textContent = s.auth_success_rate === null || s.auth_success_rate === undefined ? "–" : String(s.auth_success_rate).replace(".", ",") + " %";
  }

  function alertCards(a) {
    $("k-high").textContent = fmt(a.total);
    $("k-high-sub").textContent = fmt(a.open_critical) + " critique(s) non résolue(s)";
  }

  let events_chart = null;
  function chart(days) {                       // graphique Chart.js : événements par jour (14 derniers jours)
    const data = days.slice(-14), canvas = $("chart");
    $("chart-empty").hidden = data.length > 0; canvas.hidden = data.length === 0;
    if (!data.length || typeof Chart === "undefined") return;
    if (events_chart) events_chart.destroy();
    events_chart = new Chart(canvas, {
      type: "line",
      data: { labels: data.map((d) => d.date.slice(5)),
              datasets: [{ label: "Événements", data: data.map((d) => d.count), borderColor: "#3b82f6",
                           backgroundColor: "rgba(59,130,246,.15)", fill: true, tension: .3, pointRadius: 3 }] },
      options: { maintainAspectRatio: false, plugins: { legend: { display: false },
                   tooltip: { callbacks: { title: (items) => data[items[0].dataIndex].date,
                                           label: (item) => fmt(item.parsed.y) + " événements" } } },
                 scales: { y: { beginAtZero: true, ticks: { callback: (v) => fmt(v) } } } }
    });
  }

  function alerts(items) {
    const ul = $("alerts"); ul.replaceChildren();
    if (!items.length) { ul.append(el("li", "Aucune alerte. Lancez une analyse depuis la page Alertes.", "muted")); return; }
    items.forEach((a) => {
      const li = el("li"); li.append(el("span", a.rule_label + " – " + a.ip));
      const [label, cls] = LEVELS[a.severity] || [a.severity, "ok"]; li.append(el("span", label, "pill " + cls));
      ul.append(li);
    });
  }

  function events(items) {
    const tb = $("events"); tb.replaceChildren();
    if (!items.length) { const tr = el("tr"); const td = el("td", "Aucun événement. Importez un fichier pour commencer.", "muted"); td.colSpan = 5; tr.append(td); tb.append(tr); return; }
    items.forEach((e) => {
      const tr = el("tr"), suspect = e.resultat === "echec" || e.niveau === "eleve";
      [date(e.timestamp), e.type_evenement, e.ip_source, e.utilisateur].forEach((v) => tr.append(el("td", v || "–")));
      const td = el("td"); td.append(el("span", suspect ? "Suspect" : "Normal", "pill " + (suspect ? "bad" : "ok"))); tr.append(td);
      tb.append(tr);
    });
  }

  Promise.allSettled([
    getJSON("/api/v1/stats").then((s) => { cards(s); chart(s.events_per_day); }),
    getJSON("/api/v1/alerts/summary").then(alertCards),
    getJSON("/api/v1/alerts?size=4").then((d) => alerts(d.alerts)),
    getJSON("/api/v1/logs?size=8").then((d) => events(d.results)),
  ]).then((r) => { if (r.some((x) => x.status === "rejected" && x.reason.message !== "401")) fail("Certaines données n'ont pas pu être chargées (Elasticsearch indisponible ?)."); });
})();
