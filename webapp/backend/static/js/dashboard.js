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
  }

  function alertCards(a) {
    $("k-high").textContent = fmt(a.total);
    $("k-high-sub").textContent = fmt(a.open_critical) + " critique(s) non résolue(s)";
  }

  function chart(days) {
    const box = $("chart"); box.replaceChildren();
    const data = days.slice(-14);
    if (!data.length) { box.append(el("p", "Aucune donnée pour le moment.", "muted")); return; }
    const W = 700, H = 230, base = 195, max = Math.max(...data.map((d) => d.count), 1);
    const bw = W / data.length, ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg"); svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    data.forEach((d, i) => {
      const h = Math.max((d.count / max) * (base - 15), 2);
      const r = document.createElementNS(ns, "rect");
      r.setAttribute("x", i * bw + bw * 0.15); r.setAttribute("y", base - h);
      r.setAttribute("width", bw * 0.7); r.setAttribute("height", h); r.setAttribute("rx", 4);
      r.setAttribute("fill", d.count === max ? "#3b82f6" : "#93b4fb");
      const t = document.createElementNS(ns, "title"); t.textContent = d.date + " : " + fmt(d.count) + " événements"; r.append(t);
      svg.append(r);
      if (i === 0 || i === data.length - 1 || i % 3 === 0) {
        const x = document.createElementNS(ns, "text");
        x.setAttribute("x", i * bw + bw / 2); x.setAttribute("y", H - 8); x.setAttribute("text-anchor", "middle");
        x.setAttribute("font-size", "11"); x.setAttribute("fill", "#94a3b8"); x.textContent = d.date.slice(5);
        svg.append(x);
      }
    });
    box.append(svg);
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
