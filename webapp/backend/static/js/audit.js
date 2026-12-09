// Journal d'audit : liste filtrable et paginée (administrateur). Tout texte venant des données passe par textContent.
(function () {
  const $ = (id) => document.getElementById(id);
  const SIZE = 25;
  let page = 1, pages = 1;
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const when = (iso) => { const d = new Date(iso); return isNaN(d) ? String(iso) : d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "medium" }); };
  const error = (t) => { $("msg").textContent = t || ""; $("msg").hidden = !t; };
  const FILTERS = [["event", "f-event"], ["email", "f-email"], ["ip", "f-ip"], ["from", "f-from"], ["to", "f-to"]];

  function query(extra) {
    const q = new URLSearchParams(extra || {});
    FILTERS.forEach(([k, id]) => { const v = $(id).value.trim(); if (v) q.set(k, v); });
    return q;
  }
  const detail = (d) => Object.entries(d).map(([k, v]) => k + " = " + (typeof v === "object" ? JSON.stringify(v) : v)).join(" · ");

  async function load() {
    error("");
    const q = query({ page, size: SIZE });
    let data;
    try {
      const r = await fetch("/api/v1/audit?" + q, { headers: { Accept: "application/json" }, credentials: "same-origin" });
      if (r.status === 401) { location.href = "/login?next=/audit"; return; }
      data = await r.json();
      if (!r.ok) { error(data.error || "Journal indisponible."); return; }
    } catch (_) { error("Connexion au serveur impossible."); return; }
    if ($("f-event").options.length === 1) data.event_types.forEach((t) => { const o = el("option", t.label); o.value = t.key; $("f-event").append(o); });
    pages = data.pages; const tb = $("rows"); tb.replaceChildren();
    if (!data.events.length) { const tr = el("tr"), td = el("td", "Aucun événement pour ces filtres.", "muted"); td.colSpan = 5; tr.append(td); tb.append(tr); }
    data.events.forEach((e) => {
      const tr = el("tr");
      [when(e.ts), e.label, e.email || "–", e.ip || "–", detail(e.details) || "–"].forEach((v, i) => tr.append(el("td", v, i === 4 ? "small-cell" : undefined)));
      tb.append(tr);
    });
    $("count").textContent = data.total + " événement(s)"; $("pageinfo").textContent = "Page " + data.page + " / " + pages;
    $("prev").disabled = data.page <= 1; $("next").disabled = data.page >= pages;
    $("export").href = "/api/v1/audit/export.csv" + (query().toString() ? "?" + query() : "");
  }
  FILTERS.forEach(([, id]) => $(id).addEventListener("change", () => { page = 1; load(); }));
  $("prev").addEventListener("click", () => { if (page > 1) { page--; load(); } });
  $("next").addEventListener("click", () => { if (page < pages) { page++; load(); } });
  load();
})();
