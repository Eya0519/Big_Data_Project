// Page de recherche : filtres -> /search, tri et pagination côté serveur, détail d'un événement, export CSV.
// Les paramètres sont recopiés dans l'adresse de la page (une recherche peut être rechargée ou partagée).
// Tout texte venant des logs est inséré avec textContent : aucun HTML issu des données n'est interprété.
(function () {
  const $ = (id) => document.getElementById(id);
  const LEVELS = { eleve: ["Élevée", "bad"], moyen: ["Moyenne", "warn"], faible: ["Faible", "ok"] };
  const FIELDS = ["q", "type", "level", "result", "ip", "from", "to"];
  const state = { page: 1, size: 50, sort: "timestamp", order: "desc" };
  let pages = 1;

  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const fmt = (n) => Number(n).toLocaleString("fr-FR");
  const when = (ts) => { const d = new Date(ts); return isNaN(d) ? String(ts || "") : d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "medium" }); };
  const day = (d) => d.toISOString().slice(0, 10);
  const error = (t) => { $("msg").textContent = t || ""; $("msg").hidden = !t; };

  function filters() {                         // filtres actifs sous forme de paramètres d'URL
    const p = new URLSearchParams();
    FIELDS.forEach((f) => { const v = $(f).value.trim(); if (v) p.set(f, v); });
    const period = $("period").value;
    if (period !== "custom") { p.delete("from"); p.delete("to"); }   // champs de dates masqués : ignorés
    if (period && period !== "custom") p.set("from", day(new Date(Date.now() - Number(period) * 86400000)));
    return p;
  }
  function query() {
    const p = filters();
    p.set("page", state.page); p.set("size", state.size); p.set("sort", state.sort); p.set("order", state.order);
    return p;
  }

  function fromUrl() {                         // restaure l'état depuis l'adresse de la page
    const p = new URLSearchParams(location.search);
    FIELDS.forEach((f) => { if (p.has(f)) $(f).value = p.get(f); });
    if (p.has("from") || p.has("to")) { $("period").value = "custom"; toggleCustom(); }
    state.page = Math.max(1, parseInt(p.get("page")) || 1);
    state.size = [10, 25, 50, 100].includes(parseInt(p.get("size"))) ? parseInt(p.get("size")) : 50;
    state.sort = p.get("sort") || "timestamp"; state.order = p.get("order") === "asc" ? "asc" : "desc";
    $("size").value = state.size;
  }
  function toggleCustom() { document.querySelectorAll(".custom").forEach((n) => { n.hidden = $("period").value !== "custom"; }); }

  async function load() {
    error("");
    const qs = query();
    history.replaceState(null, "", "?" + qs.toString());
    document.querySelectorAll("th button").forEach((b) => {
      const on = b.dataset.sort === state.sort; b.classList.toggle("on", on); b.classList.toggle("desc", on && state.order === "desc");
    });
    let data;
    try {
      const r = await fetch("/search?" + qs, { headers: { Accept: "application/json" }, credentials: "same-origin" });
      if (r.status === 401) { location.href = "/login?next=" + encodeURIComponent("/recherche" + location.search); return; }
      data = await r.json();
      if (!r.ok) { error(data.error || "Recherche impossible."); return; }
    } catch (_) { error("Connexion au serveur impossible."); return; }
    render(data);
  }

  function render(d) {
    const tb = $("rows"); tb.replaceChildren(); pages = d.pages || 1;
    if (!d.results.length) {
      const tr = el("tr"), td = el("td", "Aucun événement ne correspond à ces critères.", "muted"); td.colSpan = 5; tr.append(td); tb.append(tr);
    }
    d.results.forEach((e) => {
      const tr = el("tr"); tr.tabIndex = 0;
      [when(e.timestamp), e.description || e.type_evenement, e.ip_source, e.utilisateur].forEach((v) => tr.append(el("td", v || "–")));
      const [label, cls] = LEVELS[e.niveau] || [e.niveau || "–", "ok"], td = el("td"); td.append(el("span", label, "pill " + cls)); tr.append(td);
      const open = () => detail(e.id); tr.addEventListener("click", open);
      tr.addEventListener("keydown", (k) => { if (k.key === "Enter") open(); });
      tb.append(tr);
    });
    const start = d.total ? (d.page - 1) * d.size + 1 : 0, end = (d.page - 1) * d.size + d.results.length;
    $("count").textContent = "Affichage de " + fmt(start) + "–" + fmt(end) + " sur " + fmt(d.total) + " résultats" + (d.cached ? " (cache)" : "") + " · " + d.took_ms + " ms";
    $("pageinfo").textContent = "Page " + d.page + " / " + pages;
    $("prev").disabled = d.page <= 1; $("next").disabled = d.page >= pages;
  }

  async function detail(id) {
    const body = $("detail-body"); body.replaceChildren();
    try {
      const r = await fetch("/api/v1/logs/" + encodeURIComponent(id), { headers: { Accept: "application/json" } });
      const d = await r.json(); if (!r.ok) throw new Error(d.error);
      const flat = {}; (function walk(o, pre) { Object.entries(o).forEach(([k, v]) => {
        if (v && typeof v === "object" && !Array.isArray(v)) walk(v, pre + k + "."); else flat[pre + k] = Array.isArray(v) ? v.join(", ") : v; }); })(d.event, "");
      Object.entries(flat).forEach(([k, v]) => { body.append(el("dt", k), el("dd", v == null || v === "" ? "–" : String(v))); });
      body.append(el("dt", "id"), el("dd", d.id), el("dt", "index"), el("dd", d.index));
    } catch (_) { body.append(el("dt", "Erreur"), el("dd", "Impossible de charger cet événement.")); }
    $("detail").showModal();
  }

  async function facets() {
    try {
      const d = await (await fetch("/api/v1/facets", { headers: { Accept: "application/json" } })).json();
      const sel = $("type"), keep = sel.value;
      (d.types || []).forEach((t) => { const o = el("option", t); o.value = t; sel.append(o); });
      sel.value = keep;
    } catch (_) { /* les filtres restent utilisables sans la liste des types */ }
  }

  $("form").addEventListener("submit", (e) => { e.preventDefault(); state.page = 1; load(); });
  $("period").addEventListener("change", () => { toggleCustom(); state.page = 1; load(); });
  ["type", "level", "result"].forEach((f) => $(f).addEventListener("change", () => { state.page = 1; load(); }));
  $("size").addEventListener("change", () => { state.size = parseInt($("size").value); state.page = 1; load(); });
  $("prev").addEventListener("click", () => { if (state.page > 1) { state.page--; load(); } });
  $("next").addEventListener("click", () => { if (state.page < pages) { state.page++; load(); } });
  $("reset").addEventListener("click", () => { $("form").reset(); toggleCustom(); Object.assign(state, { page: 1, sort: "timestamp", order: "desc" }); load(); });
  document.querySelectorAll("th button").forEach((b) => b.addEventListener("click", () => {
    const s = b.dataset.sort; state.order = state.sort === s && state.order === "desc" ? "asc" : "desc"; state.sort = s; state.page = 1; load();
  }));
  $("export").addEventListener("click", () => { location.href = "/api/v1/export.csv?" + filters().toString(); });
  $("close").addEventListener("click", () => $("detail").close());
  $("detail").addEventListener("click", (e) => { if (e.target === $("detail")) $("detail").close(); });

  fromUrl(); facets().then(() => { fromUrl(); load(); });
})();
