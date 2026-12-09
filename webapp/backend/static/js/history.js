// Historique des recherches : liste /api/v1/searches et propose de relancer chaque recherche.
// Tout le texte est inséré avec textContent. Le lien « Relancer » est construit avec URLSearchParams
// à partir des seuls filtres connus de la page Recherche.
(function () {
  const $ = (id) => document.getElementById(id);
  const LABELS = { q: "Texte", ip: "IP", user: "Utilisateur", type: "Type", result: "Résultat", level: "Gravité",
                   service: "Service", from: "Du", to: "Au" };
  const RERUN = ["q", "type", "level", "result", "ip", "from", "to"];
  const VALUES = { echec: "échec", succes: "succès", eleve: "élevée", moyen: "moyenne", faible: "faible" };

  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const when = (iso) => new Date(iso).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" });
  const fmt = (n) => Number(n).toLocaleString("fr-FR");
  const error = (t) => { $("msg").textContent = t || ""; $("msg").hidden = !t; };

  function criteria(params) {
    const parts = Object.keys(LABELS).filter((k) => params[k]).map((k) => LABELS[k] + " : " + (VALUES[params[k]] || params[k]));
    return parts.length ? parts.join(" · ") : "Aucun filtre (tous les événements)";
  }
  function rerun(params) {
    const p = new URLSearchParams();
    RERUN.forEach((k) => { if (params[k]) p.set(k, params[k]); });
    return "/recherche" + (p.toString() ? "?" + p : "");
  }

  async function load() {
    error("");
    const tb = $("rows");
    let data;
    try {
      const r = await fetch("/api/v1/searches?limit=" + $("limit").value, { headers: { Accept: "application/json" }, credentials: "same-origin" });
      if (r.status === 401) { location.href = "/login?next=/historique"; return; }
      data = await r.json();
      if (!r.ok) { error(data.error || "Historique indisponible."); return; }
    } catch (_) { error("Connexion au serveur impossible."); return; }

    const showUser = data.searches.some((s) => s.user);
    $("user-col").hidden = !showUser;
    tb.replaceChildren();
    if (!data.searches.length) {
      const tr = el("tr"), td = el("td", "Aucune recherche enregistrée. Lancez une recherche depuis la page Recherche.", "muted"); td.colSpan = showUser ? 5 : 4; tr.append(td); tb.append(tr); return;
    }
    data.searches.forEach((s) => {
      const tr = el("tr");
      tr.append(el("td", when(s.searched_at)));
      if (showUser) tr.append(el("td", s.user || "–"));
      tr.append(el("td", criteria(s.params)), el("td", fmt(s.total)));
      const td = el("td"), a = el("a", "Relancer", "btn ghost small-btn"); a.href = rerun(s.params); td.append(a); tr.append(td);
      tb.append(tr);
    });
  }

  $("limit").addEventListener("change", load);
  load();
})();
