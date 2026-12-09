// IP bloquées (administrateur) : liste, blocage manuel, déblocage. Tout texte inséré passe par textContent.
(function () {
  const $ = (id) => document.getElementById(id);
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const when = (iso) => { const d = new Date(iso); return isNaN(d) ? "–" : d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" }); };
  const show = (id, t) => { $(id).textContent = t || ""; $(id).hidden = !t; };
  const JSONH = { Accept: "application/json", "Content-Type": "application/json" };

  async function call(url, opts) {
    const r = await fetch(url, Object.assign({ headers: JSONH, credentials: "same-origin" }, opts));
    if (r.status === 401) { location.href = "/login?next=/ip-bloquees"; throw new Error("auth"); }
    const d = await r.json().catch(() => ({}));
    return { ok: r.ok, data: d };
  }

  async function load() {
    show("msg", "");
    let res;
    try { res = await call("/api/v1/blocklist" + ($("only-active").checked ? "?active=1" : "")); } catch (_) { show("msg", "Connexion au serveur impossible."); return; }
    if (!res.ok) { show("msg", res.data.error || "Liste indisponible."); return; }
    const d = res.data;
    $("k-active").textContent = d.active; $("k-auto").textContent = d.auto; $("k-threshold").textContent = d.threshold;
    const tb = $("rows"); tb.replaceChildren();
    if (!d.blocked.length) { const tr = el("tr"), td = el("td", "Aucune adresse bloquée.", "muted"); td.colSpan = 6; tr.append(td); tb.append(tr); }
    d.blocked.forEach((b) => {
      const tr = el("tr"), act = el("td");
      tr.append(el("td", b.ip), el("td", b.source_label + (b.reason && b.reason !== b.source_label ? " : " + b.reason : "")),
        el("td", when(b.created_at)), el("td", b.active ? (b.expires_at ? when(b.expires_at) : "Sans fin") : "Levé"), el("td", String(b.hits)));
      if (b.active) {
        const btn = el("button", "Débloquer", "btn ghost"); btn.type = "button";
        btn.addEventListener("click", async () => {
          const r = await call("/api/v1/blocklist/" + encodeURIComponent(b.ip), { method: "DELETE" });
          if (r.ok) { show("ok", "Adresse " + b.ip + " débloquée."); } else { show("msg", r.data.error || "Échec."); }
          load();
        });
        act.append(btn);
      }
      tr.append(act); tb.append(tr);
    });
  }

  $("form").addEventListener("submit", async (e) => {
    e.preventDefault(); show("msg", ""); show("ok", "");
    const body = { ip: $("ip").value.trim(), reason: $("reason").value.trim(), minutes: parseInt($("minutes").value, 10) };
    try {
      const r = await call("/api/v1/blocklist", { method: "POST", body: JSON.stringify(body) });
      if (!r.ok) { show("msg", r.data.error || "Échec."); return; }
      show("ok", r.data.created ? "Adresse bloquée." : "Cette adresse était déjà bloquée.");
      $("ip").value = ""; $("reason").value = "";
    } catch (_) { show("msg", "Connexion au serveur impossible."); return; }
    load();
  });
  $("only-active").addEventListener("change", load);
  load();
})();
