// Gestion des comptes (administrateur) : liste GET /api/v1/users, création POST /api/v1/users.
// Le mot de passe saisi n'est jamais affiché, ni conservé après l'envoi. Texte inséré avec textContent.
(function () {
  const $ = (id) => document.getElementById(id);
  const ROLES = { admin: ["Administrateur", "bad"], analyst: ["Analyste", "ok"] };
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const when = (iso) => { const d = new Date(iso); return isNaN(d) ? "–" : d.toLocaleDateString("fr-FR"); };
  const show = (id, t) => { $(id).textContent = t || ""; $(id).hidden = !t; };

  async function load() {
    const tb = $("rows");
    try {
      const r = await fetch("/api/v1/users", { headers: { Accept: "application/json" }, credentials: "same-origin" });
      if (r.status === 401) { location.href = "/login?next=/utilisateurs"; return; }
      const d = await r.json();
      if (!r.ok) { show("msg", d.error || "Liste indisponible."); return; }
      tb.replaceChildren();
      d.users.forEach((u) => {
        const tr = el("tr"), td = el("td"), [label, cls] = ROLES[u.role] || [u.role, "ok"];
        tr.append(el("td", u.email)); td.append(el("span", label, "pill " + cls)); tr.append(td, el("td", when(u.created_at)));
        tb.append(tr);
      });
    } catch (_) { show("msg", "Connexion au serveur impossible."); }
  }

  $("form").addEventListener("submit", async (e) => {
    e.preventDefault(); show("msg", ""); show("ok", "");
    const body = { email: $("email").value.trim(), password: $("password").value, role: $("role").value };
    try {
      const r = await fetch("/api/v1/users", { method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", Accept: "application/json" }, body: JSON.stringify(body) });
      const d = await r.json();
      if (!r.ok) { show("msg", d.error || "Création impossible."); return; }
      $("form").reset(); show("ok", "Compte créé : " + d.user.email + " (" + (ROLES[d.user.role] || [d.user.role])[0] + ").");
      load();
    } catch (_) { show("msg", "Connexion au serveur impossible."); }
  });
  load();
})();
