// Cloche de notifications (en-tête de toutes les pages) : nombre de non lues, liste, « marquer comme lu ».
// Se met à jour toutes les 30 secondes quand l'onglet est visible. Tout texte venant des données passe par textContent.
(function () {
  const btn = document.getElementById("bell-btn");
  if (!btn) return;
  const $ = (id) => document.getElementById(id);
  const SEV = { critique: "bad", elevee: "bad", moyenne: "warn", faible: "info" };
  const SEV_LABEL = { critique: "Critique", elevee: "Élevée", moyenne: "Moyenne", faible: "Faible" };
  let timer = null;

  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const when = (iso) => { const d = new Date(iso); return isNaN(d) ? "" : d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" }); };

  async function api(url, opts) {
    const r = await fetch(url, Object.assign({ headers: { Accept: "application/json" }, credentials: "same-origin" }, opts));
    if (r.status === 401) { stop(); throw new Error("401"); }
    if (!r.ok) throw new Error("Erreur " + r.status);
    return r.json();
  }

  function badge(n) { const c = $("bell-count"); c.textContent = n > 99 ? "99+" : n; c.hidden = n === 0; btn.setAttribute("aria-label", n ? "Notifications : " + n + " non lue(s)" : "Notifications"); }

  function render(data) {
    badge(data.unread);
    const list = $("bell-list"); list.replaceChildren();
    if (!data.notifications.length) { list.append(el("li", "Aucune notification.", "muted")); return; }
    data.notifications.forEach((n) => {
      const li = el("li", undefined, n.read ? "bell-item" : "bell-item unread"), b = el("button", undefined, "bell-open"); b.type = "button";
      const top = el("span", undefined, "bell-top");
      top.append(el("span", SEV_LABEL[n.severity] || n.severity, "pill " + (SEV[n.severity] || "info")), el("small", when(n.created_at), "muted"));
      b.append(top, el("strong", n.title), el("span", n.message, "bell-msg"));
      b.addEventListener("click", async () => {
        try { if (!n.read) await api("/api/v1/notifications/" + encodeURIComponent(n.id) + "/read", { method: "POST" }); } catch (_) {}
        location.href = "/alertes";
      });
      li.append(b); list.append(li);
    });
  }

  async function refresh() {
    try { render(await api("/api/v1/notifications?limit=10")); } catch (e) { if (e.message !== "401") $("bell-list").replaceChildren(el("li", "Notifications indisponibles.", "muted")); }
  }
  async function count() {
    try { badge((await api("/api/v1/notifications?unread=1&limit=1")).unread); } catch (_) {}
  }
  function stop() { if (timer) { clearInterval(timer); timer = null; } }
  function start() { stop(); timer = setInterval(() => { if (document.visibilityState === "visible") { $("bell-panel").hidden ? count() : refresh(); } }, 30000); }

  function toggle(open) {
    $("bell-panel").hidden = !open; btn.setAttribute("aria-expanded", String(open));
    if (open) refresh();
  }
  btn.addEventListener("click", () => toggle($("bell-panel").hidden));
  document.addEventListener("click", (e) => { if (!$("bell").contains(e.target) && !$("bell-panel").hidden) toggle(false); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("bell-panel").hidden) { toggle(false); btn.focus(); } });
  $("bell-all").addEventListener("click", async () => {
    try { await api("/api/v1/notifications/read-all", { method: "POST" }); await refresh(); } catch (_) {}
  });
  count(); start();
})();
