// Page Profil : informations du compte, changement de mot de passe, activité récente.
// Tout le texte venant du serveur est inséré avec textContent (jamais innerHTML).
(function () {
  const $ = (id) => document.getElementById(id);
  const EVENTS = {
    login_success: "Connexion réussie", login_failure: "Tentative de connexion échouée", login_locked: "Compte verrouillé (trop d'échecs)",
    logout: "Déconnexion", password_changed: "Mot de passe modifié", export_csv: "Export CSV",
    alerts_analyzed: "Analyse des alertes", alert_status_changed: "Changement de statut d'une alerte",
    rule_updated: "Modification d'une règle", user_created: "Création d'un compte", file_imported: "Import d'un fichier",
    rule_tested: "Essai à blanc d'une règle", rule_silenced: "Règle mise en sourdine", rule_unsilenced: "Sourdine levée",
    notification_tested: "Test des notifications", report_generated: "Rapport mensuel généré", audit_exported: "Export du journal d'audit",
  };
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const date = (ts) => { if (!ts) return "–"; const d = new Date(ts); return isNaN(d) ? String(ts) : d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" }); };
  const error = (t) => { $("msg").textContent = t || ""; $("msg").hidden = !t; };
  const info = (t) => { $("info").textContent = t || ""; $("info").hidden = !t; };

  async function api(url, opts) {
    const r = await fetch(url, Object.assign({ headers: { Accept: "application/json", "Content-Type": "application/json" }, credentials: "same-origin" }, opts));
    if (r.status === 401) { location.href = "/login?next=/profil"; throw new Error("401"); }
    let body = {}; try { body = await r.json(); } catch (_) {}
    if (!r.ok) throw new Error(body.error || "Erreur " + r.status);
    return body;
  }
  const fail = (e) => { if (e.message !== "401") error(e.message); };

  async function loadMe() {
    try { const me = await api("/api/v1/me"); $("p-created").textContent = date(me.created_at); $("p-changed").textContent = me.credentials_changed_at ? date(me.credentials_changed_at) : "Jamais modifié"; }
    catch (e) { fail(e); }
  }

  async function loadActivity() {
    const body = $("activity");
    try {
      const events = (await api("/api/v1/me/activity")).events;
      body.replaceChildren();
      if (!events.length) { const tr = el("tr"), td = el("td", "Aucune activité enregistrée.", "muted"); td.colSpan = 3; tr.append(td); body.append(tr); return; }
      events.forEach((e) => {
        const tr = el("tr"), name = EVENTS[e.event] || e.event;
        tr.append(el("td", date(e.ts)), el("td", name), el("td", e.ip || "–"));
        if (e.event === "login_failure" || e.event === "login_locked") tr.className = "warn-row";
        body.append(tr);
      });
    } catch (e) { fail(e); }
  }

  $("pwd-form").addEventListener("submit", async (ev) => {
    ev.preventDefault(); error(""); info("");
    const cur = $("pw-cur").value, nw = $("pw-new").value, conf = $("pw-conf").value;
    if (nw !== conf) { error("La confirmation ne correspond pas au nouveau mot de passe."); return; }
    $("pw-send").disabled = true;
    try {
      await api("/api/v1/me/password", { method: "POST", body: JSON.stringify({ current_password: cur, new_password: nw }) });
      $("pwd-form").reset(); info("Mot de passe modifié.");
      loadMe(); loadActivity();
    } catch (e) { fail(e); }
    $("pw-send").disabled = false;
  });

  loadMe(); loadActivity();
})();
