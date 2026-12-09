// Rapport mensuel de conformité : choix du mois, affichage, impression (PDF du navigateur) et CSV.
(function () {
  const $ = (id) => document.getElementById(id);
  const SEV = { critique: "Critique", elevee: "Élevée", moyenne: "Moyenne", faible: "Faible" };
  const AUDIT = { login_success: "Connexions réussies", login_failure: "Connexions échouées", login_locked: "Comptes verrouillés",
    password_changed: "Mots de passe modifiés", user_created: "Comptes créés", file_imported: "Fichiers importés",
    export_csv: "Exports CSV", rule_updated: "Règles modifiées", alert_status_changed: "Alertes traitées (changement de statut)",
    ip_blocked: "Adresses IP bloquées", ip_unblocked: "Adresses IP débloquées", request_blocked: "Requêtes refusées (IP bloquée)" };
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const fmt = (n) => Number(n).toLocaleString("fr-FR");
  const error = (t) => { $("msg").textContent = t || ""; $("msg").hidden = !t; };
  const monthName = (m) => new Date(m + "-01T12:00:00").toLocaleDateString("fr-FR", { month: "long", year: "numeric" });

  function rows(id, pairs, empty) {
    const tb = $(id); tb.replaceChildren();
    if (!pairs.length) { const tr = el("tr"), td = el("td", empty || "Aucune donnée.", "muted"); td.colSpan = 2; tr.append(td); tb.append(tr); return; }
    pairs.forEach(([a, b]) => { const tr = el("tr"); tr.append(el("td", String(a)), el("td", fmt(b))); tb.append(tr); });
  }

  function render(r) {
    $("r-title").textContent = "Rapport de " + monthName(r.month);
    $("r-meta").textContent = "Période du " + r.from + " (inclus) au " + r.to + " (exclu), heure UTC. Généré le " + new Date(r.generated_at).toLocaleString("fr-FR") + ".";
    $("r-events").textContent = fmt(r.events.events);
    $("r-rate").textContent = r.auth.success_rate === null ? "–" : String(r.auth.success_rate).replace(".", ",") + " %";
    $("r-rate-sub").textContent = fmt(r.auth.success) + " réussies, " + fmt(r.auth.failed) + " échouées";
    $("r-alerts").textContent = fmt(r.alerts.created);
    $("r-alerts-sub").textContent = fmt(r.alerts.resolved) + " résolue(s)";
    $("r-mttr").textContent = r.alerts.mttr_minutes === null ? "–" : (r.alerts.mttr_minutes < 90 ? Math.round(r.alerts.mttr_minutes) + " min" : (r.alerts.mttr_minutes / 60).toFixed(1).replace(".", ",") + " h");
    const ul = $("r-checks"); ul.replaceChildren();
    r.checks.forEach((c) => { const li = el("li"); li.append(el("span", c.ok ? "Conforme" : "À examiner", "pill " + (c.ok ? "ok" : "warn")), el("strong", " " + c.label), el("span", " : " + c.detail, "muted")); ul.append(li); });
    rows("r-ips", r.events.top_ips.map((b) => [b.key, b.count]), "Aucun échec ce mois-ci.");
    rows("r-countries", r.events.countries.map((b) => [b.key, b.count]), "Aucun échec ce mois-ci.");
    rows("r-sev", Object.entries(r.alerts.by_severity).map(([k, v]) => [SEV[k] || k, v]));
    rows("r-audit", Object.entries(r.audit.by_event).map(([k, v]) => [AUDIT[k] || k, v]).concat([["Comptes ayant ouvert une session", r.audit.active_accounts]]));
    $("r-imports").textContent = fmt(r.imports.files) + " fichier(s) importé(s), " + fmt(r.imports.rows_indexed) + " ligne(s) indexée(s), " + fmt(r.imports.rows_errors) + " ligne(s) en erreur d'analyse.";
    $("report").hidden = false;
  }

  async function load() {
    error(""); const month = $("month").value;
    $("csv").href = "/api/v1/reports/monthly.csv" + (month ? "?month=" + encodeURIComponent(month) : "");
    try {
      const r = await fetch("/api/v1/reports/monthly" + (month ? "?month=" + encodeURIComponent(month) : ""), { headers: { Accept: "application/json" }, credentials: "same-origin" });
      if (r.status === 401) { location.href = "/login?next=/rapports"; return; }
      const body = await r.json();
      if (!r.ok) { $("report").hidden = true; error(body.error || "Rapport indisponible."); return; }
      if (!month) $("month").value = body.month;
      render(body);
    } catch (_) { $("report").hidden = true; error("Connexion au serveur impossible."); }
  }
  $("month").addEventListener("change", load);
  $("print").addEventListener("click", () => window.print());
  load();
})();
