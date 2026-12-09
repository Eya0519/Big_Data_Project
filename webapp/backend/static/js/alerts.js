// Page Alertes : compteurs, liste filtrable, détail avec changement de statut, analyse manuelle.
// Tout texte venant des données est inséré avec textContent.
(function () {
  const $ = (id) => document.getElementById(id);
  const SEV = { critique: ["Critique", "bad"], elevee: ["Élevée", "bad"], moyenne: ["Moyenne", "warn"], faible: ["Faible", "info"] };
  const STA = { nouvelle: ["Nouvelle", "info"], en_cours: ["En cours", "warn"], resolue: ["Résolue", "ok"] };
  const RULES = { failed_logins: "Connexions répétées", unauthorized_country: "Pays non autorisé", intrusion_attempt: "Intrusions" };
  const SIZE = 15;
  let page = 1, pages = 1, current = null;

  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const pad = (n) => String(n).padStart(2, "0");
  const dateOnly = (iso) => { const d = new Date(iso); return isNaN(d) ? "–" : pad(d.getDate()) + "/" + pad(d.getMonth() + 1) + "/" + d.getFullYear(); };
  const dateTime = (iso) => { const d = new Date(iso); return isNaN(d) ? "–" : d.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "medium" }); };
  const ymd = (iso) => String(iso).slice(0, 10);
  const pill = (map, key) => { const [t, c] = map[key] || [key, "info"]; return el("span", t, "pill " + c); };
  const error = (t) => { $("msg").textContent = t || ""; $("msg").hidden = !t; };
  const info = (t) => { $("info").textContent = t || ""; $("info").hidden = !t; };

  async function api(url, opts) {
    const r = await fetch(url, Object.assign({ headers: { Accept: "application/json", "Content-Type": "application/json" }, credentials: "same-origin" }, opts));
    if (r.status === 401) { location.href = "/login?next=/alertes"; throw new Error("401"); }
    let body = {}; try { body = await r.json(); } catch (_) {}
    if (!r.ok) throw new Error(body.error || "Erreur " + r.status);
    return body;
  }

  async function summary() {
    const s = await api("/api/v1/alerts/summary");
    $("k-total").textContent = s.total; $("k-crit").textContent = s.open_critical;
    $("k-prog").textContent = s.by_status.en_cours; $("k-done").textContent = s.by_status.resolue;
    $("k-mttr").textContent = s.mttr_minutes === null ? "–" : duration(s.mttr_minutes);
    const w = s.worker, parts = [];
    if (!w) parts.push("Analyse automatique : aucun passage récent (le service alert-worker est-il démarré ?).");
    else parts.push("Analyse automatique : dernier passage " + dateTime(w.at) + (w.ok ? "" : " (échec : " + w.error + ")") + ", toutes les " + w.interval + " s.");
    const ext = [s.discord_configured && "Discord", s.webhook_configured && "webhook"].filter(Boolean);
    parts.push("Notifications : application (cloche)" + (ext.length ? ", " + ext.join(", ") : "") + ".");
    $("auto").textContent = parts.join(" ");
  }
  function duration(min) {
    if (min < 1) return "< 1 min";
    if (min < 90) return Math.round(min) + " min";
    if (min < 2880) return (min / 60).toFixed(1).replace(".", ",") + " h";
    return (min / 1440).toFixed(1).replace(".", ",") + " j";
  }

  async function load() {
    error("");
    const q = new URLSearchParams({ page, size: SIZE });
    if ($("f-sev").value) q.set("severity", $("f-sev").value);
    if ($("f-status").value) q.set("status", $("f-status").value);
    if ($("f-ip").value.trim()) q.set("ip", $("f-ip").value.trim());
    let d;
    try { d = await api("/api/v1/alerts?" + q); } catch (e) { if (e.message !== "401") error(e.message); return; }
    pages = d.pages; const tb = $("rows"); tb.replaceChildren();
    if (!d.alerts.length) { const tr = el("tr"), td = el("td", "Aucune alerte. Importez des logs puis cliquez sur « Analyser maintenant ».", "muted"); td.colSpan = 6; tr.append(td); tb.append(tr); }
    d.alerts.forEach((a) => {
      const tr = el("tr");
      [a.rule_label, dateOnly(a.last_seen), a.ip].forEach((v) => tr.append(el("td", v || "–")));
      const t1 = el("td"); t1.append(pill(SEV, a.severity)); const t2 = el("td"); t2.append(pill(STA, a.status));
      const t3 = el("td"), b = el("button", "Voir", "link-cell"); b.type = "button"; b.addEventListener("click", () => open(a)); t3.append(b);
      tr.append(t1, t2, t3); tb.append(tr);
    });
    $("count").textContent = d.total + " alerte(s)"; $("pageinfo").textContent = "Page " + d.page + " / " + pages;
    $("prev").disabled = d.page <= 1; $("next").disabled = d.page >= pages;
  }

  function open(a) {
    current = a; const body = $("detail-body"); body.replaceChildren();
    const rows = [["Règle", a.rule_label], ["Priorité", SEV[a.severity] ? SEV[a.severity][0] : a.severity], ["Statut", STA[a.status] ? STA[a.status][0] : a.status],
      ["Adresse IP", a.ip], ["Pays", a.country || "–"], ["Utilisateurs", (a.users || []).join(", ") || "–"], ["Événements", a.count],
      ["Premier événement", dateTime(a.first_seen)], ["Dernier événement", dateTime(a.last_seen)], ["Description", a.description],
      ["Pris en charge par", a.handled_by ? a.handled_by + " (" + dateTime(a.handled_at) + ")" : "–"]];
    rows.forEach(([k, v]) => body.append(el("dt", k), el("dd", String(v))));
    const q = new URLSearchParams({ ip: a.ip, from: ymd(a.first_seen), to: ymd(a.last_seen) });
    $("d-events").href = "/recherche?" + q;
    document.querySelectorAll("[data-set]").forEach((b) => { b.hidden = b.dataset.set === a.status; });
    $("detail").showModal();
  }

  async function setStatus(status) {
    try {
      current = await api("/api/v1/alerts/" + encodeURIComponent(current.id), { method: "PATCH", body: JSON.stringify({ status }) });
      $("detail").close(); await Promise.all([load(), summary()]);
    } catch (e) { if (e.message !== "401") { $("detail").close(); error(e.message); } }
  }

  $("analyze").addEventListener("click", async () => {
    const b = $("analyze"); b.disabled = true; b.textContent = "Analyse en cours…"; error(""); info("");
    try {
      const r = await api("/api/v1/alerts/analyze", { method: "POST", body: "{}" });
      const parts = Object.entries(r.rules).map(([k, v]) => (RULES[k] || k) + " : " + v.detected + " détectée(s), " + v.new + " nouvelle(s), " + (v.notified + v.in_app) + " notification(s)");
      info("Analyse terminée. " + (parts.join(" · ") || "Aucune règle active."));
      page = 1; await Promise.all([load(), summary()]);
    } catch (e) { if (e.message !== "401") error(e.message); }
    b.disabled = false; b.textContent = "Analyser maintenant";
  });
  ["f-sev", "f-status"].forEach((id) => $(id).addEventListener("change", () => { page = 1; load(); }));
  $("f-ip").addEventListener("keydown", (e) => { if (e.key === "Enter") { page = 1; load(); } });
  $("f-ip").addEventListener("search", () => { page = 1; load(); });
  $("prev").addEventListener("click", () => { if (page > 1) { page--; load(); } });
  $("next").addEventListener("click", () => { if (page < pages) { page++; load(); } });
  $("close").addEventListener("click", () => $("detail").close());
  $("detail").addEventListener("click", (e) => { if (e.target === $("detail")) $("detail").close(); });
  document.querySelectorAll("[data-set]").forEach((b) => b.addEventListener("click", () => setStatus(b.dataset.set)));
  summary().catch(() => {}); load();
})();
