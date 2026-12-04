// Page Règles : liste, activation, et réglage des paramètres (administrateur uniquement ; le serveur revérifie le rôle).
(function () {
  const $ = (id) => document.getElementById(id);
  const SEV = { critique: ["Critique", "bad"], elevee: ["Élevée", "bad"], moyenne: ["Moyenne", "warn"], faible: ["Faible", "info"] };
  const admin = $("root").dataset.admin === "true";
  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const error = (t) => { $("msg").textContent = t || ""; $("msg").hidden = !t; };
  const info = (t) => { $("info").textContent = t || ""; $("info").hidden = !t; };

  async function api(url, opts) {
    const r = await fetch(url, Object.assign({ headers: { Accept: "application/json", "Content-Type": "application/json" }, credentials: "same-origin" }, opts));
    if (r.status === 401) { location.href = "/login?next=/regles"; throw new Error("401"); }
    let body = {}; try { body = await r.json(); } catch (_) {}
    if (!r.ok) throw new Error(body.error || "Erreur " + r.status);
    return body;
  }

  function field(label, input) { const l = el("label", label); l.append(input); return l; }
  function number(value, min, max) { const i = el("input", undefined, "field"); i.type = "number"; i.min = min; i.max = max; i.value = value; return i; }

  function render(rules) {
    $("k-all").textContent = rules.length; $("k-on").textContent = rules.filter((r) => r.enabled).length;
    $("k-off").textContent = rules.filter((r) => !r.enabled).length; $("k-alerts").textContent = rules.reduce((n, r) => n + r.alerts, 0);
    const box = $("rules"); box.replaceChildren();
    rules.forEach((r) => {
      const wrap = el("div", undefined, "rule"), head = el("div", undefined, "rule-head"), left = el("div");
      left.append(el("h3", r.label), el("p", r.description));
      const meta = el("div", undefined, "rule-meta"), [t, c] = SEV[r.severity] || [r.severity, "info"];
      meta.append(el("span", t, "pill " + c), el("span", r.alerts + " alerte(s) générée(s)")); left.append(meta);
      const sw = el("label", undefined, "switch"), cb = el("input"); cb.type = "checkbox"; cb.checked = r.enabled; cb.disabled = !admin;
      cb.setAttribute("aria-label", "Activer la règle " + r.label); sw.append(cb, el("span"));
      cb.addEventListener("change", () => save(r.key, { enabled: cb.checked }));
      head.append(left, sw); wrap.append(head);

      if (admin && Object.keys(r.params).length) {
        const form = el("div", undefined, "params"), read = {};
        if ("threshold" in r.params) { const i = number(r.params.threshold, 2, 100); read.threshold = () => parseInt(i.value); form.append(field("Seuil (échecs)", i)); }
        if ("window_minutes" in r.params) { const i = number(r.params.window_minutes, 1, 1440); read.window_minutes = () => parseInt(i.value); form.append(field("Fenêtre (minutes)", i)); }
        if ("authorized_countries" in r.params) {
          const i = el("input", undefined, "field wide"); i.type = "text"; i.value = r.params.authorized_countries.join(", ");
          read.authorized_countries = () => i.value.split(",").map((s) => s.trim()).filter(Boolean);
          form.append(field("Pays autorisés (noms en anglais, séparés par des virgules)", i));
        }
        const b = el("button", "Enregistrer", "btn ghost"); b.type = "button";
        b.addEventListener("click", () => save(r.key, { params: Object.fromEntries(Object.entries(read).map(([k, f]) => [k, f()])) }));
        form.append(b); wrap.append(form);
      }
      box.append(wrap);
    });
  }

  async function load() { try { render((await api("/api/v1/rules")).rules); } catch (e) { if (e.message !== "401") error(e.message); } }
  async function save(key, body) {
    error(""); info("");
    try { await api("/api/v1/rules/" + encodeURIComponent(key), { method: "PUT", body: JSON.stringify(body) }); info("Règle enregistrée. Lancez « Analyser maintenant » dans la page Alertes pour l'appliquer."); }
    catch (e) { if (e.message !== "401") error(e.message); }
    load();
  }
  load();
})();
