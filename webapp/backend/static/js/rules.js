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
      meta.append(el("span", t, "pill " + c), el("span", r.alerts + " alerte(s) générée(s)"));
      if (r.silenced) meta.append(el("span", "Notifications en sourdine jusqu'à " + new Date(r.silenced_until).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" }), "pill warn"));
      left.append(meta);
      const sw = el("label", undefined, "switch"), cb = el("input"); cb.type = "checkbox"; cb.checked = r.enabled; cb.disabled = !admin;
      cb.setAttribute("aria-label", "Activer la règle " + r.label); sw.append(cb, el("span"));
      cb.addEventListener("change", () => save(r.key, { enabled: cb.checked }));
      head.append(left, sw); wrap.append(head);

      if (admin) {
        const form = el("div", undefined, "params"), read = {};
        if ("threshold" in r.params) { const i = number(r.params.threshold, 2, 100); read.threshold = () => parseInt(i.value); form.append(field("Seuil (échecs)", i)); }
        if ("window_minutes" in r.params) { const i = number(r.params.window_minutes, 1, 1440); read.window_minutes = () => parseInt(i.value); form.append(field("Fenêtre (minutes)", i)); }
        if ("auto_block" in r.params) {
          const i = el("input"); i.type = "checkbox"; i.checked = !!r.params.auto_block; read.auto_block = () => i.checked;
          const lab = el("label", undefined, "inline-label"); lab.append(i, document.createTextNode(" Bloquer automatiquement l'adresse IP détectée"));
          form.append(lab);
        }
        if ("authorized_countries" in r.params) {
          const i = el("input", undefined, "field wide"); i.type = "text"; i.value = r.params.authorized_countries.join(", ");
          read.authorized_countries = () => i.value.split(",").map((s) => s.trim()).filter(Boolean);
          form.append(field("Pays autorisés (noms en anglais, séparés par des virgules)", i));
        }
        const cd = number(r.cooldown_minutes, 0, 1440); form.append(field("Délai entre deux notifications (minutes)", cd));
        const values = () => Object.fromEntries(Object.entries(read).map(([k, f]) => [k, f()]));
        const b = el("button", "Enregistrer", "btn ghost"); b.type = "button";
        b.addEventListener("click", () => save(r.key, { params: values(), cooldown_minutes: parseInt(cd.value) }));
        const t = el("button", "Tester la règle", "btn ghost"); t.type = "button";
        t.addEventListener("click", () => test(r, values()));
        form.append(b, t); wrap.append(form);

        const mute = el("div", undefined, "params");
        if (r.silenced) {
          const u = el("button", "Réactiver les notifications", "btn ghost"); u.type = "button";
          u.addEventListener("click", () => call(r.key, "/silence", "DELETE", undefined, "Notifications réactivées."));
          mute.append(u);
        } else {
          const sel = el("select", undefined, "field small"); sel.setAttribute("aria-label", "Durée de la sourdine");
          [[60, "1 heure"], [480, "8 heures"], [1440, "24 heures"], [10080, "7 jours"]].forEach(([m, label]) => { const o = el("option", label); o.value = m; sel.append(o); });
          const m = el("button", "Mettre en sourdine", "btn ghost"); m.type = "button";
          m.addEventListener("click", () => call(r.key, "/silence", "POST", { minutes: parseInt(sel.value) }, "Règle en sourdine : les alertes sont créées, sans notification."));
          mute.append(field("Sourdine des notifications", sel), m);
        }
        wrap.append(mute);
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
  async function call(key, suffix, method, body, done) {
    error(""); info("");
    try { await api("/api/v1/rules/" + encodeURIComponent(key) + suffix, { method, body: body ? JSON.stringify(body) : undefined }); info(done); }
    catch (e) { if (e.message !== "401") error(e.message); }
    load();
  }
  async function test(rule, params) {
    error(""); info("");
    try {
      const r = await api("/api/v1/rules/" + encodeURIComponent(rule.key) + "/test", { method: "POST", body: JSON.stringify({ params }) });
      const top = r.samples.map((s) => s.ip + " (" + s.count + " événements)").join(", ");
      info("Essai à blanc, rien n'a été créé : " + r.detected + " alerte(s) détectée(s), dont " + r.would_create + " nouvelle(s) et " + r.already_known + " déjà connue(s)." + (top ? " Les plus graves : " + top + "." : ""));
    } catch (e) { if (e.message !== "401") error(e.message); }
  }
  const discord = $("discord-test");
  if (discord) discord.addEventListener("click", async () => {
    error(""); info("");
    try { const r = await api("/api/v1/notifications/test", { method: "POST", body: "{}" }); info("Message de test envoyé (" + r.channels.join(", ") + ") : vérifiez le salon ou le service qui reçoit les notifications."); }
    catch (e) { if (e.message !== "401") error(e.message); }
  });
  load();
})();
