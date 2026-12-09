// Page d'import : le type choisi (CSV ou JSON) limite les fichiers proposés dans la fenêtre de sélection ;
// le glisser-déposer et la sélection sont aussi contrôlés ici. Le serveur revalide tout (extension, contenu).
(function () {
  const $ = (id) => document.getElementById(id);
  const input = $("file"), type = $("type"), send = $("send"), msg = $("msg"), drop = $("drop");
  const STATUS = { pending: ["En attente", "warn"], processing: ["Indexation en cours", "warn"],
                   indexed: ["Importation terminée", "ok"], partial: ["Partiellement indexé", "warn"], failed: ["Échec de l'import", "bad"] };
  const FINAL = ["indexed", "partial", "failed"];
  let chosen = null, timer = null;

  const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
  const ext = (name) => (name.split(".").pop() || "").toLowerCase();
  const size = (b) => b >= 1048576 ? (b / 1048576).toFixed(1).replace(".", ",") + " Mo" : Math.max(1, Math.round(b / 1024)) + " Ko";
  const when = (iso) => new Date(iso).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" });
  function error(text) { msg.textContent = text || ""; msg.hidden = !text; }

  // Extensions (minuscules et majuscules) et type MIME : certains navigateurs Linux n'utilisent que l'un des deux
  const ACCEPT = { csv: ".csv,.CSV,text/csv", json: ".json,.JSON,application/json" };
  function syncType() {                                  // le type pilote le filtre du sélecteur de fichiers
    input.accept = ACCEPT[type.value];
    $("formats").textContent = "Format sélectionné : " + type.value.toUpperCase();
  }
  function choose(file) {
    error(""); chosen = null; send.disabled = true; $("name").value = "";
    if (!file) return;
    const e = ext(file.name);
    if (e !== "csv" && e !== "json") { error("Type de fichier non supporté : seuls les fichiers .csv et .json sont acceptés."); return; }
    if (e !== type.value) { type.value = e; syncType(); }   // le type suit l'extension réelle du fichier
    chosen = file; $("name").value = file.name; send.disabled = false;
  }

  type.addEventListener("change", () => {
    syncType();
    if (chosen && ext(chosen.name) !== type.value) { choose(null); input.value = ""; error("Le fichier sélectionné ne correspond pas au type " + type.value.toUpperCase() + ". Choisissez un autre fichier."); }
  });
  $("choose").addEventListener("click", () => input.click());
  drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } });
  input.addEventListener("change", () => choose(input.files[0]));
  ["dragenter", "dragover"].forEach((n) => drop.addEventListener(n, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((n) => drop.addEventListener(n, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => choose(e.dataTransfer.files[0]));

  function show(rec, preview) {
    $("current").hidden = false;
    $("c-name").textContent = rec.original_name;
    $("c-meta").textContent = size(rec.size_bytes) + " · " + when(rec.uploaded_at);
    const [label, cls] = STATUS[rec.status] || [rec.status, "warn"];
    const badge = $("c-badge"); badge.textContent = label; badge.className = "pill " + cls;
    const total = rec.rows_expected || 0, done = rec.rows_indexed || 0;
    const pct = rec.status === "indexed" ? 100 : (total ? Math.min(100, Math.round(100 * done / total)) : 0);
    $("c-bar").style.width = pct + "%";
    $("c-detail").textContent = done + " ligne(s) indexée(s) sur " + total + (rec.rows_errors ? " · " + rec.rows_errors + " erreur(s)" : "");
    if (preview && preview.length) {
      const cols = Object.keys(preview[0]), h = $("p-head"), b = $("p-body"); h.replaceChildren(); b.replaceChildren();
      const hr = el("tr"); cols.forEach((c) => hr.append(el("th", c))); h.append(hr);
      preview.forEach((row) => { const tr = el("tr"); cols.forEach((c) => tr.append(el("td", row[c] == null ? "" : String(row[c])))); b.append(tr); });
      $("c-preview").hidden = false;
    }
  }

  async function poll(id) {                              // suit l'indexation jusqu'à un statut final
    clearTimeout(timer);
    try {
      const r = await fetch("/api/v1/files/" + id, { headers: { Accept: "application/json" } });
      if (!r.ok) return;
      const rec = await r.json(); show(rec);
      if (FINAL.includes(rec.status)) { history(); return; }
    } catch (_) { /* nouvelle tentative ci-dessous */ }
    timer = setTimeout(() => poll(id), 2000);
  }

  send.addEventListener("click", () => {
    if (!chosen) return;
    error(""); send.disabled = true; send.textContent = "Envoi en cours…";
    const xhr = new XMLHttpRequest(), form = new FormData(); form.append("file", chosen);
    xhr.open("POST", "/upload"); xhr.setRequestHeader("Accept", "application/json");
    xhr.upload.onprogress = (e) => { if (e.lengthComputable) send.textContent = "Envoi… " + Math.round(100 * e.loaded / e.total) + " %"; };
    xhr.onload = () => {
      send.textContent = "Importer les logs";
      let body = {}; try { body = JSON.parse(xhr.responseText); } catch (_) {}
      if (xhr.status === 401) { location.href = "/login?next=/import"; return; }
      if (xhr.status === 201) {
        show(body.file, body.preview); poll(body.file.id);
        chosen = null; input.value = ""; $("name").value = ""; send.disabled = true; return;
      }
      send.disabled = false;
      error((body.error || "Échec de l'import (code " + xhr.status + ").") + (body.details ? "\n" + body.details.join("\n") : ""));
    };
    xhr.onerror = () => { send.textContent = "Importer les logs"; send.disabled = false; error("Connexion au serveur impossible."); };
    xhr.send(form);
  });

  const view = { page: 1, size: 10, sort: "date", order: "desc" };
  let hPages = 1;
  function historyQuery() {
    const p = new URLSearchParams({ page: view.page, size: view.size, sort: view.sort, order: view.order });
    [["status", "f-status"], ["from", "f-from"], ["to", "f-to"]].forEach(([k, id]) => { if ($(id).value) p.set(k, $(id).value); });
    return p;
  }
  const filtered = () => Boolean($("f-status").value || $("f-from").value || $("f-to").value);
  function emptyRow(tb, text) { tb.replaceChildren(); const tr = el("tr"), td = el("td", text, "muted"); td.colSpan = 6; tr.append(td); tb.append(tr); }

  async function history() {
    const tb = $("history");
    document.querySelectorAll("th button[data-sort]").forEach((b) => {
      const on = b.dataset.sort === view.sort; b.classList.toggle("on", on); b.classList.toggle("desc", on && view.order === "desc");
    });
    try {
      const r = await fetch("/api/v1/files?" + historyQuery(), { headers: { Accept: "application/json" } });
      if (r.status === 401) { location.href = "/login?next=/import"; return; }
      const data = await r.json();
      if (!r.ok) { emptyRow(tb, data.error || "Historique indisponible."); return; }
      const files = data.files; hPages = data.pages; tb.replaceChildren();
      if (!files.length) emptyRow(tb, filtered() ? "Aucun import ne correspond à ces filtres." : "Aucun import pour le moment.");
      if (files.length && $("current").hidden && !filtered() && view.page === 1 && view.sort === "date" && view.order === "desc") show(files[0]);
      files.forEach((f) => {
        const tr = el("tr"), [label, cls] = STATUS[f.status] || [f.status, "warn"];
        [f.original_name, f.format.toUpperCase(), size(f.size_bytes), when(f.uploaded_at), f.rows_indexed + " / " + f.rows_expected].forEach((v) => tr.append(el("td", v)));
        const td = el("td"); td.append(el("span", label, "pill " + cls)); tr.append(td); tb.append(tr);
      });
      $("h-count").textContent = data.total + " import(s)";
      $("h-page").textContent = "Page " + data.page + " / " + hPages;
      $("h-prev").disabled = data.page <= 1; $("h-next").disabled = data.page >= hPages;
    } catch (_) { emptyRow(tb, "Historique indisponible."); }
  }
  const reload = () => { view.page = 1; history(); };
  ["f-status", "f-from", "f-to"].forEach((id) => $(id).addEventListener("change", reload));
  $("f-reset").addEventListener("click", () => { ["f-status", "f-from", "f-to"].forEach((id) => { $(id).value = ""; }); reload(); });
  $("h-prev").addEventListener("click", () => { if (view.page > 1) { view.page--; history(); } });
  $("h-next").addEventListener("click", () => { if (view.page < hPages) { view.page++; history(); } });
  document.querySelectorAll("th button[data-sort]").forEach((b) => b.addEventListener("click", () => {
    const k = b.dataset.sort; view.order = view.sort === k && view.order === "desc" ? "asc" : "desc"; view.sort = k; reload();
  }));
  syncType(); history();
})();
