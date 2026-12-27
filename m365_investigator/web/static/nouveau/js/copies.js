import { api, download, esc, load, postJSON, save, state } from "./api.js";
import { remembered } from "./choices.js";
import { saidHtml } from "./dates.js";
import { LABELS, MOTS } from "./mots.js";
import { popover } from "./table.js";

const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
export const saveFiles = (files) => { for (const f of files) download(f.name, new Blob([bytes(f.data)], { type: f.type })); };
const sourcesOf = (table) => (state.config.export_sources || {})[table] || [];
const urlOf = (caseId, route) => `/api/cases/${encodeURIComponent(caseId)}/${route}`;

// --- Téléchargement ---
// parts() : [{table, body}], un fichier par tableau ; place : où ce choix est gardé.
export function downloadButton({ caseId, parts, place }) {
  const mine = remembered(caseId, `fichier ${place}`, { type: "xlsx", layout: "outil", off: [], group: null });
  // Une page peut proposer plusieurs contenus : les personnes, ou leurs événements.
  const groups = () => [...new Set(parts().map((p) => p.group).filter(Boolean))], chosen = () => { const all = groups(); return all.length < 2 ? parts() : parts().filter((p) => p.group === (all.includes(mine.group) ? mine.group : all[0])); };
  let said = "";
  const pop = popover("Télécharger en Excel ou CSV", draw);
  function draw() {
    const tables = chosen().map((p) => p.table), all = groups();
    const sources = [...new Set(tables.flatMap(sourcesOf))];
    const layouts = Object.entries(LABELS.LAYOUTS).filter(([k]) => k === "outil" || sources.length);
    const option = (value, label, on) => `<option value="${esc(value)}"${on ? " selected" : ""}>${esc(label)}</option>`;
    pop.box.innerHTML = `${all.length < 2 ? "" : `<label><span>Contenu</span> <select data-x="group">${all.map((g) => option(g, g, g === (all.includes(mine.group) ? mine.group : all[0]))).join("")}</select></label>`}<label><span>Fichier</span> <select data-x="type">${option("xlsx", "Excel (.xlsx)", mine.type === "xlsx")}${option("csv", "CSV", mine.type === "csv")}</select></label>
      ${tables.every((t) => t.startsWith("synthesis_")) ? "" : `<label><span>Mise en forme</span> <select data-x="layout">${layouts.map(([k, l]) => option(k, l, mine.layout === k)).join("")}</select></label>`}
      ${sources.length > 1 ? `<fieldset data-sources><legend>Journaux</legend>${sources.map((s) => `<label><input type="checkbox" data-source="${esc(s)}"${mine.off.includes(s) ? "" : " checked"}> ${esc(LABELS.MS_SOURCES[s])}</label>`).join("")}</fieldset>` : ""}
      <button type="button" class="btn go" data-act="file">Télécharger les lignes affichées</button>${tables.length > 1 ? `<p class="mut">Un fichier par onglet qui a des lignes.</p>` : ""}<div role="status" data-out>${said}</div>`;
    for (const i of pop.box.querySelectorAll("[data-source]")) i.disabled = mine.layout === "outil";
  }
  const say = (html) => { said = html; const out = pop.box.querySelector("[data-out]"); if (out) out.innerHTML = html; };
  pop.box.addEventListener("change", (ev) => {
    const t = ev.target;
    if (t.dataset.x) { mine[t.dataset.x] = t.value; said = ""; draw(); pop.box.querySelector(`[data-x="${t.dataset.x}"]`).focus(); }
    else if (t.dataset.source) mine.off = [...pop.box.querySelectorAll("[data-source]:not(:checked)")].map((i) => i.dataset.source);
  });
  pop.box.addEventListener("click", async (ev) => {
    const btn = ev.target.closest('[data-act="file"]');
    if (!btn) return;
    btn.disabled = true;
    say("");
    const names = [], notices = [];
    try {
      for (const { table, body } of chosen()) {
        const layout = sourcesOf(table).length ? mine.layout : "outil";
        if (layout !== mine.layout && chosen().length > 1) continue;  // ce tableau n'a pas d'enregistrement de Microsoft
        const req = { table, ...body, format: mine.type, layout };
        if (layout !== "outil" && sourcesOf(table).length > 1) {
          req.sources = sourcesOf(table).filter((s) => !mine.off.includes(s));
          if (!req.sources.length) { say(`<p class="note">Cochez au moins un journal.</p>`); btn.disabled = false; return; }
        }
        const resp = await api(urlOf(caseId, "export"), { method: "POST", body: req });
        if ((resp.headers.get("content-type") || "").includes("application/json")) {  // annonces, ou mise en forme de Microsoft
          const res = await resp.json();
          saveFiles(res.files);
          names.push(...res.files.map((f) => f.name));
          notices.push(...res.notices);
        } else {
          names.push(`${caseId}-${table}.${mine.type}`);
          download(names.at(-1), await resp.blob());
        }
      }
      say((names.length ? `<p>${names.length > 1 ? `${names.length} fichiers téléchargés` : "Fichier téléchargé"} : ${esc(names.join(", "))}</p>` : `<p>Aucune ligne à télécharger.</p>`)
        + notices.map((t) => `<p class="note">${saidHtml(t)}</p>`).join(""));
    } catch (e) { say(`<p class="note bad">${esc(e.message)}</p>`); }
    btn.disabled = false;
  });
  return pop;
}

// --- « Laisser lisible » : types que la copie ne masque pas ---
const KINDS = Object.entries(MOTS.types_lisibles);
const known = new Set(KINDS.map(([k]) => k));
export function readable(caseId, page) {
  const key = `m365.nouveau.lisible.${caseId}.${page}`;
  const stored = load(key, []);
  const chosen = new Set((Array.isArray(stored) ? stored : []).filter((k) => known.has(k)));
  return {
    get: () => KINDS.map(([k]) => k).filter((k) => chosen.has(k)),
    names: () => KINDS.filter(([k]) => chosen.has(k)).map(([, name]) => name.toLocaleLowerCase("fr").replace(/^ip$/, "IP")),
    set(k, on) { if (on) chosen.add(k); else chosen.delete(k); save(key, [...chosen]); },
    html: () => `<fieldset><legend>Laisser lisible</legend>${KINDS.map(([k, name]) => `<label><input type="checkbox" data-readable="${esc(k)}"${chosen.has(k) ? " checked" : ""}> ${esc(name)}</label>`).join("")}</fieldset>`,
  };
}

const RISK = "Les noms, les adresses et les IP sont remplacés par des codes. Ce que vous laissez lisible part chez le fournisseur de l'IA.";
export const copyLabel = (keep) => `Copier anonymisé pour une IA${keep.names().length ? `, sauf ${keep.names().join(", ")}` : ""}`;

// Texte copié, ou ce qui l'empêche : un avertissement demande « Copier quand même », un refus du navigateur montre le texte sélectionné.
// asks : [{url, body}], une copie par demande, réunies en un seul texte.
export async function copyInto(out, asks, done, force = false) {
  out.innerHTML = `<p class="mut">Préparation du texte…</p>`;
  let res;
  try {
    const all = [];
    for (const { url, body } of asks) all.push(await postJSON(url, { ...body, force }));
    const warned = [...new Set(all.map((r) => r.warning).filter(Boolean))];
    res = warned.length ? { warning: warned.join(" ") } : { text: all.map((r) => r.text).join("\n\n"), n_rows: all.reduce((n, r) => n + (r.n_rows || 0), 0) };
  }
  catch (e) { out.innerHTML = `<p class="note bad">${esc(e.message)}</p>`; return; }
  if (res.warning) {
    out.innerHTML = `<div class="note"><p>${saidHtml(res.warning)}</p><button type="button" class="btn" data-force>Copier quand même</button></div>`;
    out.querySelector("[data-force]").addEventListener("click", () => copyInto(out, asks, done, true));
    return;
  }
  const box = (label) => `<textarea rows="8" readonly aria-label="${label}"></textarea>`;
  try { await navigator.clipboard.writeText(res.text); }
  catch (_) {
    out.innerHTML = `<p>Le navigateur a refusé la copie : le texte est sélectionné, copiez-le vous-même.</p>${box("Texte à copier")}`;
    const ta = out.querySelector("textarea");
    ta.value = res.text;
    ta.select();
    return;
  }
  out.innerHTML = `<p>${esc(done(res))}</p><details><summary>Relire le texte copié</summary>${box("Texte copié")}</details>`;
  out.querySelector("textarea").value = res.text;
}

// one() : {route, body} pour les lignes affichées ; tab : {tab, sections(), extra(), more()} pour copier tous les onglets ; more : ceux que le serveur
// copie à part, [{tab, sections}].
export function copyButton({ caseId, page, one, tab = null, grouped = false }) {
  const keep = readable(caseId, page);
  const mine = remembered(caseId, `regroupées ${page}`, { on: true });
  const pop = popover("Copier anonymisé pour une IA", draw);
  const relabel = () => { pop.button.textContent = copyLabel(keep); pop.button.classList.toggle("warn", keep.names().length > 0); };
  function draw() {
    pop.box.innerHTML = `<p class="mut">${RISK}</p>${keep.html()}${grouped ? `<label><input type="checkbox" data-grouped${mine.on ? " checked" : ""}> Regrouper les connexions identiques</label>` : ""}
      ${one() ? `<button type="button" class="btn go" data-act="llm">Copier les lignes affichées</button>` : ""}
      ${tab ? `<button type="button" class="btn" data-act="tab">Copier tous les onglets de la page</button>` : ""}<div role="status" data-out></div>`;
  }
  relabel();
  pop.box.addEventListener("change", (ev) => {
    const t = ev.target;
    if (t.dataset.readable) { keep.set(t.dataset.readable, t.checked); relabel(); }
    if (t.dataset.grouped !== undefined) mine.on = t.checked;
  });
  const done = (res) => `${res.n_rows} ${res.n_rows > 1 ? "lignes copiées" : "ligne copiée"}, ${res.n_rows > 1 ? "anonymisées" : "anonymisée"}${keep.names().length ? ` sauf : ${keep.names().join(", ")}` : ""}.`;
  pop.box.addEventListener("click", (ev) => {
    const b = ev.target.closest("[data-act]"), out = pop.box.querySelector("[data-out]");
    if (!b) return;
    if (b.dataset.act === "llm") {
      const { route, body } = one();
      copyInto(out, [{ url: urlOf(caseId, route), body: { ...body, keep_clear: keep.get() } }], done);
    } else copyInto(out, [{ tab: tab.tab, sections: tab.sections(), ...(tab.extra ? tab.extra() : {}) }, ...tab.more()].map((x) => ({ url: urlOf(caseId, "tab-copy"), body: { ...x, grouped: mine.on, keep_clear: keep.get() } })), done);
  });
  pop.keep = keep;
  return pop;
}
