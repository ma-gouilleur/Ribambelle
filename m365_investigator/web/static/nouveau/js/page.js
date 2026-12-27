// Page d'enquête : titre et question, ce qui manque, onglets, barre d'outils, tableau, toujours dans cet ordre. Chaque page
// donne ses onglets, ses colonnes, ses lignes et le détail de chacune ; rien d'autre ne décide de la place d'un élément.
import { esc, getJSON } from "./api.js";
import { copyButton, downloadButton } from "./copies.js";
import { filedHtml, minutesHtml, saidHtml } from "./dates.js";
import { pageName } from "./mots.js";
import { eventsOf } from "./session.js";
import { createTable } from "./table.js";
import { judge } from "./verdicts.js";

// --- Adresses IP d'un dossier : réputations et pays trouvés en ligne, communs à toutes ses pages.
const envs = new Map();
export async function readEnv(c) {
  const [enrich, geo] = await Promise.all([getJSON(`/api/cases/${c.id}/enrichment`), getJSON(`/api/cases/${c.id}/geo`)]);
  return { enrich, geo };
}
export function envOf(ctx, found) {
  const env = envs.get(ctx.caseId) || { caseId: ctx.caseId };
  envs.set(ctx.caseId, env);
  return Object.assign(env, found, { onGeoDone: (text) => ctx.reload(text), onReputation: null });
}

// --- Ce qui manque : au plus trois lignes, le reste compté, avec un lien vers la Synthèse.
export const askLink = (id, line = "", text = "les demander") => `<a href="#/dossier/${esc(id)}/demander${line ? `?ligne=${esc(line)}` : ""}">${esc(text)}</a>`;
// Phrase d'un tableau vide qui vient de l'activité : ce qui n'a pas été lu ne se dit jamais « rien trouvé ».
export const nothingHtml = (state, id) => (state === "read" ? "Rien trouvé dans les données lues."
  : state === "failed" ? `Rien n'a pu être lu : la demande a échoué. ${askLink(id, "activite", "La renvoyer")}.` : `Pas encore demandé : ${askLink(id, "activite", "demander l'activité")}.`);
// data : réponse d'une page ; limits : ses phrases, {text, dates}, que la Synthèse a aussi. Rend [{kind, html}] : « ask », pas lu ; « kept », ce que
// Microsoft n'avait plus ; « limit », journal ou fichier.
export function missing(data, id) {
  const out = [];
  if (data.gaps) out.push({ kind: "ask", html: `Des données n'ont pas été lues : ${askLink(id)}.` });
  for (const t of data.older || []) out.push({ kind: "ask", html: saidHtml(t) });
  for (const k of data.kept || []) out.push({ kind: "kept", html: minutesHtml(k.text, k.dates) });
  for (const t of data.limits || []) out.push({ kind: "limit", html: noticeHtml(t, id) });
  return out.filter((m, i) => out.findIndex((o) => o.html === m.html) === i);
}
// Un paragraphe ; un bloc quand il a une partie à ouvrir, qu'un paragraphe ne peut pas contenir.
export const blockHtml = (html, cls = "") => { const tag = html.includes("<details") ? "div" : "p"; return `<${tag}${cls ? ` class="${cls}"` : ""}>${html}</${tag}>`; };
// Un avertissement : la phrase, où aller, et ce qui ne se lit pas d'abord. Une raison du serveur commence en minuscule.
export const noticeHtml = (n, id) => `${filedHtml({ ...n, text: n.text[0].toLocaleUpperCase("fr") + n.text.slice(1) })}${n.link ? ` <a href="#/dossier/${esc(id)}/${esc(n.link.to)}">${esc(n.link.text)}</a>` : ""}${
  n.detail && n.detail.length ? ` <details class="told"><summary>${esc(n.detail_name)}</summary><ul>${n.detail.map((d) => `<li>${filedHtml(d)}</li>`).join("")}</ul></details>` : ""}`;
const MOST = 3;
export function missingHtml(found, id) {
  if (!found.length) return "";
  const cut = found.length > MOST, shown = cut ? found.slice(0, MOST - 1) : found, more = found.length - shown.length;
  return `<div class="lines" role="note">${shown.map((m) => blockHtml(m.html, `line ${m.kind}`)).join("")}${
    cut ? `<p class="line"><a href="#/dossier/${esc(id)}/synthese?voir=manques">et ${more} autres manques</a></p>` : ""}</div>`;
}

export const headHtml = (title, say) => `<div class="head"><h1>${esc(title)}</h1>${say ? `<span class="mut say">${say}</span>` : ""}</div>`;

// --- Page de tableaux ---
// views : un par onglet, {key, label, id : réglages du tableau, columns, rows, rowKey, dateKey, empty (HTML), masked, tone, own(row) : clé du verdict de la
// ligne, extra() : champs de plus d'un fichier, tools(), above() : éléments de plus, exports : [{table, keyName, keys(lignes)}], les tableaux du serveur que
// cet onglet montre, sans keyName quand le serveur les donne toujours en entier ; whole : onglet qui réunit les autres}.
// def : {say, missing, views, detail(row, view) → ce qui s'ouvre sous la ligne (table.js), ou null, copy : {tab, grouped, extra()}, judged(clé, valeur)}.
export function tablePage(ctx, def, ui) {
  const work = ctx.work, views = def.views;
  let current = views.find((v) => v.key === ((ctx.ask && ctx.ask.onglet) || ui.tab)) || views[0];
  const saved = { ...(ui.tables || {}) }, tables = new Map();
  const rowsFor = (v) => (typeof v.rows === "function" ? v.rows() : v.rows);

  function tableOf(v) {
    if (tables.has(v)) return tables.get(v);
    const t = createTable({ id: v.id, label: v.label || pageName(ctx.page), columns: v.columns, rows: rowsFor(v), rowKey: v.rowKey, dateKey: v.dateKey === undefined ? "ts_utc" : v.dateKey, ui: saved[v.key] || null,
      dir: v.dir || 1, emptyText: v.empty || "Rien trouvé dans les données lues.", masked: v.masked || {}, prefilter: v.prefilter || null, tone: v.tone,
      onDraw: () => { if (v.onDraw) v.onDraw(); }, detail: v.detail === false ? null : (r) => def.detail(r, v) });
    tables.set(v, t);
    return t;
  }

  // Téléchargement et copie : l'onglet affiché ; dans « Tout », chaque onglet qui a des lignes.
  const bodies = (v, rows) => v.exports.map((x) => ({ table: x.table, group: x.group, keyName: x.keyName, keys: x.keys ? x.keys(rows).filter(Boolean) : rows, extra: v.extra ? v.extra() : {} }));
  const filled = () => { const all = bodies(current, tableOf(current).filtered()); return all.length > 1 ? all.filter((b) => b.keys.length) : all; };
  const parts = () => filled().map((b) => ({ table: b.table, group: b.group, body: { ...(b.keyName ? { [b.keyName]: b.keys } : {}), ...b.extra } }));
  const sectionsOf = (v) => { const t = tableOf(v); return bodies(v, t.filtered()).map((b) => ({ table: b.table, filters: t.filters(), [b.keyName]: b.keys })); };
  // Un tableau : sa copie ; plusieurs réunis dans un onglet : la copie de la page, réduite à eux.
  const one = () => { const all = parts(); if (!current.exports.length || !all.length) return null; return current.exports.length === 1 || def.copy.alone ? { route: "export", body: { table: all[0].table, ...all[0].body, format: "llm" } }
    : { route: "tab-copy", body: { tab: def.copy.tab, sections: sectionsOf(current).filter((s) => (s.item_keys || s.session_keys).length), shown_only: true } }; };
  const sections = () => views.filter((v) => !v.whole && v.section !== false).flatMap(sectionsOf);
  // Onglets que le serveur copie sous un autre nom (view.apart) : les regroupements de Sessions.
  const more = () => [...new Set(views.map((v) => v.apart).filter(Boolean))].map((tab) => ({ tab, sections: views.filter((v) => v.apart === tab).flatMap(sectionsOf) }));
  const download = downloadButton({ caseId: ctx.caseId, parts, place: ctx.page });
  const copy = copyButton({ caseId: ctx.caseId, page: ctx.page, grouped: def.copy && def.copy.grouped, one, tab: def.copy && def.copy.tab ? { tab: def.copy.tab, sections, extra: def.copy.extra, more } : null });

  work.className = "work table-page";
  work.innerHTML = headHtml(pageName(ctx.page), def.say) + missingHtml(def.missing || [], ctx.id)
    + (views.length > 1 ? `<div class="tabs" role="tablist" aria-label="Onglets de la page">${views.map((v) => `<button type="button" role="tab" data-tab="${esc(v.key)}"></button>`).join("")}</div>` : "")
    + `<div data-above></div><div class="tools"></div><div class="slot"></div>`;
  const tools = work.querySelector(".tools"), slot = work.querySelector(".slot"), above = work.querySelector("[data-above]");

  function draw() {
    const t = tableOf(current);
    for (const b of work.querySelectorAll("[data-tab]")) {
      const v = views.find((x) => x.key === b.dataset.tab), on = v === current;
      b.innerHTML = `${esc(v.label)}${v.count === null ? "" : ` <span class="num">${v.count === undefined ? rowsFor(v).length : v.count}</span>`}`;
      b.setAttribute("aria-selected", String(on));
      b.tabIndex = on ? 0 : -1;
    }
    const right = document.createElement("span");
    right.className = "r";
    right.append(t.tools.columns, ...(current.exports.length ? [download] : []), copy);
    tools.replaceChildren(t.tools.search, t.tools.filters, t.tools.chips, ...(current.tools ? current.tools() : []), t.tools.count, right);
    above.replaceChildren(...(current.above ? [current.above()] : []));
    slot.replaceChildren(t.el);
    t.placed();
  }
  function select(key, focus = false) {
    const next = views.find((v) => v.key === key);
    if (!next || next === current) return;
    current = next;
    draw();
    if (focus) work.querySelector(`[data-tab="${CSS.escape(key)}"]`).focus();
  }
  work.addEventListener("click", (ev) => { const b = ev.target.closest("[data-tab]"); if (b) select(b.dataset.tab); }, { signal: ctx.gone });
  work.addEventListener("keydown", (ev) => {
    if (!ev.target.matches("[data-tab]")) return;
    const step = { ArrowRight: 1, ArrowLeft: -1 }[ev.key];
    if (!step) return;
    ev.preventDefault();
    select(views[(views.indexOf(current) + step + views.length) % views.length].key, true);
  }, { signal: ctx.gone });

  // Verdict donné dans le tableau ou dans un détail : montré partout aussitôt, enregistré, puis la page se relit (plages et étiquettes changent).
  document.querySelector(".page").addEventListener("click", (ev) => {
    const b = ev.target.closest("button[data-v]");
    if (!b) return;
    judge(b, ctx.id, { say: ctx.say, done: () => { if (ctx.alive()) ctx.reload(); }, set(key, value) {
      for (const v of views) for (const r of rowsFor(v)) if (v.own && v.own(r) === key) r.malicious = value;
      if (def.judged) def.judged(key, value);
      if (!ctx.alive()) return;
      const t = tableOf(current), at = document.activeElement && document.activeElement.dataset ? { ...document.activeElement.dataset } : {};
      t.redraw();
      const again = at.of && [...t.el.querySelectorAll("button[data-v]")].find((x) => x.dataset.of === at.of && x.dataset.v === at.v);
      if (again) again.focus({ preventScroll: true });
    } });
  }, { signal: ctx.gone });

  draw();
  // Lien d'une autre page : « ?onglet=…&garder=colonne:valeur|valeur&ligne=clé ».
  if (ctx.ask) {
    const t = tableOf(current);
    // « suivi=session&journal=Mails » : les événements de cette session dans ce journal.
    if (ctx.ask.suivi) eventsOf(ctx.id, ctx.ask.suivi, ctx.ask.journal).then((keys) => { if (ctx.alive()) t.keepKeys(`Session ${ctx.ask.suivi.slice(0, 8)}… : ${ctx.ask.journal}`, keys); }, (e) => { if (e.name !== "AbortError") ctx.say(e.message); });
    if (ctx.ask.garder) { const [key, vs] = ctx.ask.garder.split(/:(.*)/s); t.keepOnly(key, vs.split("|")); }
    if (ctx.ask.ligne) { const r = rowsFor(current).find((x) => current.rowKey(x) === ctx.ask.ligne); if (r) { t.reveal(r); } }
  }
  return {
    select, tableOf, current: () => current, redraw: draw,
    snapshot: () => ({ tab: current.key, tables: { ...saved, ...Object.fromEntries([...tables].map(([v, t]) => [v.key, t.getState()])) } }),
  };
}
