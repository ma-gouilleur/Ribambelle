import { api, esc, getJSON, getWithin, heldFiles, load, save, setNavSignal, state } from "./api.js";
import { saidHtml, setLocal, useLocal } from "./dates.js";
import { caseLines, lostBase, waitsForTask, BASE } from "./files.js";
import { TASKS, WAITING, difference, follows, held, keepField, known as knownNow, say, settle, watch } from "./follow.js";
import { MOTS, pageName } from "./mots.js";
import { headHtml } from "./page.js";
import { boundHtml } from "./period.js";
import { PAGES } from "./pages.js";

const THEME_KEY = "m365.theme";
const WATCH_WAIT = 10000;  // au-delà, un regard sur les tâches est perdu
const REFRESH_RETRY = 2000;

let seq = 0;
let current = null;  // {id, page, data} de la page de dossier affichée
let navCtrl = new AbortController();
const memory = new Map();  // « <dossier>:<page> » → {data, ui, scroll}
let view = null;  // page affichée : {key, view, token}
let steps = null;  // dernière réponse de …/steps, avec son dossier

const $ = (sel) => document.querySelector(sel);

// --- Message bref, en bas de l'écran
let toastTimer = 0;
export function toast(text) {
  const el = $("#toast");
  el.textContent = text;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 6000);
}

// --- Colonne de gauche et haut de page ----------------------------------------------------------------------------------
function drawRail() {
  const id = current && current.id, counts = (current && current.data && current.data.counts) || { judge: {}, failed: 0 };
  const link = (href, page, n = 0, tone = "todo", hint = "à juger") => `<li><a href="${href}"${(current ? current.page : steps0) === page ? ' aria-current="page"' : ""}><span>${esc(pageName(page))}</span>${
    n ? `<span class="c ${tone}" title="${n} ${hint}">${n}<span class="sr"> ${hint}</span></span>` : ""}</a></li>`;
  const groups = id ? MOTS.groupes.map(([name, pages]) => `<div><h2>${esc(name)}</h2><ul>${pages.map((p) =>
    (p === "demander" ? link(`#/dossier/${id}/${p}`, p, counts.failed, "bad", counts.failed > 1 ? "demandes en échec" : "demande en échec")
      : link(`#/dossier/${id}/${p}`, p, counts.judge[p] || 0))).join("")}</ul></div>`).join("") : "";
  const nav = $("#rail"), top = nav.scrollTop;
  nav.innerHTML = `<a class="brand" href="#/">Ribambelle</a>${groups}<ul class="low">${link("#/", "dossiers")}${link("#/reglages", "reglages")}</ul>`;
  nav.scrollTop = top;
}
let steps0 = "dossiers";  // page hors dossier affichée

const taskOf = () => (view && view.live && view.live.seen ? view.live.seen.task : null);
function drawTop() {
  const c = current && current.data && current.data.case, task = taskOf(), n = c && c.verdicts;
  const said = !c ? `<b>${esc(current ? "" : pageName(steps0))}</b>` : `<b title="${esc(c.case_id)}">${esc(c.account || c.upn)}</b>${c.account ? `<span class="mut">adresse du dossier : ${esc(c.upn)}</span>` : ""}<span class="mut">${esc(c.tenant)}</span><span class="mut num">${boundHtml(c, "from_utc")} – ${boundHtml(c, "to_utc")}</span>`;
  $("#top").innerHTML = `${said}<span class="r">${task && current ? `<a class="btn task" href="#/dossier/${current.id}/demander" data-task>${esc(TASKS[task] || task)} : en cours</a>` : ""}
    <span class="mut" data-clock>${useLocal() ? "Heure locale" : "Heure UTC"}</span> <button type="button" class="btn" id="tz" title="Change toutes les dates affichées, sans rien fermer.">${useLocal() ? "Afficher l'heure UTC" : "Afficher l'heure locale"}</button></span>`;
  const lines = c ? caseLines(c.files, current.id, current.page) : "";
  let box = $("#notes [data-files]");
  if (!box) { box = document.createElement("div"); box.dataset.files = ""; $("#notes").prepend(box); }
  if (box.innerHTML !== lines) box.innerHTML = lines;
  document.title = c ? `${pageName(current.page)}, ${c.upn}` : "Ribambelle";
  return n;
}

const blocks = (files, page) => [...files].some((f) => f === BASE || (page !== "demander" && page !== "fichiers"));
let refreshSeq = 0;
// Relit …/steps pour la page affichée (après un verdict). Sans réponse, ou fichier tenu : le haut de page garde son dernier état, et le redemande.
async function refreshCase() {
  if (!current) return;
  const mine = ++refreshSeq, shown = current, last = () => mine === refreshSeq && current === shown;
  while (last()) {
    try {
      const resp = await api(`/api/cases/${shown.id}/steps`), data = await resp.json();
      if (!last()) return;
      if (!view || !blocks(heldFiles(resp), shown.page)) { shown.data = steps = data; drawRail(); drawTop(); return; }
    } catch (e) { if (!last() || (e.status && e.status < 500 && !state.held.size)) return; }
    await new Promise((r) => setTimeout(r, REFRESH_RETRY));
  }
}

// --- Rendu ---------------------------------------------------------------------------------------------------------------
const work = () => $("#work");
function plainPage(html) { work().className = "work"; work().innerHTML = html; }
function fail(e) { current = null; drawRail(); drawTop(); plainPage(`<p class="note bad">${saidHtml(e.message)}</p>`); }

function drop() { if (view) { view.token.alive = false; view.gone.abort(); } }
function saveView() {
  if (!view) return;
  const m = memory.get(view.key);
  if (m) { m.ui = view.view.snapshot(); m.scroll = work().scrollTop; }
  drop();
  view = null;
}

async function openPage(n, id, pageKey, asked) {
  const mod = PAGES[pageKey], caseId = decodeURIComponent(id), key = `${caseId}:${pageKey}`, title = pageName(pageKey);
  const known = steps && steps.case.case_id === caseId ? steps : null;
  current = { id, page: pageKey, data: known };
  drawRail();  // aussitôt : les nombres viennent avec …/steps
  drawTop();
  const base = { caseId, id, page: pageKey };
  let ask = asked;  // « ?onglet=… » : servi une fois, par la page à jour

  const show = (data, ui, updating, flash = null) => {
    drop();
    const token = { alive: true }, gone = new AbortController();
    const ctx = { ...base, work: work(), steps: current.data, updating, flash, ask: updating ? null : ask, gone: gone.signal, alive: () => token.alive && n === seq, reload, refreshCase, say: toast };
    if (!updating) ask = null;
    view = { key, token, gone, live, view: null };
    view.view = mod.render(ctx, data, ui || {});
    drawTop();
  };
  const due = (text) => { live.pending = { text: text === null && live.pending ? live.pending.text : text }; };
  // seen : ce que la page sait des tâches ; blocked : page empêchée par une tâche d'une autre fenêtre ; turn : dernière relecture demandée.
  const live = { pending: null, seen: null, loaded: false, blocked: false, turn: 0, reloading: false,
    async look() {
      const { turn, seen } = live;
      if (live.reloading) return;
      const now = await getWithin(`/api/cases/${id}/watch${live.blocked ? "?base=true" : ""}`, WATCH_WAIT);
      if (n !== seq || turn !== live.turn || seen !== live.seen) return;
      if (live.blocked && now.free) { due(null); return; }
      if (!seen) {
        if (live.loaded) due(null);
        live.seen = now;
        return;
      }
      const change = difference(seen, now);
      if (change.why === "ended" && change.task && follows(caseId, change.task)) return;  // la page suit cette tâche : elle se relit seule
      live.seen = knownNow(seen, now);
      if (change.why && !(pageKey === "demander" && change.why === "refreshed")) {
        due(`${change.text}. Page mise à jour.`);
        if (held()) refreshCase();
      } else if (change.began || change.why) {
        if (mod.began && !follows(caseId, now.task)) due(null);
        refreshCase();
      }
    },
    read: () => again(true) };
  // Relit la page ; faux si elle est à refaire : l'outil n'a pas répondu, ou un autre programme tenait un fichier qu'il lui fallait.
  async function again(guarded, text = null) {
    const turn = ++live.turn, posts = state.posts.done, last = () => n === seq && turn === live.turn;
    let got;
    try { got = await fetchAll(); }
    catch (e) {
      if (!last()) return true;
      if (view && state.held.size) { say(WAITING); return false; }
      if (!e.status || e.status >= 500) return false;
      watch(null);
      drop();
      view = null;
      fail(e);
      return true;
    }
    if (!last()) return true;
    if (guarded && (held() || posts !== state.posts.done)) return true;
    if (!guarded && state.posts.open) return true;  // un autre verdict s'enregistre : sa propre relecture suit
    if (got.data.status === "rejected" && !got.data.reason.status) return false;
    if (view && blocks(got.held, pageKey)) { say(WAITING); return false; }
    const said = guarded ? live.pending && live.pending.text : text;
    apply(got);
    if (guarded) settle(said); else say(said);
    return true;
  }
  async function fetchAll() {
    const found = state.held = new Set(), before = view;
    const look = () => getJSON(`/api/cases/${id}/watch${before ? "?base=true" : ""}`).catch(() => null);
    let seen = await look();
    if (before && seen && !seen.free) {  // base prise, peut-être un instant : on regarde deux fois
      await new Promise((r) => setTimeout(r, 500));
      seen = await look();
      if (view === before && seen && !seen.free) say(WAITING);
    }
    const loaded = Promise.allSettled([mod.load(base)]);
    let data = await getJSON(`/api/cases/${id}/steps`);
    if (data.case.files.upgrading && n === seq && !(view && blocks(found, pageKey))) { current.data = steps = data; drawTop(); }
    const [page] = await loaded;
    if (data.case.files.upgrading) {
      while (data.case.files.upgrading && n === seq) {
        data = await getJSON(`/api/cases/${id}/steps`);
        if (data.case.files.upgrading) await new Promise((r) => setTimeout(r, 500));
      }
      const after = await getJSON(`/api/cases/${id}/watch`).catch(() => null);
      if (seen && after) seen = { ...seen, built: after.built };
    }
    return { steps: data, data: page, seen, held: found };
  }
  function apply({ steps: fresh, data, seen }) {
    live.seen = seen;
    live.loaded = true;
    live.pending = null;
    live.blocked = waitsForTask(fresh.case.files) || (data.status === "rejected" && /La page s'affichera quand elle sera libre/.test(data.reason.message));
    current.data = steps = fresh;
    drawRail();
    const lost = mod.needsBase === false ? null : lostBase(fresh.case.files);
    if (lost || data.status === "rejected") {  // la raison à la place du contenu, le reste gardé
      saveView();
      plainPage(headHtml(title) + (lost ? "" : `<p class="note bad">${saidHtml(data.reason.message)}</p>`));
      drawTop();
      return;
    }
    const ui = view ? view.view.snapshot() : (memory.get(key) || {}).ui;
    const scroll = work().scrollTop, back = keepField($(".page"));
    show(data.value, ui, false);
    work().scrollTop = scroll;
    back();
    memory.set(key, { data: data.value, ui: null, scroll: 0 });
  }
  // Relecture que la page demande (verdict, fin d'une demande qu'elle suit) ; à refaire, elle devient une relecture due comme les autres.
  async function reload(text = null) {
    const turn = live.turn + 1;
    live.pending = null;
    live.reloading = true;
    const done = await again(false, text);
    if (turn !== live.turn) return;
    if (!done) live.pending = { text };
    live.reloading = false;
  }
  watch(live);

  const mem = memory.get(key);
  if (mem) {
    show(mem.data, mem.ui, true);
    work().scrollTop = mem.scroll;
  } else plainPage(`${headHtml(title)}<p class="mut" data-loading>Chargement…</p>`);
  // Un geste enregistré pendant cette lecture, sur la version en mémoire : ce qui a été lu avant lui le défairait à l'écran. Il est relu.
  let got, posts;
  for (let tries = 0; tries < 5; tries += 1) {
    posts = state.posts.done;
    got = await fetchAll();
    if (n !== seq) return;
    if (posts === state.posts.done && !state.posts.open) break;
  }
  apply(got);
  say("");
}

// Accueil et réglages : la liste des dossiers suit les tâches de tous les dossiers.
const NONE = { task: null, log: null, refreshed: 0, ended: null, built: null };
function homeWatch(n, seen, read) {
  const live = { pending: null,
    async look() {
      const now = await getWithin("/api/watch", WATCH_WAIT);
      if (n !== seq) return;
      if (!seen) live.pending = { text: null };
      if (seen) {
        for (const [id, one] of Object.entries(now)) {
          const change = difference(seen[id] || { ...NONE, ended: one.ended, built: one.built }, one);
          if (change.why || change.began) live.pending = { text: change.why ? `${change.text}. Liste mise à jour.` : (live.pending && live.pending.text) || null };
        }
      }
      seen = Object.fromEntries(Object.entries(now).map(([id, s]) => [id, seen && seen[id] ? knownNow(seen[id], s) : s]));
    },
    async read() {
      const { pending } = live;
      const done = await read();
      if (n !== seq || held()) return true;
      if (live.pending === pending) live.pending = null;
      done();
      settle(pending.text);
      return true;
    } };
  return live;
}

const paramsOf = (text) => (text ? Object.fromEntries(new URLSearchParams(text)) : null);
async function render() {
  const n = ++seq;
  navCtrl.abort();
  navCtrl = new AbortController();
  setNavSignal(navCtrl.signal);
  saveView();
  watch(null);
  say("");
  Object.assign(work(), { onclick: null, onchange: null, onsubmit: null });  // gestes de « Réglages »
  const [, path, query] = (location.hash || "#/").match(/^#?([^?]*)(?:\?(.*))?/s);
  const opened = path.match(/^\/dossier\/([^/]+)(?:\/([^/]+))?/);
  if (!opened || (current && current.id !== opened[1])) { current = null; $("#notes").innerHTML = ""; }
  try {
    if (opened) {
      const [, id, page] = opened;
      if (page === "entra") { location.replace(`#/dossier/${id}/changements?onglet=entra${query ? `&${query}` : ""}`); return; }  // l'ancienne page, devenue un onglet
      if (!page || !PAGES[page]) {  // un dossier s'ouvre sur Synthèse, ou là où l'on demande si rien n'y a jamais été lu
        plainPage(`<p class="mut" data-loading>Chargement…</p>`);
        const data = await getJSON(`/api/cases/${id}/steps`);
        if (n !== seq) return;
        steps = data;
        location.replace(`#/dossier/${id}/${data.counts.read ? "synthese" : "demander"}`);
        return;
      }
      await openPage(n, id, page, paramsOf(query));
      return;
    }
    steps0 = path === "/reglages" ? "reglages" : "dossiers";
    drawRail();
    drawTop();
    plainPage(`<p class="mut" data-loading>Chargement…</p>`);
    const seen = steps0 === "dossiers" ? await getJSON("/api/watch").catch(() => null) : null;
    const { read } = await PAGES[steps0].show({ work: work(), alive: () => n === seq, say: toast, theme: applyTheme, clock: drawTop }) || {};
    if (n === seq && read) watch(homeWatch(n, seen, read));
  } catch (e) {
    if (n !== seq || e.name === "AbortError") return;
    fail(e);
  }
}

// --- Préférences -----------------------------------------------------------------------------------------------------------
export function applyTheme(choice) {
  save(THEME_KEY, choice);
  if (choice === "light" || choice === "dark") document.documentElement.dataset.theme = choice;
  else delete document.documentElement.dataset.theme;
}
function setup() {
  const stored = load(THEME_KEY, "auto");
  applyTheme(["auto", "light", "dark"].includes(stored) ? stored : "auto");
  window.addEventListener("hashchange", () => render());
  document.addEventListener("click", (ev) => {
    if (ev.target.matches('input[type="date"]')) { try { ev.target.showPicker(); } catch (_) { /* refusé : l'icône et le clavier restent */ } }
    if (ev.target.closest("#tz")) { setLocal(!useLocal()); drawTop(); $("#tz").focus(); }
    const link = ev.target.closest("a[href*='?']");
    if (link && link.getAttribute("href") === location.hash) render();  // même lien une seconde fois : l'adresse ne change pas
  });
}
setup();
getJSON("/api/config").then((c) => { state.config = c; MOTS.etiquettes = { ...c.etiquettes, ...MOTS.etiquettes }; }).catch(() => {}).finally(() => render());
