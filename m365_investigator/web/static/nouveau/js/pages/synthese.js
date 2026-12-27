// Synthèse : six questions sur ce que l'attaquant a fait, d'après les verdicts ; dessous, ce qui reste à juger, puis ce
// qui manque. Le serveur calcule tout (summary.py) ; un verdict donné ici retire l'élément de la liste aussitôt.
import { esc, getJSON } from "../api.js";
import { dateColumn, flagsColumn } from "../colonnes.js";
import { countryText } from "../countries.js";
import { minutesHtml, saidHtml, shortHtml } from "../dates.js";
import { cap, opName } from "../mots.js";
import { askLink, envOf, headHtml, noticeHtml, blockHtml, readEnv } from "../page.js";
import { sessionDetail } from "../session.js";
import { createTable } from "../table.js";
import { judge, verdictHtml } from "../verdicts.js";
import { appDetail } from "./applications.js";
import { itemDetail } from "./changements.js";
import { sentDetail } from "./sorties.js";

const FIRST = 10;
const SEE = { presence: "Voir ses sessions", entry: "Voir le point d'entrée", client: "Voir les sessions", kept: "Voir les changements du compte", read: "Voir les données sorties", sent: "Voir les mails envoyés" };
const many = (n, one, more) => `${n} ${n > 1 ? more : one}`;

// Une question : son titre et son lien, une ligne par fait, puis ce qui a été cherché et pas trouvé.
function questionHtml(q, id) {
  const partly = q.partly ? ", lu en partie" : "";
  const link = `<a href="#/dossier/${esc(id)}/${q.page}${q.query ? `?${esc(q.query)}` : ""}" data-see>${SEE[q.key]}</a>${q.partly ? ` <span class="mut">ou</span> ${askLink(id, q.ask, "demander ce qui manque")}` : ""}`;
  const plain = q.state === "unread" ? `Pas encore lu : ${askLink(id, q.ask, "demander ces données")}.` : q.state === "nothing" ? `Rien trouvé${partly}.` : null;
  const facts = plain ? `<tr><td></td><td colspan="2">${plain}</td></tr>` : q.facts.map((f) => { const said = minutesHtml(f.text, f.text_dates), waits = /^Pas encore jugé/.test(f.text);
    return `<tr${f.bad ? ` class="bad"` : ""}><td class="num">${f.ts ? shortHtml(f.ts) : ""}</td><td class="big">${f.bad ? `<span class="tag bad">${said}</span>` : waits ? `<a href="#/dossier/${esc(id)}/synthese?voir=juger" class="tag todo">${said}</a>` : said}</td><td>${minutesHtml(f.detail, f.detail_dates)}</td></tr>`; }).join("");
  return `<tbody data-story="${q.key}"><tr class="q"><th colspan="2" scope="rowgroup"><h2>${esc(q.title)}</h2></th><td>${link}</td></tr>${facts}${q.missed.length ? `<tr class="miss"><td></td><td>Cherché, pas trouvé</td><td>${esc(q.missed.join(" ; "))}</td></tr>` : ""}</tbody>`;
}

// Élément à juger : ce que sa ligne dit, et le détail de sa page.
const isSession = (w) => w.key.startsWith("s:");
const titleOf = (w) => (isSession(w) ? "Session" : w.page === "applications" ? `Application « ${w.operation} »` : cap(opName(w.operation)) || "Élément");
const whatOf = (w) => (isSession(w) ? [w.countries && countryText(w.countries, w.n_signins), w.ip].filter(Boolean).join(", ") : w.row ? w.row.what : w.page === "applications" ? "Cherchée, et pas encore jugée" : w.detail || "");
const whoOf = (w) => (isSession(w) ? many(w.n_signins, "connexion", "connexions") : w.row ? w.row.who : "");
const pageLink = (w, id) => `#/dossier/${esc(id)}/${w.page}?${w.tab ? `onglet=${encodeURIComponent(w.tab === "shared" ? "sharing" : w.tab)}&` : ""}ligne=${encodeURIComponent(w.open)}`;
const apps = new Map();  // applications d'un dossier, lues à la première ouverte
function lazyApp(ctx, w) {
  const el = document.createElement("div");
  el.innerHTML = `<p class="mut">Chargement…</p>`;
  if (!apps.has(ctx.caseId)) apps.set(ctx.caseId, getJSON(`/api/cases/${ctx.id}/applications`));
  apps.get(ctx.caseId).then((data) => { const a = data.apps.find((x) => x.item_key === w.open); el.replaceChildren(...(a ? appDetail(ctx, a).sections().map((s) => (typeof s === "string" ? Object.assign(document.createElement("div"), { innerHTML: s }) : s)) : [document.createTextNode("Application introuvable.")])); },
    (e) => { apps.delete(ctx.caseId); if (e.name !== "AbortError") el.innerHTML = `<p class="note bad">${esc(e.message)}</p>`; });
  return el;
}
function waitingDetail(ctx, env, w) {
  if (isSession(w)) return sessionDetail(ctx, env, w.open, { ip: w.ip, countries: w.countries, n_signins: w.n_signins, flags: w.flags, malicious: null });
  if (w.page === "applications") return { sig: w.key, sections: () => [lazyApp(ctx, w)] };
  return w.page === "sorties" ? sentDetail(ctx, env, w.row) : itemDetail(ctx, env, w.row);
}

export default {
  async load(c) {
    const [data, env] = await Promise.all([getJSON(`/api/cases/${c.id}/summary`), readEnv(c)]);
    apps.delete(c.caseId);
    return { ...data, env };
  },
  render(ctx, data, ui) {
    const work = ctx.work, id = ctx.id, env = envOf(ctx, data.env);
    work.className = "work";
    let every = Boolean(ui.every);
    const none = !data.malicious;
    const from = `D'après ${many(data.malicious, "la session", "sessions").replace(/^1 /, "").replace(/^(\d+) /, "les $1 ")}${data.judged ? ` et ${data.judged > 1 ? `les ${data.judged} changements` : "le changement"}` : ""} que vous avez jugé${data.malicious + data.judged > 1 ? "s" : "e"} ${data.malicious + data.judged > 1 ? "malveillants" : "malveillante"}`;
    work.innerHTML = `${headHtml("Ce que l'attaquant a fait", none ? "" : from)}${none
      ? `<p>Aucune session jugée malveillante pour l'instant. <a href="#/dossier/${esc(id)}/sessions">Voir les sessions</a></p>` : `<table class="t story">${data.story.map((q) => questionHtml(q, id)).join("")}</table>`}
      <section data-queue></section><div data-missing></div>`;
    const queue = work.querySelector("[data-queue]"), missing = work.querySelector("[data-missing]");
    queue.innerHTML = `<h2></h2><div data-slot></div><p class="buttons"><button type="button" class="btn" data-every></button></p>`;
    const table = createTable({ id: "a_juger", label: "Reste à juger", rows: [], rowKey: (w) => w.key, dateKey: "ts_utc", ui: ui.table || null, tone: () => "todo", emptyText: "Tout ce qui est signalé est jugé.",
      columns: [dateColumn("ts_utc", "Date"), { key: "operation", label: "Élément", op: true, html: (w) => esc(titleOf(w)), text: titleOf, value: titleOf }, { key: "what", label: "Quoi", strong: true, html: (w) => esc(whatOf(w)), text: whatOf, value: whatOf }, { key: "who", label: "Avec qui, où", soft: true, html: (w) => esc(whoOf(w)), text: whoOf, value: whoOf },
        { ...flagsColumn(), html: (w) => flagsColumn().html(w) || `<span class="mut">${w.page === "sorties" ? "accès externe, ou export" : ""}</span>` }, { key: "page", label: "Page", sortable: false, html: (w) => `<a href="${pageLink(w, id)}">Voir dans sa page</a>`, text: () => "" },
        { key: "malicious", label: "Verdict", sortable: false, html: (w) => verdictHtml(null, w.key), text: () => "" }],
      detail: (w) => waitingDetail(ctx, env, w) });
    queue.querySelector("[data-slot]").append(table.el);
    env.onReputation = () => table.redraw();
    const toMissing = () => { const at = { manques: missing, juger: queue }[ctx.ask && ctx.ask.voir]; if (at) at.scrollIntoView({ block: "start" }); };

    function drawQueue() {
      const left = data.waiting, more = left.length - FIRST, b = queue.querySelector("[data-every]");
      queue.querySelector("h2").innerHTML = `Reste à juger${left.length ? ` <span class="tag todo">${left.length}</span>` : ""}`;
      table.setRows(every ? left : left.slice(0, FIRST));
      b.parentElement.hidden = more <= 0;
      b.textContent = every ? `Revenir aux ${FIRST} premiers` : more > 1 ? `Voir les ${more} autres` : "Voir le dernier";
    }
    const asks = [...data.asks.map((t) => noticeHtml(t, id)), ...(data.older || []).map(saidHtml)];
    const kept = data.kept.map((t) => minutesHtml(t.text, t.dates, saidHtml));
    // Les limites de toutes les pages demandent de les calculer toutes : elles arrivent après le reste, et restent en mémoire avec lui.
    const drawMissing = () => { const limits = [...kept, ...(data.limits || []).map((t) => noticeHtml(t, id))]; missing.innerHTML = `<h2>Données manquantes</h2>${asks.length ? `<div class="note" data-asks>${asks.map((t) => blockHtml(t)).join("")}<p>${askLink(id, "", "Demander ce qui manque")}</p></div>` : ""}${
      limits.length ? `<div data-limits>${limits.map((t) => blockHtml(t, "mut")).join("")}</div>` : ""}${data.limits ? asks.length || limits.length ? "" : `<p class="mut">Rien ne manque.</p>` : `<p class="mut" data-limits-wait>Limites des journaux et fichiers perdus : lecture en cours…</p>`}`; };
    drawMissing();
    if (!data.limits && !ctx.updating) getJSON(`/api/cases/${id}/limits`).then((found) => { data.limits = found.limits; if (ctx.alive()) { drawMissing(); toMissing(); } }, () => { if (ctx.alive()) { const el = missing.querySelector("[data-limits-wait]"); if (el) el.textContent = "Limites des journaux et fichiers perdus : pas lues. Rouvrez la page pour réessayer."; } });
    drawQueue();

    work.addEventListener("click", (ev) => {
      const b = ev.target.closest("button");
      if (!b) return;
      if (b.dataset.every !== undefined) { every = !every; drawQueue(); return; }
      if (!b.dataset.v) return;
      const at = data.waiting.findIndex((w) => w.key === b.dataset.of), taken = data.waiting[at];
      judge(b, id, { say: ctx.say, set(key, value) {
        // Refusé : l'élément revient à sa place.
        if (value === null) { if (!data.waiting.includes(taken)) data.waiting.splice(at, 0, taken); } else data.waiting = data.waiting.filter((w) => w.key !== key);
        if (ctx.alive()) { drawQueue(); const all = [...table.el.querySelectorAll(":scope > table > tbody > tr[data-i]")], next = all[Math.min(at, all.length - 1)]; if (next) next.querySelector("[data-v]").focus({ preventScroll: true }); }
      }, done: () => { if (ctx.alive()) ctx.reload(); } });
    }, { signal: ctx.gone });
    toMissing();
    return { snapshot: () => ({ every, table: table.getState() }) };
  },
};
