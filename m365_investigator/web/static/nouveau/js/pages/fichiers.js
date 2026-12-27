// Fichiers du dossier (F-168 à F-171) : chaque fichier reçu est comparé à son empreinte. Les trois actions n'agissent que sur ce dossier : aucune demande
// ne part, ni vers le client ni vers un service.
import { esc, getJSON } from "../api.js";
import { fmtTs, saidHtml } from "../dates.js";
import { BASE } from "../files.js";
import { MOTS, pageName } from "../mots.js";
import { headHtml } from "../page.js";
import { confirmed } from "../taches.js";

const STATES = { absent: "Absent", blocked: "Bloqué par un autre programme", invalid: "Contenu invalide", modified: "Modifié depuis sa lecture", unreadable: "Lecture impossible" };
const ACTIONS = { repair: ["Remettre la copie de secours", "repair"], accept: ["Continuer sans ce fichier", "accept"], update: ["Mettre ce dossier à jour", "update"] };
const many = (n, one, more) => `${n} ${n > 1 ? more : one}`;

export default {
  needsBase: false,
  load: async (c) => { const [files, summary] = await Promise.all([getJSON(`/api/cases/${c.id}/files`), getJSON(`/api/cases/${c.id}`)]); return { files, busy: summary.locked || summary.job_state === "running" }; },
  render(ctx, { files, busy }) {
    ctx.work.className = "work";
    const { problems, update } = files, n = files.n_sources, sources = problems.filter((p) => p.kind === "source").length, lost = problems.some((p) => p.path === BASE);
    const act = (p, i) => { const can = p.action && !(p.action === "update" && !update.possible); return can ? `<p class="buttons"><button type="button" class="btn" data-act="${i}"${busy || ctx.updating ? ` disabled title="Une demande est en cours sur ce dossier."` : ""}>${ACTIONS[p.action][0]}</button></p>` : ""; };
    const head = headHtml(pageName("fichiers"), "Les fichiers reçus sont-ils encore ceux que Microsoft a donnés ?");
    if (!n && !problems.length && !update.stale) ctx.work.innerHTML = `${head}<p>Aucun fichier : rien n'a encore été lu dans ce dossier.</p>`;
    else {
      ctx.work.innerHTML = `${head}${problems.length || update.stale ? `<p>${many(n, "fichier reçu", "fichiers reçus")} de Microsoft, ${sources ? `tous conformes sauf ${sources > 1 ? `ces ${sources}` : "celui-ci"}` : n > 1 ? "tous conformes" : "conforme"}.</p>` : `<p data-all-good>${many(n, "fichier reçu de Microsoft, conforme", "fichiers reçus de Microsoft, tous conformes")} à sa lecture.</p>`}
        ${update.stale && !lost ? `<div class="note bad next" data-stale><p>Ce dossier n'est pas à jour : des données déjà reçues ne sont pas affichées.${update.file ? ` Fichier en cause : <span class="mono">${esc(update.file)}</span> (${esc(update.reason)}).` : ""}</p>${update.cause ? `<p>${saidHtml(`Il n'a pas pu être mis à jour : ${update.cause}.`)}</p>` : ""}${
          update.possible ? `<p class="buttons"><button type="button" class="btn go" data-act="base"${busy || ctx.updating ? " disabled" : ""}>Mettre ce dossier à jour</button></p><p class="mut">Sans aucune demande, ni au client ni à un service.</p>` : `<p>${saidHtml(update.refusal || "")}</p>`}</div>` : ""}
        ${problems.length ? `<table class="simple next"><thead><tr><th>Fichier</th><th>État</th><th>Contenu</th><th>Que faire</th></tr></thead><tbody>${problems.map((p, i) => `<tr data-file="${esc(p.path)}"><td class="mono">${esc(p.path)}</td>
          <td><span class="tag ${p.accepted_utc || p.state === "modified" ? "no" : "bad"}">${esc(STATES[p.state] || p.reason)}</span>${p.accepted_utc ? `<div>Perdu ; continué sans lui le ${fmtTs(p.accepted_utc)}</div>` : ""}</td>
          <td>${p.source ? `${esc(MOTS.fichiers_de[p.source] || MOTS.sources[p.source] || p.source)}` : "fichier de l'outil"}</td><td>${saidHtml(p.action === "update" && !update.possible ? update.refusal || "" : p.advice || "")}${act(p, i)}</td></tr>`).join("")}</tbody></table>` : ""}<div class="next" data-area></div>`;
    }
    ctx.work.addEventListener("click", (ev) => {
      const b = ev.target.closest("[data-act]");
      if (!b) return;
      const p = b.dataset.act === "base" ? { action: "update", path: "" } : problems[+b.dataset.act], all = [...ctx.work.querySelectorAll("[data-act]")];
      for (const x of all) x.disabled = true;
      confirmed({ area: ctx.work.querySelector("[data-area]"), url: `/api/cases/${ctx.id}/files/${ACTIONS[p.action][1]}`, body: { path: p.path }, go: ACTIONS[p.action][0], alive: ctx.alive,
        settled: (issue) => { if (issue !== "started" && ctx.alive()) for (const x of all) x.disabled = false; }, started: (res) => ctx.reload(res.text) });
    }, { signal: ctx.gone });
    return { snapshot: () => ({}) };
  },
};
