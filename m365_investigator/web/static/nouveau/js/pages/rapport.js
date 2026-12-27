// Rapport (F-165 à F-167) : tout le dossier en un fichier Excel ou PDF. Le serveur le fait, le navigateur le télécharge, l'outil n'en garde pas de copie.
// Choix et résultat restent par dossier, hors de la page : elle se relit à la fin de toute tâche, et « Anonymisé » décoché sans un mot ferait sortir un
// rapport en clair. Les dates du résultat sont gardées telles quelles et suivent l'heure choisie à l'affichage.
import { esc, postJSON } from "../api.js";
import { readable, saveFiles } from "../copies.js";
import { filedHtml, saidHtml } from "../dates.js";
import { LABELS, pageName } from "../mots.js";
import { headHtml } from "../page.js";

const LEVELS = [["journaux", "Journaux du compte", "connexions, audit unifié et audit Entra, sans aucune analyse"], ["analyse", "Journaux et analyse", "avec les sessions, les changements du compte, ce qui est sorti et les verdicts du moment"],
  ["tout", "Tout", "avec la façon dont les données ont été lues, leurs enregistrements et ce qui manque"]];
const cases = new Map();
const stateOf = (caseId) => { if (!cases.has(caseId)) cases.set(caseId, { choice: { level: "analyse", format: "xlsx", layout: "outil", anonymized: false }, busy: false, result: null, draw: null }); return cases.get(caseId); };

function resultHtml(r) {
  if (!r) return "";
  if (r.error) return `<p class="note bad">${esc(r.error)}</p>`;
  if (r.warning) return `<div class="note"><p>${saidHtml(r.warning)}</p><p class="buttons"><button type="button" class="btn" data-force>Créer quand même</button></p></div>`;
  const list = (ls) => ls.map((t) => `<p>${filedHtml(t)}</p>`).join("");
  return `<p>Rapport créé : <b>${esc(r.files.join(", "))}</b></p>${r.missing.length ? `<div class="note" data-missing><p>Il manque des données à ce dossier. À ce niveau, le rapport ne le dit pas : signalez-le à son lecteur.</p>${list(r.missing)}</div>` : ""}
    ${r.kept.length ? `<div class="next" data-kept><h3>Ce que Microsoft n'avait plus</h3>${list(r.kept)}</div>` : ""}${r.notices.length ? `<div class="note next" data-notices>${r.notices.map((t) => `<p>${saidHtml(t)}</p>`).join("")}</div>` : ""}`;
}

export default {
  load: async () => ({}),
  render(ctx) {
    const mine = stateOf(ctx.caseId), { choice } = mine, keep = readable(ctx.caseId, "rapport");
    ctx.work.className = "work";
    const radio = (name, value, html) => `<label><input type="radio" name="${name}" value="${esc(value)}"${choice[name] === value ? " checked" : ""}> ${html}</label>`;
    ctx.work.innerHTML = `${headHtml(pageName("rapport"), "Tout le dossier en un seul fichier")}<div class="form"><fieldset><legend>Contenu</legend>${LEVELS.map(([k, name, said]) => radio("level", k, `<span><b>${name}</b> <span class="mut">${said}</span></span>`)).join("")}</fieldset>
      <fieldset><legend>Fichier</legend>${radio("format", "xlsx", "Excel")}${radio("format", "pdf", "PDF")}<label data-layout><span>Mise en forme</span> <select name="layout">${Object.entries(LABELS.LAYOUTS).map(([k, t]) => `<option value="${esc(k)}"${choice.layout === k ? " selected" : ""}>${esc(t)}</option>`).join("")}</select></label>
      <label><input type="checkbox" name="anonymized"${choice.anonymized ? " checked" : ""}> Anonymisé : les noms, les adresses et les IP deviennent des codes</label></fieldset>
      <div data-readable-box>${keep.html()}<p class="mut">Ce que vous laissez lisible l'est pour qui reçoit le rapport.</p></div>
      <p class="buttons"><button type="button" class="btn go" data-report>Créer le rapport</button></p><div role="status" data-result></div></div>`;
    const btn = ctx.work.querySelector("[data-report]"), out = ctx.work.querySelector("[data-result]");
    const draw = mine.draw = () => {
      if (!btn.isConnected) return;
      ctx.work.querySelector("[data-layout]").hidden = choice.format === "pdf";
      ctx.work.querySelector("[data-readable-box]").hidden = !choice.anonymized;
      btn.disabled = mine.busy;
      btn.title = mine.busy ? "Un rapport est en cours de création." : "";
      out.innerHTML = mine.busy ? `<p>Rapport en cours de création. Un gros dossier en PDF peut prendre une minute ou plus.</p>` : resultHtml(mine.result);
    };
    async function create(asked, force) {
      if (mine.busy) return;
      mine.busy = true;
      mine.draw();
      try {
        const res = await postJSON(`/api/cases/${ctx.id}/report`, { ...asked, force });
        if (res.warning) mine.result = { warning: res.warning, asked };
        else { saveFiles(res.files); mine.result = { files: res.files.map((f) => f.name), missing: res.missing, kept: res.kept, notices: res.notices }; }
      } catch (e) { mine.result = { error: e.message }; }
      mine.busy = false;
      mine.draw();
    }
    ctx.work.addEventListener("click", (ev) => {
      if (ev.target.closest("[data-report]")) create({ ...choice, keep_clear: choice.anonymized ? keep.get() : [] }, false);
      else if (ev.target.closest("[data-force]")) create(mine.result.asked, true);
    }, { signal: ctx.gone });
    ctx.work.addEventListener("change", (ev) => {
      const { name, value, checked, dataset } = ev.target;
      if (dataset.readable) { keep.set(dataset.readable, checked); return; }
      if (!(name in choice)) return;
      choice[name] = name === "anonymized" ? checked : value;
      draw();
    }, { signal: ctx.gone });
    draw();
    return { snapshot: () => ({}) };
  },
};
