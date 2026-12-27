// Droits chez le client : ce que l'outil peut lire, et ce qu'il laisse derrière lui. Rien ne se change d'ici.
import { esc, getJSON } from "../api.js";
import { fmtTs, saidHtml, shortHtml } from "../dates.js";
import { pageName } from "../mots.js";
import { headHtml } from "../page.js";

const TONE = { "Accordé": "no", "Pas encore demandé": "no", "Refusé": "bad", "Demandé, en échec": "bad" };
const RESULTS = { read: "résultat lu", unread: "créée, résultat pas lu", failed: "créée, résultat pas lu" };
const many = (n, one, more) => `${n} ${n > 1 ? more : one}`;

export default {
  needsBase: false,
  load: (c) => getJSON(`/api/cases/${c.id}/rights`),
  render(ctx, d) {
    ctx.work.className = "work";
    const { searches, audit } = d.left;
    ctx.work.innerHTML = `${headHtml(pageName("droits"), "Ce que l'outil a le droit de lire, et ce qu'il laisse derrière lui")}
      <p class="wide">L'outil ne demande que des droits de lecture. ${d.account ? `Ils sont accordés au compte <b>${esc(d.account)}</b> seul` : "Ils sont accordés au seul compte qui se connecte"}, si la case « Consentir au nom de votre organisation » reste décochée.</p>
      <table class="simple"><thead><tr><th>À quoi il sert</th><th>Nom chez Microsoft</th><th>Rôle que le compte doit avoir</th><th>État</th></tr></thead><tbody>${d.rights.map((r) =>
      `<tr data-right="${esc(r.scope)}"><td>${esc(r.purpose)}</td><td class="mono">${esc(r.scope)}</td><td>${esc(r.role)}</td><td><span class="tag ${TONE[r.state] || "todo"}">${esc(r.state)}</span></td></tr>`).join("")}</tbody></table>
      <h2 class="next">Ce qui reste chez le client</h2>
      <ul class="wide"><li><b>L'application « ${esc(d.application.name)} »</b> (<span class="mono">${esc(d.application.id)}</span>), une application de Microsoft, ajoutée au tenant si elle n'y était pas. L'outil n'en enregistre aucune à lui.</li>
      <li><b>L'autorisation donnée à ce compte.</b> ${saidHtml(d.consent_note)}</li>
      <li><b>Des recherches Purview</b>, visibles des administrateurs. Microsoft ne permet pas de les annuler une fois parties. ${searches.length ? "" : "Aucune pour ce dossier."}</li>
      <li><b>Des lignes dans son audit Entra</b> : la création de l'application et de l'autorisation s'y voit. ${audit.length ? "" : "Aucune trouvée pour ce dossier."}</li></ul>
      ${searches.length ? `<h3 class="next">${many(searches.length, "recherche Purview", "recherches Purview")}</h3><table class="simple" data-searches><thead><tr><th>Créée le</th><th>Nom</th><th>Identifiant</th><th>Résultat</th></tr></thead><tbody>${searches.map((q) =>
      `<tr><td>${shortHtml(q.created_utc)}</td><td class="mono">${esc(q.displayName || "")}</td><td class="mono">${esc(q.id || "")}</td><td>${esc(RESULTS[q.result] || "")}</td></tr>`).join("")}</tbody></table>` : ""}
      ${audit.length ? `<h3 class="next">Lignes trouvées dans son audit Entra</h3><table class="simple"><thead><tr><th>Date</th><th>Action</th><th>Sur quoi</th><th>Note</th></tr></thead><tbody>${audit.map((i) =>
      `<tr><td>${fmtTs(i.activity_utc)}</td><td>${esc(i.activity || "")}</td><td>${esc(i.target || "")}</td><td>${esc(i.note || "")}</td></tr>`).join("")}</tbody></table>` : ""}`;
    return { snapshot: () => ({}) };
  },
};
