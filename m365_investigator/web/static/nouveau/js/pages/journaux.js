// Journaux actifs (F-050, F-051, F-053) : le client enregistrait-il ces événements ? Un journal coupé reste vide, et son silence ne prouve rien.
import { esc, getJSON } from "../api.js";
import { fmtTs, minuteHtml, minutesHtml, phraseMinutesHtml, saidHtml } from "../dates.js";
import { pageName } from "../mots.js";
import { askLink, headHtml } from "../page.js";

const TONES = { "journalisé": "no", "constaté": "no", "non garanti": "todo", "non journalisé": "bad", "non lu": "no" };
const NAMES = { "journalisé": "Enregistré", "constaté": "Vu dans les données", "non garanti": "Pas garanti", "non journalisé": "Pas enregistré", "non lu": "Pas lu" };
const ALERT = ["deleted", "suspended", "lockedout"];
const NA = `<span class="na">non disponible</span>`;
const many = (n, one, more) => `${n} ${n > 1 ? more : one}`;
const code = (part) => esc(part).replace(/`([^`]+)`/g, `<span class="mono">$1</span>`);
const status = (s) => (s ? (ALERT.includes(String(s).trim().toLowerCase()) ? `<span class="tag bad">${esc(s)}</span>` : esc(s)) : "");
const val = (v) => (v === null || v === undefined || v === "" ? NA : esc(v));

export default {
  needsBase: false,
  load: (c) => getJSON(`/api/cases/${c.id}/collection`),
  render(ctx, d, ui) {
    ctx.work.className = "work";
    const j = d.journals, lic = d.account_licenses;
    const head = headHtml(pageName("journaux"), "Le client enregistrait-il ces événements ? Un journal coupé reste vide.");
    if (!d.report || !j) {
      ctx.work.innerHTML = `${head}<p>Pas encore demandé : ${askLink(ctx.id, "", "demander les données du compte")}.</p>`;
      return { snapshot: () => ({}) };
    }
    // Le serveur écrit « journal : état, raison » : l'état a son mot ici, la raison reste.
    const why = (r) => r.text.slice(`${r.journal} : ${r.state}`.length).replace(/^[\s,;:.—-]+/, "");
    const cap = (t) => (t ? t[0].toLocaleUpperCase("fr") + t.slice(1) : "");
    const rows = j.rows.map((r) => `<tr data-journal="${esc(r.journal)}"><td><b>${esc(r.journal)}</b></td><td><span class="tag ${TONES[r.state]}">${esc(NAMES[r.state] || r.state)}</span></td>
      <td>${phraseMinutesHtml(cap(why(r)), code)}${r.cuts.map((c, i) => `<div class="cut" data-cut>${minutesHtml(c, r.cut_dates[i], code)}</div>`).join("")}${r.since.map((t) => `<div>${saidHtml(t)}</div>`).join("")}</td></tr>`).join("");
    const plans = lic.rows.map((r) => `<tr><td>${val(r.plan)}</td><td>${val(r.license)}</td><td>${val(r.service)}</td><td>${[r.disabled ? `<span class="tag no">désactivé pour ce compte</span>` : "", status(r.status)].join(" ").trim() || NA}</td><td>${fmtTs(r.assigned_utc)}</td></tr>`).join("");
    const tenant = lic.tenant.map((r) => `<tr><td>${esc(r.license)}</td><td>${status(r.status) || NA}</td></tr>`).join("");
    const said = lic.n_licenses || lic.n_plans ? `${many(lic.n_licenses, "licence", "licences")}, ${many(lic.n_plans, "plan", "plans")}` : lic.reason ? "pas lues" : "aucune licence";
    const hint = (t) => (t ? `<p class="mut">${saidHtml(t)}</p>` : "");
    ctx.work.innerHTML = `${head}<table class="simple"><thead><tr><th>Journal</th><th>État</th><th>Pourquoi</th></tr></thead><tbody>${rows}</tbody></table>
      ${d.no_cut ? `<p class="after" data-no-cut>${saidHtml(d.no_cut)}</p>` : ""}<p class="mut after" data-read>${j.read_utc ? `Réglages lus le ${minuteHtml(j.read_utc)}.` : saidHtml(j.never)} ${saidHtml(j.limits)}</p>
      <details class="next" data-licenses${ui.open ? " open" : ""}><summary><b>Voir les licences</b> : ${esc(said)}</summary>
      <h3 class="after">Le compte</h3>${lic.no_license ? `<p class="mut">Aucune licence.</p>` : ""}${hint(lic.reason)}${plans ? `<table class="simple"><thead><tr><th>Plan</th><th>Licence</th><th>Service</th><th>État</th><th>Attribué le</th></tr></thead><tbody>${plans}</tbody></table>` : ""}
      <h3 class="after">Le client</h3>${(lic.reason || "").includes(lic.tenant_reason) ? "" : hint(lic.tenant_reason)}${tenant ? `<table class="simple"><thead><tr><th>Licence</th><th>État</th></tr></thead><tbody>${tenant}</tbody></table>` : ""}</details>`;
    return { snapshot: () => ({ open: Boolean(ctx.work.querySelector("[data-licenses][open]")) }) };
  },
};
