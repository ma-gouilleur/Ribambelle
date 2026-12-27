// Tous les dossiers (F-001 à F-005, F-171) : la liste, où en est chacun, la création et le téléchargement.
import { api, download, esc, getJSON, postJSON } from "../api.js";
import { fmtTs, tsText } from "../dates.js";
import { pageName } from "../mots.js";
import { headHtml } from "../page.js";
import { boundHtml, boundValue, checkPeriod, typedBound, typedText } from "../period.js";
import { createTable, popover } from "../table.js";
import { confirmed } from "../taches.js";

const many = (n, one, more) => `${n} ${n > 1 ? more : one}`;
const problem = (r) => r.files.tool.map((p) => `${p.file} illisible (${p.reason})`).join(", ");
// Où en est un dossier, en mots : ce que dit sa colonne de gauche.
function stateOf(r) {
  if (r.unopenable) return [[`Ne s'ouvre pas : ${problem(r)}`, "bad"]];
  const c = r.counts, out = [];
  if (r.job_state === "running" || r.locked) out.push(["Demande en cours", "todo"]);
  else if (r.resumable) out.push(["À reprendre", "todo"]);
  if (c.waiting) out.push([`${c.waiting} à juger`, "todo"]);
  if (c.failed) out.push([`${many(c.failed, "demande", "demandes")} en échec`, "bad"]);
  if (r.files.tool.length) out.push([many(r.files.tool.length, "fichier illisible", "fichiers illisibles"), "bad"]);
  else if (r.files.stale) out.push(["Pas à jour", "bad"]);
  if (!c.read && !out.length) out.push(["Rien de lu", "no"]);
  return out.length ? out : [["Rien à juger ni à relancer", "no"]];
}

function formHtml() {
  const bound = (name, label, hint) => `<fieldset><legend>${label}, en UTC</legend><label><span>Jour</span> <input type="date" name="${name}_day"></label><label><span>Heure, facultative</span> <input type="time" name="${name}_time"></label><p class="mut">${hint}</p></fieldset>`;
  return `<form data-new-case novalidate><label><span>Domaine du client</span> <input type="text" name="tenant" required placeholder="contoso.onmicrosoft.com"></label><label><span>Adresse du compte</span> <input type="text" name="upn" required placeholder="user@contoso.com"></label>
    ${bound("from", "Début", "Jour vide : la plus longue période possible. Sans heure : 00:00:00.")}${bound("to", "Fin", "Jour vide, ou aujourd'hui sans heure : l'heure de la première lecture. Sans heure : 23:59:59.")}
    <p>Période du dossier : <b data-period aria-live="polite"></b></p><button type="submit" class="btn go">Créer ce dossier</button><div role="status" data-msg></div></form>`;
}

export default {
  async show(ctx) {
    let rows = await getJSON("/api/cases");
    if (!ctx.alive()) return null;
    ctx.work.className = "work table-page";
    ctx.work.innerHTML = `${headHtml(pageName("dossiers"), `<span data-count></span>`)}<div data-alert></div><div class="tools"></div><div data-area></div><div class="slot"></div>`;
    const href = (r) => `#/dossier/${encodeURIComponent(r.case_id)}`;
    const table = createTable({ id: "dossiers", label: pageName("dossiers"), rows, rowKey: (r) => r.case_id, dateKey: "created_utc", emptyText: "Aucun dossier. Créez le premier.", tone: (r) => (stateOf(r).some(([, t]) => t === "bad") ? "bad" : ""),
      columns: [{ key: "upn", label: "Compte", html: (r) => (r.unopenable ? esc(r.case_id) : `<a href="${href(r)}"><b>${esc(r.upn)}</b></a>`), text: (r) => r.upn || r.case_id, value: (r) => r.upn || r.case_id }, { key: "tenant", label: "Client", values: (r) => [r.tenant || "non disponible"] },
        { key: "state", label: "Où il en est", wrap: true, html: (r) => `${stateOf(r).map(([t, tone]) => `<span class="tag ${tone}">${esc(t)}</span>`).join("")}${r.unopenable ? (r.repairable ? ` <button type="button" class="btn small" data-repair="${esc(r.case_id)}">Remettre la copie de secours</button>` : ` <span class="mut">Aucune copie de secours : remettez case.json depuis une sauvegarde.</span>`) : ""}`,
          text: (r) => stateOf(r).map(([t]) => t).join(", "), value: (r) => stateOf(r)[0][0] },
        ...[["from_utc", "Début"], ["to_utc", "Fin"]].map(([k, label]) => ({ key: k, label, date: true, html: (r) => (r.unopenable ? fmtTs(null) : boundHtml(r, k)), value: (r) => (r.unopenable ? null : boundValue(r, k)) })),
        { key: "created_utc", label: "Créé le", date: true, html: (r) => fmtTs(r.created_utc), text: (r) => tsText(r.created_utc) }, { key: "case_id", label: "Identifiant", off: true }] });
    const count = () => { ctx.work.querySelector("[data-count]").textContent = many(rows.length, "dossier", "dossiers"); };
    let type = "xlsx";
    const file = popover("Télécharger en Excel ou CSV", (box) => { box.innerHTML = `<label><span>Fichier</span> <select data-type><option value="xlsx">Excel (.xlsx)</option><option value="csv"${type === "csv" ? " selected" : ""}>CSV</option></select></label><button type="button" class="btn go" data-file>Télécharger les lignes affichées</button><p class="mut">La copie pour une IA se fait dans un dossier : ses codes sont propres à chacun.</p><div role="status" data-out></div>`; });
    file.box.addEventListener("change", (ev) => { if (ev.target.dataset.type !== undefined) type = ev.target.value; });
    file.box.addEventListener("click", async (ev) => {
      if (!ev.target.closest("[data-file]")) return;
      const out = file.box.querySelector("[data-out]");
      try { download(`dossiers.${type}`, await (await api("/api/cases/export", { method: "POST", body: { format: type, case_ids: table.filtered().map((r) => r.case_id) } })).blob()); out.innerHTML = "<p>Fichier téléchargé.</p>"; }
      catch (e) { out.innerHTML = `<p class="note bad">${esc(e.message)}</p>`; }
    });
    const create = popover("Créer un dossier", (box) => {
      box.innerHTML = formHtml();
      const form = box.querySelector("form"), msg = form.querySelector("[data-msg]");
      const typed = () => {
        const period = Object.fromEntries(["from", "to"].map((name) => {
          const [day, time] = ["day", "time"].map((part) => form.elements[`${name}_${part}`]);
          if (day.validity.badInput || time.validity.badInput) throw new Error("Date ou heure incomplète.");
          return [`${name}_utc`, typedBound(`${name}_utc`, day.value, time.value)];
        }));
        checkPeriod(period);
        return period;
      };
      const said = () => { const out = form.querySelector("[data-period]"); try { out.textContent = typedText(typed()); } catch (e) { out.textContent = e.message; } };
      form.addEventListener("input", said);
      said();
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        msg.innerHTML = "";
        try {
          const made = await postJSON("/api/cases", { tenant: form.elements.tenant.value, upn: form.elements.upn.value, ...typed() });
          if (ctx.alive()) location.hash = `#/dossier/${encodeURIComponent(made.case_id)}`;
        } catch (e) { msg.innerHTML = `<p class="note bad">${esc(e.message)}</p>`; }
      });
      setTimeout(() => form.elements.tenant.focus());
    });
    create.button.classList.add("go");
    const right = document.createElement("span");
    right.className = "r";
    right.append(table.tools.columns, file, create);
    ctx.work.querySelector(".tools").append(table.tools.search, table.tools.filters, table.tools.chips, table.tools.count, right);
    ctx.work.querySelector(".slot").append(table.el);
    table.placed();
    count();
    table.el.addEventListener("click", (ev) => {
      const b = ev.target.closest("[data-repair]");
      if (b) confirmed({ area: ctx.work.querySelector("[data-area]"), url: `/api/cases/${encodeURIComponent(b.dataset.repair)}/files/repair`, body: { path: "case.json" }, go: "Remettre la copie de secours", alive: ctx.alive, started: () => location.reload() });
    });
    alertOf(ctx);
    return { read: async () => { const fresh = await getJSON("/api/cases"); return () => { rows = fresh; table.setRows(rows); count(); }; } };
  },
};

// Listes de référence absentes, ou pas vérifiées depuis plus de 7 jours.
async function alertOf(ctx) {
  for (;;) {
    let data;
    try { data = await getJSON("/api/references"); } catch (_) { return; }
    const box = ctx.work.querySelector("[data-alert]");
    if (!ctx.alive() || !box) return;
    box.innerHTML = data.alert ? `<p class="note">${esc(data.alert)} Voir <a href="#/reglages">Réglages</a>.</p>` : "";
    if (!data.updating) return;
    await new Promise((r) => setTimeout(r, 1000));
  }
}
