// Point d'entrée (F-129, F-130, F-132 à F-137) : ce qui précède l'attaque, sur la fenêtre calculée ou posée à la main.
import { esc, getJSON } from "../api.js";
import { attrColumn, countryColumn, dateColumn, flagsColumn, listed, opColumn, rangeColumn, textColumn, yesNo } from "../colonnes.js";
import { fmtTs, shortHtml, whenHtml } from "../dates.js";
import { eventDetail, placeText } from "../evenement.js";
import { ipColumn, ipPart } from "../ip.js";
import { LABELS, opName } from "../mots.js";
import { fieldTable } from "../panel.js";
import { askLink, envOf, missing, readEnv, tablePage } from "../page.js";
import { itemKey, verdictColumn } from "../verdicts.js";

const L = LABELS.ENTRY_LABELS;
const spanHtml = (w) => `du ${shortHtml(w.from_utc)} au ${shortHtml(w.to_utc)}`;
// La fenêtre se règle dans « Demander des données », dans la ligne « Point d'entrée ».
const changeLink = (id, text = "Changer ces dates") => `<a href="#/dossier/${esc(id)}/demander?ouvrir=entree">${esc(text)}</a>`;
const beforeHtml = (id) => `Jugez d'abord une session malveillante, ou ${changeLink(id, "choisissez les dates à chercher")}.`;
function sayHtml(data, id) {
  return `${asideHtml(data, id)}${data.window ? `. ${changeLink(id)}` : ""}`;
}
function asideHtml(data, id) {
  const ask = "Comment l'attaquant est-il entré ?";
  if (!data.window) return `${ask} ${beforeHtml(id)}`;
  if (data.set_utc) return `${ask} ${spanHtml(data.window)[0].toUpperCase()}${spanHtml(data.window).slice(1)}, fenêtre choisie à la main${data.computed_window ? ` ; calculée : ${spanHtml(data.computed_window)}` : ""}`;
  const hours = Math.round((new Date(data.window.to_utc) - new Date(data.window.from_utc)) / 3600000);
  return `${ask} ${spanHtml(data.window)[0].toUpperCase()}${spanHtml(data.window).slice(1)}, les ${hours} heures avant sa première connexion`;
}

function leaksAbove(ctx, data) {
  const el = document.createElement("div"), h = data.hibp;
  el.className = "leaks";
  el.innerHTML = `<p>Sites à consulter : ${data.links.map((l) => `<a href="${esc(l.url)}" target="_blank" rel="noopener noreferrer">${esc(l.label)}</a>`).join(", ")} <button type="button" class="btn" data-copy>Copier l'adresse du compte</button> <span role="status" data-copied></span></p>
    <p class="mut">${h.queried_utc ? `Have I Been Pwned interrogé le ${whenHtml(h.queried_utc)}. ${askLink(ctx.id, "fuites", "Interroger de nouveau")}.` : `Have I Been Pwned n'a pas encore été interrogé : ${askLink(ctx.id, "fuites", "demander les fuites connues")}.`}
    ${esc(h.attribution)}, <a href="${esc(h.attribution_url)}" target="_blank" rel="noopener noreferrer">${esc(h.attribution_url)}</a>.</p>`;
  el.querySelector("[data-copy]").addEventListener("click", async () => {
    const out = el.querySelector("[data-copied]"), upn = ctx.steps.case.upn;
    try { await navigator.clipboard.writeText(upn); out.textContent = "Adresse copiée."; }
    catch (_) { out.innerHTML = `Le navigateur a refusé la copie : <span class="mono">${esc(upn)}</span>`; }
  });
  return el;
}

export default {
  async load(c) {
    const [data, env] = await Promise.all([getJSON(`/api/cases/${c.id}/entry`), readEnv(c)]);
    return { ...data, env };
  },
  render(ctx, data, ui) {
    const env = envOf(ctx, data.env), s = data.sections;
    const read = Boolean(data.report && (data.report.extractions || []).length);
    const ask = !data.window ? beforeHtml(ctx.id) : read ? "Rien trouvé dans les données lues." : `Pas encore demandé : ${askLink(ctx.id, "entree", "demander les mails et les conversations d'avant l'attaque")}.`;
    const none = data.window ? "Rien trouvé dans les données lues." : beforeHtml(ctx.id);
    const table = (key) => ({ table: `entry_${key}`, keyName: "item_keys", keys: (rs) => rs.filter((r) => !r.kind_of || r.kind_of === key).map((r) => (r.kind_of ? r.export_key : r.row_key || r.item_key)) });
    const own = (r) => (String(r.item_key).startsWith("event:") ? itemKey(r) : null), tone = (r) => (r.malicious === true ? "bad" : (r.flags || []).length && r.malicious === null ? "todo" : "");
    const base = { rowKey: (r) => r.row_key || r.item_key, own, tone };
    const wrote = `<div class="mut under">${esc(data.teams_note)}</div>`;  // sur la ligne qu'elle concerne, pas en haut de la page
    const mail = [dateColumn("read_ts_utc", "Lu le"), dateColumn("received_ts_utc", "Reçu le"), listed("sender", L.sender), textColumn("subject", L.subject, { grow: true }), listed("kind", L.kind), listed("folder", L.folder), ipColumn(env), { ...attrColumn(), off: true },
      listed("trace_status", "Suivi du message", { off: true }), textColumn("note", L.note, { off: true }), textColumn("message_id", L.message_id, { off: true }), rangeColumn()];
    const teams = [dateColumn("ts_utc", "Date"), { ...textColumn("conversation", L.conversation, { grow: true }), html: (r) => `${esc(r.conversation || "")}${wrote}` }, textColumn("members", L.members, { grow: true }), ipColumn(env), { ...attrColumn(), off: true }, rangeColumn()];
    const failures = [{ ...ipColumn(env) }, listed("error_code", "Code d'erreur"), { key: "count", label: L.count }, dateColumn("first_ts_utc", L.first_ts_utc), dateColumn("last_ts_utc", L.last_ts_utc), countryColumn(), listed("asn", "ASN"), flagsColumn("Étiquettes de ses sessions"), { key: "n_sessions", label: L.n_sessions }];
    const audit = [dateColumn("ts_utc", "Date"), opColumn("activity", "Action"), textColumn("targets", "Sur quoi", { grow: true }), listed("initiated_by", "Par"), ipColumn(env), listed("result", L.result), listed("category", L.category, { off: true }), { ...attrColumn(), off: true }, flagsColumn("Étiquettes", { off: true }), rangeColumn()];
    const leaks = [{ key: "title", label: "Site" }, dateColumn("breach_date", L.breach_date), { key: "pwn_count", label: "Comptes touchés" }, textColumn("data_classes", L.data_classes, { grow: true }), { key: "domain", label: L.domain }, yesNo("is_verified", L.is_verified), dateColumn("added_date", L.added_date, { off: true }), { key: "name", label: L.name, off: true }];
    // « Tout » : les quatre rubriques d'événements dans l'ordre ; une fuite n'a pas d'heure, elle reste dans son onglet.
    const all = [...s.mails.rows.map((r) => ({ ...r, kind_of: "mails", ts_utc: r.read_ts_utc || r.received_ts_utc, operation: r.read_ts_utc ? "Mail lu" : "Mail reçu", detail: [r.subject && `« ${r.subject} »`, r.sender && `de ${r.sender}`, r.folder && `dossier ${r.folder}`, r.note].filter(Boolean).join(", ") || r.message_id })),
      ...s.teams.rows.map((r) => ({ ...r, kind_of: "teams", operation: "Conversation Teams acceptée", detail: [r.conversation, r.members].filter(Boolean).join(", avec ") })),
      ...s.failures.rows.map((r) => ({ ...r, kind_of: "failures", ts_utc: r.first_ts_utc, operation: `${r.count} ${r.count > 1 ? "échecs" : "échec"} de connexion`, detail: `Code ${r.error_code}, ${r.n_sessions} ${r.n_sessions > 1 ? "sessions" : "session"}`, flags: [] })),
      ...s.audit.rows.map((r) => ({ ...r, kind_of: "audit", operation: r.activity, detail: r.targets }))].map((r) => ({ ...r, export_key: r.row_key || r.item_key, row_key: `${r.kind_of} ${r.row_key || r.item_key}` }));
    const NAMES = { mails: "Mails lus", teams: "Teams", failures: "Échecs de connexion", audit: "Audit Entra" };
    const views = [
      { ...base, key: "tout", label: "Tout", id: "entree", whole: true, rows: all, empty: none, exports: ["mails", "teams", "failures", "audit"].map(table),
        columns: [dateColumn("ts_utc", "Date"), opColumn("operation", "Événement"), { ...textColumn("detail", "Détail", { grow: true }), html: (r) => `${r.detail ? esc(r.detail) : ""}${r.kind_of === "teams" ? wrote : ""}` }, ipColumn(env), { key: "kind_of", label: "Onglet", off: true, html: (r) => NAMES[r.kind_of], text: (r) => NAMES[r.kind_of], values: (r) => [NAMES[r.kind_of]] }, flagsColumn("Étiquettes", { off: true }), verdictColumn(own)] },
      { ...base, key: "mails", label: "Mails lus", id: "entree_mails", rows: s.mails.rows, dateKey: "read_ts_utc", columns: [...mail, verdictColumn(own)], exports: [table("mails")], empty: ask },
      { ...base, key: "teams", label: "Teams", id: "entree_teams", rows: s.teams.rows, columns: [...teams, verdictColumn(own)], exports: [table("teams")], empty: ask },
      { ...base, key: "failures", label: "Échecs de connexion", id: "entree_echecs", rows: s.failures.rows, dateKey: "first_ts_utc", columns: failures, exports: [table("failures")], empty: none },
      { ...base, key: "audit", label: "Audit Entra", id: "entree_audit", rows: s.audit.rows, columns: [...audit, verdictColumn(own)], exports: [table("audit")], empty: none },
      { ...base, key: "leaks", label: "Fuites", id: "entree_fuites", rows: s.leaks.rows, dateKey: "breach_date", columns: leaks, exports: [table("leaks")], detail: false, empty: data.hibp.queried_utc ? "Aucune fuite connue pour cette adresse." : "Pas encore demandé.", above: () => leaksAbove(ctx, data) }];
    const page = tablePage(ctx, { say: sayHtml(data, ctx.id), missing: missing(data, ctx.id), views, copy: { tab: "entree" }, detail(r, v) {
      const kind = r.kind_of || v.key, line = (n, x) => [n, x === null || x === undefined || x === "" ? "" : esc(x)];
      if (kind === "failures") {
        return { sig: JSON.stringify(r), sections: () => [
          fieldTable([["Échecs de connexion", esc(r.count)], ["Entre le", `${shortHtml(r.first_ts_utc)} – ${shortHtml(r.last_ts_utc)}`], ["Code d'erreur", esc(r.error_code)], ["Sessions", `${esc(r.n_sessions)}, <a href="#/dossier/${esc(ctx.id)}/sessions">voir les sessions</a>`]]), r.ip ? ipPart(r.ip, env, null) : null] };
      }
      const pairs = kind === "mails" ? [line(L.sender, r.sender), line(L.recipient, r.recipient), line(L.subject, r.subject), line(L.folder, r.folder), line(L.kind, r.kind), ["Lu le", r.read_ts_utc && fmtTs(r.read_ts_utc)], ["Reçu le", r.received_ts_utc && fmtTs(r.received_ts_utc)], line("Suivi du message", r.trace_status), line(L.note, r.note), line(L.message_id, r.message_id)]
        : kind === "teams" ? [line(L.conversation, r.conversation), line(L.members, r.members)] : [line("Sur quoi", r.targets), line(L.result, r.result), line(L.category, r.category)];
      const shown = { ...r, detail: null, actor: r.initiated_by, ts_utc: r.ts_utc || r.read_ts_utc || r.received_ts_utc, ...(own(r) ? {} : { malicious: undefined }) };
      return eventDetail(ctx, env, shown, { op: kind === "audit" ? r.activity : kind === "teams" ? "UserAccepted" : "MailItemsAccessed", own: [["Événement", kind === "mails" ? (r.read_ts_utc ? "Mail lu" : "Mail reçu") : esc(opName(kind === "teams" ? "UserAccepted" : r.activity))]], pairs: [...pairs, ["Plage", esc(placeText(r.range_id))]] });
    } }, ui);
    env.onReputation = () => page.redraw();
    return page;
  },
};
