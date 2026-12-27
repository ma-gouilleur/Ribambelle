// Applications autorisées (F-115 à F-120) : ce que chaque application peut faire, ce qu'elle a fait avec le compte, et si elle a survécu à la réaction
// du client. Le verdict d'une application vaut pour ses consentements, et l'inverse.
import { esc, getJSON, plain } from "../api.js";
import { attrColumn, dateColumn, flagsColumn, listed, NA, opColumn, rangeColumn, whatColumns } from "../colonnes.js";
import { fmtTs, minutesHtml, saidHtml } from "../dates.js";
import { eventDetail, flagPairs, placeText } from "../evenement.js";
import { ipColumn } from "../ip.js";
import { askLink, envOf, missing, readEnv, tablePage } from "../page.js";
import { fieldTable } from "../panel.js";
import { itemKey, verdictColumn, verdictHtml } from "../verdicts.js";

const EVENTS = "applications_events", OTHERS = "applications_others";
const since = (a) => (a.authorized_utc ? fmtTs(a.authorized_utc) : esc(a.authorized_text));
const searched = (a) => minutesHtml(a.search.text, a.search.dates, saidHtml);
const lines = (ls) => ls.map((l) => `<p>${minutesHtml(l.text, l.dates, saidHtml)}</p>`).join("");
const wait = (a) => a.malicious === null && (a.search.state === "searched" || (a.flags || []).length > 0);

// Le détail d'une application, ici et dans la Synthèse.
export function appDetail(ctx, r) {
  const never = r.search.state === "never";
  return { sig: JSON.stringify([r.flags, r.said, r.reactions, r.search]), verdict: verdictHtml(r.malicious, itemKey(r)), sections: () => [
    fieldTable([["Ce qu'on en sait", lines([...r.said, ...r.reactions])], ["Éditeur", r.publisher && esc(r.publisher)], ["Identifiant", r.app_id ? `<span class="mono">${esc(r.app_id)}</span>` : NA], ["Permissions", r.permissions.map((p) => `<code>${esc(p)}</code>`).join(" ") || NA],
      ["Autorisée le", since(r)], ["Connexions", esc(r.signins)], ["Recherche", searched(r)], ["État", r.disabled && esc(r.disabled)], ["Raison", r.reason && esc(r.reason)], ...flagPairs(r), ["Ce qu'elle a fait", lines(r.notes)]]),
    `<p class="buttons">${r.events.length ? `<a class="btn" href="#/dossier/${esc(ctx.id)}/applications?onglet=evenements&garder=${encodeURIComponent(`application:${r.name}`)}">Voir ce qu'elle a fait sur ce compte (${r.events.length})</a>` : ""}${
      never && r.app_id ? askLink(ctx.id, "applications", "Demander ce qu'elle a fait").replace("<a ", '<a class="btn" ') : ""}</p>`] };
}

export default {
  async load(c) {
    const [data, env] = await Promise.all([getJSON(`/api/cases/${c.id}/applications`), readEnv(c)]);
    return { ...data, env };
  },
  render(ctx, data, ui) {
    const env = envOf(ctx, data.env), apps = data.apps, events = apps.flatMap((a) => a.events), touched = apps.flatMap((a) => a.touched);
    const base = { own: itemKey, empty: esc(data.empty || "Rien trouvé dans les données lues.") };
    const keys = (rows) => (rs) => rows.filter((r) => rs.some((a) => a.name === r.application)).map((r) => r.row_key);
    const views = [
      { ...base, key: "applications", label: "Applications", id: "applications", rows: apps, dateKey: "authorized_utc", rowKey: (a) => a.item_key, section: false, tone: (a) => (a.malicious === true ? "bad" : wait(a) ? "todo" : ""),
        exports: [{ table: EVENTS, keyName: "item_keys", keys: keys(events) }, { table: OTHERS, keyName: "item_keys", keys: keys(touched) }],
        columns: [{ key: "name", label: "Application" }, listed("publisher", "Éditeur"), { key: "permissions", label: "Permissions", grow: true, html: (a) => (a.permissions.length ? esc(a.permissions.join(", ")) : NA), text: (a) => a.permissions.join(", "), value: (a) => a.permissions.join(", ") },
          { key: "authorized_utc", label: "Autorisée le", date: true, html: since }, { key: "signins", label: "Connexions", html: (a) => `<span class="num">${esc(plain(a.signins))}</span>` },
          { key: "search", label: "Ce qu'elle a fait", html: (a) => (a.search.state === "never" ? `<span class="mut">pas encore demandé</span>` : `<span class="num">${a.events.length}</span> ${a.events.length > 1 ? "événements" : "événement"}`), value: (a) => a.events.length },
          flagsColumn("Étiquettes"), verdictColumn()] },
      { ...base, key: "evenements", label: "Sur le compte", id: "applications_evenements", rows: events, rowKey: (r) => r.row_key, tone: (r) => (r.malicious === true ? "bad" : ""),
        exports: [{ table: EVENTS, keyName: "item_keys", keys: (rs) => rs.map((r) => r.row_key) }], empty: apps.some((a) => a.search.state !== "never") ? base.empty : `Pas encore demandé : ${askLink(ctx.id, "applications", "demander ce que les applications ont fait")}.`,
        columns: [dateColumn("ts_utc", "Date"), listed("application", "Application"), opColumn(), ...whatColumns(), ipColumn(env), listed("actor", "Par", { off: true }), attrColumn({}), rangeColumn("range"), verdictColumn()] },
      { ...base, own: undefined, key: "autres", label: "Autres boîtes et sites", id: "applications_autres", rows: touched, rowKey: (r) => r.row_key, dateKey: "first_ts_utc", detail: false,
        exports: [{ table: OTHERS, keyName: "item_keys", keys: (rs) => rs.map((r) => r.row_key) }],
        columns: [listed("application", "Application"), { key: "address", label: "Boîte ou site" }, { key: "count", label: "Nombre" }, dateColumn("first_ts_utc", "Premier"), dateColumn("last_ts_utc", "Dernier")],
        above: () => { const el = document.createElement("p"); el.className = "mut"; el.textContent = "Un décompte seulement : le détail de ce qu'une application a fait chez d'autres n'est pas gardé."; return el; } }];
    const page = tablePage(ctx, { say: "Quelles applications ont accès au compte, et qu'en ont-elles fait ?", views, copy: { tab: "applications" },
      missing: missing(data, ctx.id),
      detail(r, v) {
        if (v.key !== "applications") return eventDetail(ctx, env, r, { pairs: [["Application", esc(r.application)], ["Plage", esc(placeText(r.range))]] });
        return appDetail(ctx, r);
      } }, ui);
    env.onReputation = () => page.redraw();
    return page;
  },
};
