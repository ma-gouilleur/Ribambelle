// Colonnes communes aux pages d'enquête : une même information a partout le même nom, la même forme et les mêmes filtres.
import { esc, plain } from "./api.js";
import { countryText } from "./countries.js";
import { datedColumn, fmtTs, tsText } from "./dates.js";
import { ipColumn } from "./ip.js";
import { attrName, attrTag, flagNames, flagsHtml, flagsText, LABELS, MOTS, opName, opText } from "./mots.js";

export const NA = `<span class="na">non disponible</span>`;
const orNA = (v) => (v === null || v === undefined || v === "" ? NA : esc(plain(v)));
const one = (v) => [v === null || v === undefined || v === "" ? "non disponible" : String(v)];

export const dateColumn = (key, label, extra = {}) => ({ key, label, date: true, html: (r) => fmtTs(r[key]), text: (r) => tsText(r[key]), ...extra });
export const textColumn = (key, label, extra = {}) => ({ key, label, html: (r) => orNA(r[key]), ...extra });
export const listed = (key, label, extra = {}) => ({ ...textColumn(key, label), values: (r) => one(r[key]), ...extra });
export const yesNo = (key, label, extra = {}) => ({ key, label, html: (r) => orNA(r[key]), text: (r) => plain(r[key]), values: (r) => one(plain(r[key])), ...extra });
export const countryColumn = (key = "country_code", label = "Pays", extra = {}) => {
  const said = (r) => countryText(r[key], r.n_signins ?? null);
  return { key, label, html: (r) => (r[key] ? esc(said(r)) : NA), text: (r) => (r[key] ? said(r) : "non disponible"), value: (r) => (r[key] ? said(r) : null),
    values: (r) => (r[key] ? String(r[key]).split(", ").map((c) => countryText(c.replace(/ \(\d+\)$/, ""))) : ["non disponible"]), ...extra };
};
// Nom français de l'opération, l'original au survol ; la recherche trouve les deux.
export const opColumn = (key = "operation", label = "Opération", extra = {}) => ({ key, label, op: true, values: (r) => one(opName(r[key])), text: (r) => opText(r[key]),
  value: (r) => opName(r[key]), html: (r) => (r[key] ? `<span${opName(r[key]) !== r[key] ? ` title="${esc(r[key])}"` : ""}>${esc(opName(r[key]))}</span>` : NA), ...extra });
const unbroken = (html) => html.replace(/« /g, "«\u00a0").replace(/ »/g, "\u00a0»");  // un guillemet ne reste pas seul en fin de ligne
// « Quoi », en gras, et « Avec qui, où » ; la recherche y trouve tous les champs de l'action, que son détail montre.
export const whatColumns = (full = null) => [
  { ...datedColumn("what"), html: (r) => unbroken(datedColumn("what").html(r)), key: "what", label: "Quoi", grow: true, strong: true, text: (r) => `${r.what || ""} ${datedColumn("detail", full).text(r)}`, value: (r) => r.what || null },
  { key: "who", label: "Avec qui, où", soft: true, html: (r) => unbroken(esc(r.who || "")), text: (r) => r.who || "" }];
export const detailColumn = (key = "detail", label = "Détail", full = null) => ({ key, label, grow: true, ...datedColumn(key, full) });
export const attrColumn = (extra = {}) => ({ key: "attribution", label: MOTS.attribution_titre, html: (r) => attrTag(r.attribution), text: (r) => attrName(r.attribution),
  value: (r) => attrName(r.attribution) || null, values: (r) => [r.attribution ? attrName(r.attribution) : "Hors de l'attaque"], ...extra });
export const flagsColumn = (label = "Étiquettes", extra = {}) => ({ key: "flags", label, wrap: true, html: (r) => flagsHtml(r.flags, "rule"), text: (r) => flagsText(r.flags), value: (r) => flagsText(r.flags) || null,
  values: (r) => (r.flags && r.flags.length ? flagNames(r.flags) : ["Aucune étiquette"]), ...extra });
export const rangeColumn = (key = "range_id", label = "Plage", extra = {}) => ({ key, label, html: (r) => (r[key] === null || r[key] === undefined ? "" : esc(r[key])), text: (r) => String(r[key] ?? ""),
  values: (r) => [r[key] === null || r[key] === undefined ? "Hors plage" : String(r[key])], off: true, ...extra });

const S = LABELS.LABELS;
export const signinColumns = (env) => [
  dateColumn("ts_utc", "Date"), ipColumn(env), listed("asn", S.asn, { off: true }), listed("as_name", "Réseau"), countryColumn(), listed("app", S.app),
  listed("resource", S.resource), listed("client_app", S.client_app), listed("device_name", S.device_name), textColumn("user_agent", "User agent"),
  textColumn("auth_detail", S.auth_detail), yesNo("success", S.success), listed("error_code", S.error_code), listed("ca_status", S.ca_status), yesNo("interactive", S.interactive), flagsColumn()];
