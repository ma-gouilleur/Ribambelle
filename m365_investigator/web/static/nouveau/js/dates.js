import { esc, load, save } from "./api.js";
import { LABELS, linkedWords, newWords } from "./mots.js";

const NA = "non disponible";
const isNone = (v) => v === null || v === undefined || v === "";
// Heure choisie en haut de page ou dans Réglages, gardée dans le navigateur.
const CLOCK = "m365.nouveau.heure";
let local = load(CLOCK, "utc") === "locale";
export const useLocal = () => local;
export function setLocal(on) { local = on; save(CLOCK, on ? "locale" : "utc"); retime(); }

// Jour et heure d'une date selon le réglage : [« 03/12/2026 », « 09:50:12 »]. Un jour sans heure n'est jamais converti : minuit UTC deviendrait une
// heure que rien n'a lue. Une date sans fuseau est en UTC : le navigateur la lirait en heure locale. null : ce n'est pas une date.
function partsOf(v) {
  if (/^\d{4}-\d\d-\d\d$/.test(v)) return [v.split("-").reverse().join("/"), ""];
  const d = new Date(`${v.replace(" ", "T")}${/(Z|[+-]\d\d:?\d\d)$/.test(v) ? "" : "Z"}`);
  if (Number.isNaN(d.getTime())) return null;
  if (local) return [d.toLocaleDateString("fr-FR", { day: "2-digit", month: "2-digit", year: "numeric" }), d.toLocaleTimeString("fr-FR")];
  const [day, time] = d.toISOString().split("T");
  return [day.split("-").reverse().join("/"), time.slice(0, 8)];
}
function said(v, seconds, zone) {
  if (isNone(v)) return NA;
  const parts = partsOf(String(v));
  if (!parts) return String(v);
  return `${parts[0]}${parts[1] ? ` ${seconds ? parts[1] : parts[1].slice(0, 5)}` : ""}${zone && parts[1] && !local ? " UTC" : ""}`;
}
// Dans un tableau, l'heure choisie est dite en haut de la page ; dans une phrase, « UTC » suit la date.
const FORMS = { ts: (v) => said(v, true, false), when: (v) => said(v, true, true), minute: (v) => said(v, false, true), short: (v) => said(v, false, false),
  // Une phrase d'un tableau : « 02/12 07:52 », l'année seulement quand ce n'est pas celle-ci.
  brief: (v) => said(v, false, false).replace(`/${new Date().getFullYear()}`, "") };
export const whenText = FORMS.when;
export const tsText = FORMS.ts;
const element = (form, v) => `<span class="${form === "ts" || form === "short" ? "num ts" : "when"}" data-when="${esc(v)}" data-form="${form}">${esc(FORMS[form](v))}</span>`;
export const minuteHtml = (v) => element("minute", v);
export const shortHtml = (v) => (isNone(v) ? `<span class="na">${NA}</span>` : element("short", v));
export const fmtTs = (v) => (isNone(v) ? `<span class="na">${NA}</span>` : element("ts", v));
export const whenHtml = (v) => element("when", v);

// Texte de l'outil dont places donne les dates, [[début, fin], …]. around : mise en forme de ce qui les entoure.
export function datesHtml(text, places, around = esc) {
  let out = "", at = 0;
  for (const [from, to] of places || []) {
    out += around(text.slice(at, from)) + whenHtml(text.slice(from, to));
    at = to;
  }
  return out + around(text.slice(at));
}

// Le même, à la minute : les périodes où un journal n'enregistrait pas.
export function minutesHtml(text, places, around = esc) {
  let out = "", at = 0;
  for (const [from, to] of places || []) {
    out += around(text.slice(at, from)) + minuteHtml(text.slice(from, to));
    at = to;
  }
  return out + around(text.slice(at));
}

// Le même, en court : une phrase d'un tableau.
export const briefHtml = (v) => element("brief", v);
export function briefsHtml(text, places, around = esc) {
  let out = "", at = 0;
  for (const [from, to] of places || []) {
    out += around(text.slice(at, from)) + briefHtml(text.slice(from, to));
    at = to;
  }
  return out + around(text.slice(at));
}

// Phrase d'un fichier dont places donne les dates, [[début, fin, date], …] : l'écran les met à l'heure choisie, le fichier non
//.
export function filedHtml({ text, dates }) {
  let out = "", at = 0;
  for (const [from, to, v] of dates) {
    out += phraseMinutesHtml(text.slice(at, from)) + minuteHtml(v);
    at = to;
  }
  return out + phraseMinutesHtml(text.slice(at));
}

// Le même en texte simple, tel qu'il est affiché : ce que lit un filtre.
export function datesText(text, places) {
  let out = "", at = 0;
  for (const [from, to] of places || []) {
    out += text.slice(at, from) + whenText(text.slice(from, to));
    at = to;
  }
  return out + text.slice(at);
}

// Colonne dont le texte peut porter des dates de l'outil (row.dates[key]). full : texte entier que lit le filtre quand
// l'affiché est coupé.
export const datedColumn = (key, full = null) => ({
  html: (r) => (isNone(r[key]) ? `<span class="na">${NA}</span>` : datesHtml(r[key], (r.dates || {})[key])),
  text: (r) => (full && r[full]) || (isNone(r[key]) ? NA : datesText(r[key], (r.dates || {})[key])),
});

// Phrases datées que l'outil a pu écrire dans collection.json, activity.json, entry.json, shared.json et logs/
// (collect.py). Dans ce qu'une phrase reconnaît, toute date est de l'outil ; hors d'elles, aucune.
// tests/test_corrections_copies.py vérifie que celles de collect.py y sont toutes.
const D = "\\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d(?:\\.\\d+)?Z";
const KEPT = "Rétention de \\d+ jours \\(.{0,80}?\\) : ";
const PHRASES = new RegExp([
  `Du ${D} au ${D} : `,  // parts.merged : raison d'une partie d'une source
  `${KEPT}période demandée depuis ${D}, (?:données disponibles|couverture garantie) depuis ${D}`,
  `${KEPT}données disponibles depuis ${D}`,
  `${KEPT}plus ancien partage le ${D}, couverture garantie depuis ${D}`,
  `leurs données ne sont disponibles que depuis ${D}`,
  `Tranches Graph depuis ${D} \\(licences inconnues : plus longue rétention possible, \\d+ jours\\) ; couverture garantie depuis ${D}`,
  `(?:^|— |: )tranche ${D} → ${D} \\(`,
  `Connexions antérieures à ${D} (?:tirées de l'UAL|non disponibles : l'UAL)`,
  `Aucun événement de consentement trouvé dans le journal d'audit Entra depuis ${D}`,
  `, plans lus au lancement du ${D}`,
  `plan exchange : [^,;()]{1,40}, attribué le ${D}`,
  `période vide : début ${D}, fin ${D}`,
  `au-delà de la limite de 50 000 résultats, non collectées : (?:${D}/${D} \\(\\d+ résultats\\)(?:; )?)+`,
].join("|"), "g");

function placesIn(text) {
  const out = [];
  for (const m of text.matchAll(PHRASES)) {
    for (const d of m[0].matchAll(new RegExp(D, "g"))) out.push([m.index + d.index, m.index + d.index + d[0].length]);
  }
  return out;
}

export const phraseHtml = (text, around = esc) => datesHtml(String(text), placesIn(String(text)), around);
export const phraseMinutesHtml = (text, around = esc) => minutesHtml(String(text), placesIn(String(text)), around);

export const linked = (text, id) => phraseHtml(text, (part) => linkedWords(part, id, String(text)));
export const saidHtml = (text) => phraseHtml(newWords(String(text)));

// Issue d'une source ou d'un intervalle : un nombre inconnu n'est pas écrit (« erreur — <raison> »).
export function outcomeHtml(e, withReason) {
  const parts = [esc(LABELS.STATUS_LABELS[e.status] || e.status)];
  const known = e.event_count !== null && e.event_count !== undefined;
  if (known) parts.push(`${esc(e.event_count)} événement(s)`);
  if (e.reason && (withReason || !known)) parts.push(phraseHtml(e.reason));
  return parts.join(" — ");
}

// Recherche d'une ligne : la fin de son nom, « activité 2 » pour « m365-investigator <dossier> activité 2 » ; un journal d'avant ne le donne pas
// au départ d'une recherche.
const searchOf = (i) => (i.display_name ? i.display_name.split(" ").slice(2).join(" ") : `${i.session ? "session" : i.app ? "application" : "intervalle"} ${i.n}`);

// Ligne lisible d'un événement de tâche. id : dossier, pour ses liens.
export function eventHtml(l, id) {
  if (l.type === "message") return linked(l.text, id);
  if (l.type === "source_start") return `[${esc(l.source_id)}] collecte…`;
  if (l.type === "source_done") return `[${esc(l.entry.source_id)}] ${outcomeHtml(l.entry, true)}`;
  if (l.type === "interval_start") return `[${esc(searchOf(l))}] ${whenHtml(l.from_utc)} → ${whenHtml(l.to_utc)}`;
  if (l.type === "interval_done") return `[${esc(searchOf(l.entry))}] ${outcomeHtml(l.entry, true)}`;
  if (l.type === "trace_done") return `[message trace] ${outcomeHtml({ ...l.trace, event_count: l.trace.records }, true)}`;
  if (l.type === "built") return "Dossier mis à jour.";
  if (l.type === "refreshed") return `${l.what === "signins" ? "Connexions lues" : "Sources lues depuis"} : affichées dans les pages.`;
  if (l.type === "done") return "Tâche terminée.";
  if (l.type === "end" && l.state === "stopped") {
    const said = l.text || "arrêtée à votre demande";
    return esc(`${said[0].toUpperCase()}${said.slice(1)}${said.endsWith(".") ? "" : "."}`);
  }
  if (l.type === "end") return l.state === "error" ? `Fin en erreur : ${linked(l.text || "", id)}` : "Fin.";
  return linked(l.text || JSON.stringify({ ...l, ts_utc: undefined }), id);
}

// L'heure choisie change : chaque date affichée est récrite, puis les tableaux refont leurs filtres. root : un tableau y passe aussi ce qu'il
// garde hors de la page.
export function retime(root = document) {
  for (const n of root.querySelectorAll("[data-when]")) n.textContent = FORMS[n.dataset.form](n.dataset.when);
  for (const n of root.querySelectorAll("[data-when-title]")) n.title = datesText(...JSON.parse(n.dataset.whenTitle));
  for (const t of root.querySelectorAll(".tbl")) t.dispatchEvent(new CustomEvent("tbl-retime"));
}
