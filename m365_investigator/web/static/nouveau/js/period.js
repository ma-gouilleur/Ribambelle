import { esc, state } from "./api.js";
import { shortHtml } from "./dates.js";
import { LABELS } from "./mots.js";

const { OPEN_PERIOD, OPEN_PERIOD_BEFORE, OPEN_PERIOD_STOPPED } = LABELS;

// Borne laissée vide, avant toute collecte : jamais une date estimée, elle dépend de l'heure de la collecte.
export const openText = (k) => OPEN_PERIOD_BEFORE[k].replace("{days}", state.config.max_period_days ?? "N");

// k : from_utc ou to_utc ; c : dossier de l'API. Heure exacte, ou null tant qu'aucune collecte ne l'a fixée.
export const boundValue = (c, k) => c[k] ?? (c.period ? c.period[k] : null);

export function boundHtml(c, k) {
  const v = boundValue(c, k);
  if (v === null) return esc(openText(k));
  if (c[k] !== null) return shortHtml(v);
  // Collecte arrêtée en route : cette heure n'est pas toute lue.
  return `${shortHtml(v)} (${esc(OPEN_PERIOD[k])}${c.collection_unfinished ? ` ; ${esc(OPEN_PERIOD_STOPPED)}` : ""})`;
}

// Saisie d'une borne à la création : un jour et une heure facultative (« AAAA-MM-JJ », « HH:MM »), en UTC.
// Composée comme du texte : aucun passage par le fuseau du navigateur. Rend une date ISO, ou null si le jour est
// vide ; la minute saisie est comprise dans la période. Erreur : saisie à refuser.
export function typedBound(k, day, time) {
  const end = k === "to_utc";
  if (!day) {
    if (time) throw new Error(`${end ? "Fin" : "Début"} : une heure sans jour. Choisir un jour ou effacer l'heure.`);
    return null;
  }
  const now = new Date().toISOString();
  if (end && !time && day === now.slice(0, 10)) return null;  // aujourd'hui sans heure : l'heure de la collecte
  const value = `${day}T${time || (end ? "23:59" : "00:00")}:${end ? "59" : "00"}Z`;
  if (end && new Date(value) > new Date()) {
    throw new Error(`La fin (${utcText(value)}) est postérieure à maintenant : la laisser vide, ce sera l'heure de la collecte.`);
  }
  return value;
}

// Période saisie que le serveur refuserait (case.create_case, mêmes comparaisons, dans le même
// ordre) : erreur dans les mots du formulaire. Les nombres de jours sont ceux du serveur.
export function checkPeriod({ from_utc: from, to_utc: to }) {
  const now = new Date(), start = from && new Date(from), end = to && new Date(to);
  const { max_retention_days: kept, max_period_days: days } = state.config;
  const before = (n) => new Date(now.getTime() - n * 86400000);
  if (start && end && start >= end) throw new Error(`Le début (${utcText(from)}) est postérieur à la fin (${utcText(to)}).`);
  if (start && kept && start < before(kept)) {
    throw new Error(`Le début (${utcText(from)}) est trop ancien : aucune source ne garde plus de ${kept} jours.`);
  }
  if (start && !end && start > now) throw new Error(`Le début (${utcText(from)}) est postérieur à maintenant.`);
  if (end && !start && days && end < before(days)) {
    throw new Error(`La fin (${utcText(to)}) est antérieure à la période maximale (${days} jours avant la collecte) : choisir un début.`);
  }
}

// Nouvelles dates d'un dossier : bornes à envoyer, d'après la période actuelle du dossier et la saisie
// {from_day, from_time, to_day, to_time}. from_utc null, début non modifié ; to_utc null, maintenant. Une heure dans la minute de la
// borne actuelle, ou de celle que le champ proposait (shown), vaut cette borne : le champ n'a pas de secondes. Le serveur refuse les
// mêmes cas (case.extended_period).
export function extendedPeriod(period, typed, shown = period) {
  const same = (k, day, time, blank) => day && `${day}T${time || blank}` === period[k].slice(0, 16);
  const read = (k, day, time) => (`${day}T${time}` === shown[k].slice(0, 16) ? shown[k] : typedBound(k, day, time));
  const from = same("from_utc", typed.from_day, typed.from_time, "00:00") ? null : read("from_utc", typed.from_day, typed.from_time);
  const to = same("to_utc", typed.to_day, typed.to_time, "23:59") ? period.to_utc : read("to_utc", typed.to_day, typed.to_time);
  const kept = state.config.max_retention_days;
  if (from && from > period.from_utc) {
    throw new Error(`Le début (${utcText(from)}) est postérieur au début actuel (${utcText(period.from_utc)}) : une période ne se réduit pas.`);
  }
  if (from && kept && from.slice(0, 10) < new Date(Date.now() - kept * 86400000).toISOString().slice(0, 10)) {
    throw new Error(`Le début (${utcText(from)}) est trop ancien : aucune source ne garde plus de ${kept} jours.`);
  }
  if (to && to < period.to_utc) {
    throw new Error(`La fin (${utcText(to)}) est antérieure à la fin actuelle (${utcText(period.to_utc)}) : une période ne se réduit pas.`);
  }
  return { from_utc: from, to_utc: to };
}
export const datesChanged = (period, p) => p.from_utc !== null || p.to_utc !== period.to_utc;
export const extendedText = (period, p) => `${utcText(p.from_utc || period.from_utc)} – ${p.to_utc ? utcText(p.to_utc) : "maintenant"}`;

// Fenêtre du point d'entrée : bornes à envoyer, d'après celles que les champs montraient avant la
// saisie (base, null si le dossier n'a pas de fenêtre) et la saisie {from_day, from_time, to_day, to_time}. Une heure dans la minute
// d'une borne de base vaut cette borne : le champ n'a pas de secondes. Une fin à aujourd'hui sans heure vaut maintenant. Le serveur
// refuse les mêmes cas (entry.chosen_window).
const NAMES = { from_utc: "Début", to_utc: "Fin" };
function windowBound(k, base, day, time) {
  if (!day) throw new Error(time ? `${NAMES[k]} : une heure sans jour. Choisir un jour ou effacer l'heure.` : `${NAMES[k]} : choisir un jour.`);
  if (base && `${day}T${time}` === base[k].slice(0, 16)) return base[k];
  const now = `${new Date().toISOString().slice(0, 19)}Z`;
  if (k === "to_utc" && !time && day === now.slice(0, 10)) return now;
  return k === "to_utc" ? `${day}T${time || "23:59"}:59Z` : `${day}T${time || "00:00"}:00Z`;
}
export function windowEnd(base, typed) {
  const to = windowBound("to_utc", base, typed.to_day, typed.to_time);
  if (new Date(to) > new Date()) throw new Error(`La fin (${utcText(to)}) est postérieure à maintenant.`);
  return to;
}
export function chosenWindow(base, typed) {
  const from = windowBound("from_utc", base, typed.from_day, typed.from_time), to = windowEnd(base, typed);
  const kept = state.config.max_retention_days;
  if (kept && from.slice(0, 10) < new Date(Date.now() - kept * 86400000).toISOString().slice(0, 10)) {
    throw new Error(`Le début (${utcText(from)}) est trop ancien : aucune source ne garde plus de ${kept} jours.`);
  }
  if (from >= to) throw new Error(`Le début (${utcText(from)}) n'est pas avant la fin (${utcText(to)}).`);
  return { from_utc: from, to_utc: to };
}
// Champs d'une borne : son jour et son heure, sans ses secondes.
export const fieldsOf = (value) => [value.slice(0, 10), value.slice(11, 16)];
export const daysBefore = (value, days) => new Date(new Date(value).getTime() - days * 86400000).toISOString();
export const windowText = (p) => `${utcText(p.from_utc)} – ${utcText(p.to_utc)}`;

// Toujours en UTC, même quand l'heure affichée est locale : c'est l'heure saisie.
const utcText = (v) => { const [d, h] = v.replace("Z", "").split("T"); return `${d.split("-").reverse().join("/")} ${h.slice(0, 8)} UTC`; };
export const typedText = (p) => ["from_utc", "to_utc"].map((k) => (p[k] === null ? openText(k) : utcText(p[k]))).join(" – ");
