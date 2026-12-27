import { esc } from "./api.js";
import { pageName } from "./mots.js";

export const BASE = "case.duckdb";
const causeText = (cause) => (cause ? ` ${cause[0].toUpperCase()}${cause.slice(1)}.` : "");
const UPGRADING = {
  version: "Mise à jour de ce dossier en cours : il vient d'une version précédente de l'outil. Aucune demande n'est envoyée ; la page s'affiche ensuite.",
  references: "Mise à jour de ce dossier en cours : une liste de référence se lit de nouveau, ou des réseaux restaient à lire. Aucune demande n'est envoyée ; la page s'affiche ensuite.",
  data: "Mise à jour de ce dossier en cours : des données déjà reçues n'y étaient pas. Aucune demande n'est envoyée ; la page s'affiche ensuite.",
};
const NO_MANIFEST = " Les copies anonymisées peuvent contenir des noms du client, et des fichiers téléchargés peuvent être vides ou incomplets.";

export const lostBase = (files) => ((files && files.tool) || []).find((p) => p.file === BASE) || null;
const isBusy = (p) => p.file === BASE && p.reason === "fichier bloqué";
const BUSY = `La base du dossier (${BASE}) est occupée par un autre programme. Fermez-le, puis rechargez la page.`;
export const waitsForTask = (files) => Boolean(files && files.busy && files.tool.some(isBusy));

export function caseLines(files, id, page) {
  if (!files) return "";
  const out = [], link = page === "fichiers" ? "" : ` <a href="#/dossier/${esc(id)}/fichiers">${esc(pageName("fichiers"))}</a>`;
  if (files.upgrading) out.push(`<p role="status">${esc(UPGRADING[files.upgrading])}</p>`);
  if (files.tool.some(isBusy)) out.push(`<p class="bad" role="note">${esc(files.busy || BUSY)}</p>`);
  for (const p of files.tool.filter((x) => !isBusy(x))) {
    out.push(`<p class="bad" role="note">${esc(p.file === BASE ? `La base du dossier (${BASE}) ${p.reason === "fichier absent" ? "est absente" : "ne se lit pas"} (${p.reason}) : ce qu'elle contient ne peut pas être affiché.`
      : `Fichier de l'outil illisible : ${p.file} (${p.reason}). Ce qu'il contient manque ici, et aucune demande ne part.${p.file === "raw/manifest.json" ? NO_MANIFEST : ""}`)}${link}</p>`);
  }
  if (files.stale && !files.upgrading) out.push(`<p class="bad" role="note">${esc(`Ce dossier n'est pas à jour : des données déjà reçues ne sont pas affichées.${page === "fichiers" ? "" : causeText(files.cause)}`)}${link}</p>`);
  return out.join("");
}
