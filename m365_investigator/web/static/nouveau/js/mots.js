import { esc } from "./api.js";
import { countryName } from "./countries.js";

// Sans ces mots, aucune page ne s'ouvre : une lecture perdue est refaite.
const read = async (path, left = 3) => {
  try { return await (await fetch(new URL(path, import.meta.url))).json(); }
  catch (e) { if (!left) throw e; await new Promise((r) => setTimeout(r, 300)); return read(path, left - 1); }
};
export const [MOTS, LABELS] = await Promise.all([read("../mots.json"), read("../../commun/labels.json")]);
// « Début (UTC) » est vrai dans un fichier, faux à l'écran quand l'heure est locale.
for (const set of Object.values(LABELS).filter((v) => typeof v === "object")) for (const k of Object.keys(set)) if (typeof set[k] === "string") set[k] = set[k].replace(/ \(UTC\)$/, "");

export const pageName = (key) => MOTS.pages[key];

// --- Opérations : le nom français, et le nom d'origine pour la recherche et le panneau. « Règle : … » garde ce qui l'entoure.
export const opName = (op) => (op && Object.hasOwn(MOTS.operations, op) ? MOTS.operations[op] : op);
export const cap = (t) => (t ? t[0].toLocaleUpperCase("fr") + t.slice(1) : t);
export const opText = (op) => (op && opName(op) !== op ? `${opName(op)} ${op}` : op || "");

// --- « L'attaquant ? »
export const attrName = (a) => MOTS.attributions[a] || a || "";
const ATTR_TONE = { unattributed: "todo", legitimate: "no" };
export const attrTag = (a) => (a ? `<span class="tag ${ATTR_TONE[a] || "bad"}">${esc(attrName(a))}</span>` : "");

// --- Étiquettes. Le serveur donne « règle » ou « règle:détail » ; « microsoft_risk » peut y être plusieurs fois, un type par étiquette.
const RISK = "microsoft_risk", COUNTRY = "blacklisted_country", SHOWN = 3;
const NAMED = ["vpn_network", "reported_network"];  // étiquettes dont le détail est une liste de noms
const VPN_HINT = "Des VPN utilisent ce réseau. Cela ne prouve pas que cette connexion en venait : des clients ordinaires l'utilisent aussi.";
export const ruleName = (id) => (Object.hasOwn(MOTS.etiquettes, id) ? MOTS.etiquettes[id] : id);

export function flagParts(flags, short = false) {
  const out = [], risks = [];
  for (const flag of flags || []) {
    const at = flag.indexOf(":"), rule = at < 0 ? flag : flag.slice(0, at), detail = at < 0 ? "" : flag.slice(at + 1);
    if (rule === RISK && detail) { risks.push(LABELS.RISK_LABELS[detail] || detail); continue; }
    if (!Object.hasOwn(MOTS.etiquettes, rule)) { out.push([flag, ""]); continue; }
    let said = rule === COUNTRY ? detail.split(", ").map(countryName).join(", ") : detail;
    if (short === "rule" && NAMED.includes(rule)) said = "";  // dans un tableau, la liste des noms prendrait toute la place : le panneau la donne
    const names = said.split(", "), more = names.length - SHOWN;
    if (short && NAMED.includes(rule) && more > 0) said = `${names.slice(0, SHOWN).join(", ")} et ${more} ${more > 1 ? "autres" : "autre"}`;
    out.push([said ? `${ruleName(rule)} : ${said}` : ruleName(rule), rule === "vpn_network" ? VPN_HINT : ""]);
  }
  if (risks.length) out.push([`${ruleName(RISK)} : ${risks.join(", ")}`, ""]);
  return out;
}
export const flagsText = (flags) => flagParts(flags).map(([t]) => t).join(", ");
export const flagsHtml = (flags, short = true, tone = "todo") => flagParts(flags, short).map(([t, hint]) =>
  `<span class="tag ${tone}"${hint ? ` title="${esc(hint)}"` : ""}>${esc(t)}</span>`).join("");
// Nom de l'étiquette sans son détail : ce que liste « Filtrer les lignes ».
export const flagNames = (flags) => [...new Set((flags || []).map((f) => ruleName(f.split(":", 1)[0])))];

const OLD_PAGES = new RegExp(`(?<![\\w])(${Object.keys(MOTS.anciennes_pages).join("|")})(?![\\w\\u00C0-\\u024F])`, "g");
const OLD_BUTTONS = new RegExp(`« (${Object.keys(MOTS.anciens_boutons).join("|")}) »`, "g");
const ABOUT_FILES = /fichier|base (?:du dossier|pas à jour|illisible)/i;
const pageOf = (old, text) => (old === "1 Collecte" && ABOUT_FILES.test(text) ? "fichiers" : MOTS.anciennes_pages[old]);
export const newButtons = (text) => text.replace(OLD_BUTTONS, (_, b) => `« ${MOTS.anciens_boutons[b]} »`);
export const newWords = (text) => (typeof text === "string" ? newButtons(text.replace("dans le rapport d'extraction", "dans « Demandes déjà faites »")).replace(OLD_PAGES, (old) => `« ${pageName(pageOf(old, text))} »`) : text);
// Le même, où chaque page est un lien ; id : dossier. text : la phrase entière, dont part est un morceau.
export const linkedWords = (part, id, text = part) => {
  let out = "", at = 0;
  const said = newButtons(part);
  for (const m of said.matchAll(OLD_PAGES)) {
    const page = pageOf(m[0], text);
    out += `${esc(said.slice(at, m.index))}<a href="#/dossier/${esc(id)}/${page}">${esc(pageName(page))}</a>`;
    at = m.index + m[0].length;
  }
  return out + esc(said.slice(at));
};
