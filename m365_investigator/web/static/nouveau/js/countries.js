// Pays en nom et code : « France (FR) ». Même règle et même table que countries.py ;
// les données reçues gardent les codes. Table illisible : les codes restent affichés.
import { esc } from "./api.js";

const TIE = " ou ";
const NAMES = await fetch(new URL("../../commun/countries-fr.json", import.meta.url))
  .then((r) => (r.ok ? r.json() : { names: {} })).then((t) => t.names, () => ({}));
const known = (code) => Object.hasOwn(NAMES, code);
export const countryName = (code) => (known(code) ? NAMES[code] : code);

function one(codes) {
  const parts = codes.split(TIE);
  if (!parts.some(known)) return codes;
  return `${parts.map((p) => (known(p) ? NAMES[p] : p)).join(TIE)} (${codes})`;
}

// Code, égalité (« DE ou NL »), liste, ou résumé d'une session (« FR (3) »). Avec total, le nombre de connexions
// de la session : les connexions sans pays comptent comme « pays inconnu »,
// écrit en dernier ; un seul pays s'écrit sans nombre (« France (FR) »), plusieurs avec le leur. Sans total,
// chaque pays garde son nombre.
export function countryText(text, total = null) {
  if (!text) return text;
  const parts = text.split(", ");
  const counted = parts.map((part) => part.match(/^(.+) \((\d+)\)$/));
  if (!counted.every(Boolean)) return parts.map((p, i) => (counted[i] ? `${one(counted[i][1])} ×${counted[i][2]}` : one(p))).join(", ");
  const entries = counted.map((m) => [one(m[1]), Number(m[2])]);
  const unknown = (total ?? 0) - entries.reduce((sum, [, n]) => sum + n, 0);
  if (total != null && unknown > 0) entries.push(["pays inconnu", unknown]);
  if (total != null && entries.length === 1) return entries[0][0];
  return entries.map(([name, n]) => `${name} ×${n}`).join(", ");
}

// Affichage, filtre (sur le texte affiché) et tri d'une colonne de pays (createTable).
export function countryColumn(key) {
  const shown = (r) => countryText(r[key], r.n_signins ?? null);
  return { html: (r) => (r[key] ? esc(shown(r)) : `<span class="na">non disponible</span>`), value: shown };
}
