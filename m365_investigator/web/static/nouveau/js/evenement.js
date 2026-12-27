// Le détail d'un événement ou d'un élément du compte, le même dans toutes les pages : ses champs, un par ligne ; la raison
// de chaque étiquette et de « L'attaquant ? » ; puis, fermés, l'adresse IP, les événements rattachés et l'enregistrement de Microsoft.
import { esc } from "./api.js";
import { countryText } from "./countries.js";
import { datesHtml, shortHtml, whenHtml } from "./dates.js";
import { ipCell, ipPart } from "./ip.js";
import { attrName, attrTag, flagsHtml, MOTS, opName } from "./mots.js";
import { fieldTable, part, rawSection } from "./panel.js";
import { itemKey, verdictHtml } from "./verdicts.js";

const places = (r, key) => (r.dates || {})[key];

// Champs que le serveur donne (said.py) : une valeur, un groupe de valeurs, ou une liste d'éléments. Le nom vient toujours du serveur.
const valueHtml = ([text, at]) => datesHtml(text, at);
const pairHtml = ([name, ...value]) => `${name ? `<span class="mut">${esc(name)} :</span> ` : ""}${valueHtml(value)}`;
export function fieldPairs(r) {
  const out = [];
  for (const f of r.fields || []) {
    if (f.items) out.push([`${f.label} (${f.items.length})`, `<ul class="bare">${f.items.map((item) => `<li>${item.map(pairHtml).join(" ; ")}</li>`).join("")}</ul>`]);
    else if (f.fields) out.push([f.label, f.fields.map((x) => `<div>${pairHtml(x)}</div>`).join("")]);
    else if (f.label === null && (r.fields || []).length === 1) out.push(["Détail", datesHtml(r.detail_full || r.detail, r.detail_full ? null : places(r, "detail"))]);
    else out.push([f.label || "À noter", valueHtml(f.value)]);
  }
  return out;
}

// Étiquettes, et la raison que chaque règle donne.
export const flagPairs = (r) => (r.flags && r.flags.length ? [["Étiquettes", `<span class="tags">${flagsHtml(r.flags, false)}</span>${r.reasons ? `<div class="mut">${datesHtml(r.reasons, places(r, "reasons"))}</div>` : ""}`]] : []);

function linkedPart(linked, env) {
  if (!linked) return null;
  const n = linked.length;
  return part("rattaches", "Événements rattachés", n ? `${n} ${n > 1 ? "événements" : "événement"}` : "aucun", () => (n ? `<ul data-linked>${linked.map((e) =>
    `<li>${shortHtml(e.ts_utc)} : ${esc(opName(e.operation))}${opName(e.operation) === e.operation ? "" : ` <span class="mut">(${esc(e.operation)})</span>`}${e.actor ? `, par ${esc(e.actor)}` : ""}${e.ip ? `, depuis ${ipCell(e.ip, env)}` : ""}${e.result ? `, ${esc(e.result)}` : ""}</li>`).join("")}</ul>` : `<p class="mut">Aucun.</p>`));
}

// row : ligne d'un tableau ; op : son opération ; own : ses champs, quand la page les donne ; pairs : [[nom, HTML]] propres à la page.
export function eventDetail(ctx, env, row, { op = row.operation, own = null, pairs = [], refs = null, ts = row.ts_utc } = {}) {
  const known = opName(op) !== op;
  return {
    sig: JSON.stringify([row.flags, row.attribution, row.detail, row.reasons, (row.linked || []).length]),
    verdict: row.item_key !== undefined && row.malicious !== undefined ? verdictHtml(row.malicious, itemKey(row)) : "",
    sections: () => [
      fieldTable([["Date", ts && whenHtml(ts)], ...(own || fieldPairs(row)), ["Par", row.actor && !(row.fields || []).some((f) => f.label === "Par") && esc(row.actor)], ...flagPairs(row),
        [MOTS.attribution_titre, row.attribution && `${attrTag(row.attribution)}<div class="mut">${esc(MOTS.attributions_raisons[row.attribution] || attrName(row.attribution))}</div>`],
        ...pairs, ["Chez Microsoft", known && `<span class="mono">${esc(op)}</span>`]]),
      row.ip ? ipPart(row.ip, env, row.country_code ? countryText(row.country_code, row.n_signins ?? null) : null) : null,
      linkedPart(row.linked, env),
      rawSection(ctx.caseId, refs || [...(row.refs || [row.raw_ref]), ...(row.linked || []).map((e) => e.raw_ref)], ctx.page)],
  };
}
export const placeText = (v) => (v === null || v === undefined ? "" : typeof v === "number" ? `plage ${v}` : String(v));
