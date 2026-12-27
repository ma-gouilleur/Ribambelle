// « Journal Entra brut », dernier onglet de « Changements du compte » : toutes les lignes de l'audit Entra, faites par le
// compte ou sur lui, avec leurs cibles et ce qu'elles ont changé.
import { esc } from "../api.js";
import { attrColumn, dateColumn, flagsColumn, listed, NA, opColumn, rangeColumn } from "../colonnes.js";
import { eventDetail, placeText } from "../evenement.js";
import { ipColumn } from "../ip.js";
import { itemKey, verdictColumn } from "../verdicts.js";

const inline = (v) => (v ? esc(String(v).split("\n").join(" ; ")) : NA);
const inFull = (v) => (v ? String(v).split("\n").map(esc).join("<br>") : "");
const failed = (r) => r.result && String(r.result).toLowerCase() !== "success";
const said = (r) => (!r.result ? "non disponible" : failed(r) ? `Échec${r.result_reason ? ` : ${r.result_reason}` : ""}` : "Réussi");

// others : clés des lignes que les autres onglets montrent déjà.
export function entraView(env, rows, others) {
  const twice = rows.filter((r) => others.has(r.item_key)).length;
  return { key: "entra", label: "Journal Entra brut", id: "entra", rows, section: false, rowKey: (r) => r.item_key, own: itemKey,
    tone: (r) => (r.malicious === true ? "bad" : (r.flags || []).length && r.malicious === null ? "todo" : ""),
    exports: [{ table: "entra_audit", keyName: "event_ids", keys: (rs) => rs.map((r) => r.id) }],
    above: () => { const el = document.createElement("p"); el.className = "mut"; el.textContent = `Tout ce qu'Entra a enregistré, sans tri. ${!twice ? "Aucune" : twice} de ces ${rows.length} lignes ${twice > 1 ? "sont" : "est"} déjà dans les autres onglets.`; return el; },
    columns: [dateColumn("ts_utc", "Date"), opColumn("activity", "Action"), { key: "target_details", label: "Sur quoi", grow: true, html: (r) => inline(r.target_details), text: (r) => r.target_details || "" },
      listed("initiated_by", "Par"), ipColumn(env), { key: "result", label: "Résultat", html: (r) => (failed(r) ? `<span class="tag bad">Échec</span>` : r.result ? "Réussi" : NA), text: said, value: said, values: (r) => [failed(r) ? "Échec" : said(r)] },
      attrColumn(), listed("category", "Catégorie", { off: true }), listed("service", "Service", { off: true }), rangeColumn(),
      { key: "modified_properties", label: "Ce qui a changé", off: true, grow: true, html: (r) => inline(r.modified_properties), text: (r) => r.modified_properties || "" }, flagsColumn("Étiquettes", { off: true }), verdictColumn()] };
}
export const entraDetail = (ctx, env, r) => eventDetail(ctx, env, { ...r, actor: r.initiated_by }, { op: r.activity, own: [["Sur quoi", inFull(r.target_details) || "Aucune cible."]],
  pairs: [["Résultat", esc(said(r))], ["Ce qui a changé", inFull(r.modified_properties)], ["Catégorie", r.category && esc(r.category)], ["Service", r.service && esc(r.service)], ["Plage", placeText(r.range_id)]] });
