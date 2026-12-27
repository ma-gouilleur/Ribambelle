// Changements du compte (F-097 à F-101) : ce qui a été modifié sur le compte et sa boîte, par qui, et la fiche du compte.
import { esc, getJSON } from "../api.js";
import { attrColumn, dateColumn, flagsColumn, listed, NA, opColumn, whatColumns } from "../colonnes.js";
import { datedColumn, fmtTs, minutesHtml, whenHtml } from "../dates.js";
import { eventDetail } from "../evenement.js";
import { ipColumn } from "../ip.js";
import { envOf, missing, readEnv, tablePage } from "../page.js";
import { entraDetail, entraView } from "./entra.js";
import { itemKey, verdictColumn } from "../verdicts.js";

const TABS = [["persistance", "Persistance"], ["admin", "Actions admin"], ["securite", "Sécurité du compte"]];
const wait = (r) => (r.flags || []).length > 0 && r.malicious === null;

// Le détail d'un élément du compte, ici et dans la Synthèse.
export const itemDetail = (ctx, env, r) => eventDetail(ctx, env, r, { pairs: [["Sorte", r.category && esc(r.category)], ["Relevés et plage", r.where && datedColumn("where").html(r)], ["Clé de l'élément", `<span class="mono">${esc(r.item_key)}</span>`]] });

export default {
  async load(c) {
    const [data, audit, env] = await Promise.all([getJSON(`/api/cases/${c.id}/account`), getJSON(`/api/cases/${c.id}/entra-audit`), readEnv(c)]);
    return { ...data, audit, env };
  },
  render(ctx, data, ui) {
    const env = envOf(ctx, data.env);
    const columns = (all) => [dateColumn("ts_utc", "Date"), opColumn("operation", "Élément ou action"), ...whatColumns("detail_full"), flagsColumn("Étiquettes"), ipColumn(env),
      { ...attrColumn() }, listed("actor", "Par", { off: true }), ...(all ? [{ ...listed("tabs", "Onglet", { off: true }), text: (r) => r.tabs.join(", "), html: (r) => esc(r.tabs.join(", ")), values: (r) => r.tabs }] : []),
      listed("category", "Sorte", { off: true }), { key: "where", label: "Relevés et plage", off: true, ...datedColumn("where") }, verdictColumn()];
    const base = { rowKey: (r) => r.item_key, own: itemKey, tone: (r) => (r.malicious === true ? "bad" : wait(r) ? "todo" : "") };
    const table = (key) => ({ table: `account_${key}`, keyName: "item_keys", keys: (rs) => rs.filter((r) => !r.tabs || r.tabs.includes(TABS.find(([k]) => k === key)[1])).map((r) => r.item_key) });
    // « Tout » : un élément que deux onglets montrent n'y est qu'une fois.
    const all = new Map();
    for (const [key, label] of TABS) {
      const s = data.sections[key];
      for (const r of s.rows) { const had = all.get(r.item_key); if (had) { had.tabs.push(label); if (!had.linked && r.linked) had.linked = r.linked; } else all.set(r.item_key, { ...r, tabs: [label] }); }
    }
    const views = [{ ...base, key: "tout", label: "Tout", id: "changements", whole: true, rows: [...all.values()], columns: columns(true), exports: TABS.map(([key]) => table(key)) },
      ...TABS.map(([key, label]) => ({ ...base, key, label, id: `changements_${key}`, rows: data.sections[key].rows, columns: columns(false), exports: [table(key)] })),
      { key: "fiche", label: "Fiche du compte", id: "fiche", count: null, section: false, dateKey: null, rowKey: (f) => f.key, rows: data.entra && !data.entra.reason ? data.entra.fields : [], detail: false,
        empty: esc((data.entra && data.entra.reason) || "La fiche du compte n'a pas été lue."), exports: [],
        columns: [{ key: "label", label: "Information" }, { key: "value", label: "Valeur", grow: true, text: (f) => f.value,
          html: (f) => (f.ts_utc ? fmtTs(f.ts_utc) + esc(f.value.slice(f.ts_utc.length)) : f.dates ? minutesHtml(f.value, f.dates) : f.value ? esc(f.value) : NA) }],
        above: () => { const el = document.createElement("p"); el.className = "mut"; if (data.entra && data.entra.read_utc) { el.innerHTML = `Lue le ${whenHtml(data.entra.read_utc)}.`; } return el; } }, entraView(env, data.audit.rows, new Set(all.keys()))];
    const page = tablePage(ctx, { say: "Qu'est-ce qui a été modifié sur le compte et sa boîte ?", missing: missing({ ...data, limits: [...(data.limits || []), ...(data.audit.limits || [])], older: [...(data.older || []), ...(data.audit.older || [])] }, ctx.id), views, copy: { tab: "compte" },
      detail: (r, v) => (v.key === "entra" ? entraDetail(ctx, env, r) : itemDetail(ctx, env, r)) }, ui);
    env.onReputation = () => page.redraw();
    return page;
  },
};
