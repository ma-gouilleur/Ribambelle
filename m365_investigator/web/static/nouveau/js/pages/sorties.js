// Données sorties (F-122 à F-127) : ce qui a été lu, envoyé, téléchargé, partagé ou transféré pendant l'attaque.
import { esc, getJSON } from "../api.js";
import { attrColumn, dateColumn, listed, opColumn, rangeColumn, whatColumns } from "../colonnes.js";
import { datedColumn } from "../dates.js";
import { eventDetail, placeText } from "../evenement.js";
import { ipColumn } from "../ip.js";
import { askLink, envOf, missing, nothingHtml, readEnv, tablePage } from "../page.js";
import { itemKey, verdictColumn } from "../verdicts.js";

const TABS = [["mails_read", "Mails lus"], ["mails_sent", "Mails envoyés"], ["files", "Fichiers"], ["sharing", "Partages"], ["forwarding", "Transfert"], ["teams", "Teams"], ["ediscovery", "eDiscovery"], ["forms", "Forms"]];

// Le détail d'un mail, d'un fichier ou d'un partage, ici et dans la Synthèse.
export const sentDetail = (ctx, env, r) => eventDetail(ctx, env, r, { pairs: [["Qui est-ce", r.author && esc(r.author)], ["Plage", esc(placeText(r.range ?? r.range_id))], ["Relevés", r.photo && datedColumn("photo").html(r)]] });

export default {
  async load(c) {
    const [data, env] = await Promise.all([getJSON(`/api/cases/${c.id}/exfiltration`), readEnv(c)]);
    return { data, env };
  },
  render(ctx, { data, env: found }, ui) {
    const env = envOf(ctx, found), shared = data.sharing.shared_rows || [];
    const base = { rowKey: (r) => r.item_key, own: itemKey, tone: (r) => (r.malicious === true ? "bad" : r.highlight && r.malicious === null ? "todo" : ""),
      empty: nothingHtml(data.activity_state, ctx.id) };
    const columns = (all) => [dateColumn("ts_utc", "Date"), opColumn(), ...whatColumns(), listed("actor", "Par", { off: all !== "sharing" }), ...(all === "sharing" ? [listed("author", "Qui est-ce")] : []), ipColumn(env), attrColumn(),
      { ...rangeColumn("range"), html: (r) => esc(placeText(r.range ?? r.range_id)), text: (r) => placeText(r.range ?? r.range_id), values: (r) => [placeText(r.range ?? r.range_id) || "Hors plage"] },
      ...(all === "tout" ? [listed("tab", "Onglet", { off: true })] : []), { key: "photo", label: "Relevés", off: true, ...datedColumn("photo") }, verdictColumn()];
    const keysOf = (label, own) => (rs) => rs.filter((r) => (!r.tab || r.tab === label) && Boolean(r.shared) === own).map((r) => r.item_key);
    const tablesOf = ([key, label]) => [{ table: `exfiltration_${key}`, keyName: "item_keys", keys: keysOf(label, false) }, ...(key === "sharing" ? [{ table: "exfiltration_shared", keyName: "item_keys", keys: keysOf(label, true) }] : [])];
    const rowsOf = ([key, label]) => [...data[key].rows.map((r) => ({ ...r, tab: label, malicious: r.malicious ?? null })), ...(key === "sharing" ? shared.map((r) => ({ ...r, tab: label, shared: true })) : [])];
    const byTab = TABS.map((t) => [t, rowsOf(t)]);
    const launched = Boolean(data.sharing.shared_search.lost) || (data.sharing.shared_search.launches || []).length > 0;
    const ask = () => { const el = document.createElement("p"); el.className = "mut"; el.innerHTML = launched ? "" : `Les accès faits par d'autres à ces fichiers n'ont pas été demandés : ${askLink(ctx.id, "partages", "les demander")}.`; return el; };
    const views = [{ ...base, key: "tout", label: "Tout", id: "sorties", whole: true, rows: byTab.flatMap(([, rs]) => rs), columns: columns("tout"), exports: TABS.flatMap(tablesOf) },
      ...byTab.map(([t, rows]) => ({ ...base, key: t[0], label: t[1], id: `sorties_${t[0]}`, rows, columns: columns(t[0]), exports: tablesOf(t),
        ...(t[0] === "sharing" ? { above: ask } : {}), ...(t[0] === "forwarding" ? { empty: "Aucun transfert sur la boîte dans les données lues.", dateKey: null, columns: columns("forwarding").map((c) => ({ ...c, off: ["ts_utc", "ip", "actor", "attribution"].includes(c.key) || (c.off && c.key !== "photo") })) } : {}) }))];
    const page = tablePage(ctx, { say: "Qu'est-ce que l'attaquant a lu, envoyé ou téléchargé ?", missing: missing(data, ctx.id), views, copy: { tab: "exfiltration" },
      detail: (r) => sentDetail(ctx, env, r) }, ui);
    env.onReputation = () => page.redraw();
    return page;
  },
};
