// Actions pendant l'attaque : tout ce que le compte a fait pendant les plages des sessions malveillantes, et qui l'a fait.
// « Non, l'employé » est masqué d'avance ; une étiquette le dit et le montre d'un clic.
import { getJSON } from "../api.js";
import { attrColumn, dateColumn, flagsColumn, listed, opColumn, rangeColumn, textColumn, whatColumns } from "../colonnes.js";
import { eventDetail, placeText } from "../evenement.js";
import { ipColumn } from "../ip.js";
import { attrName, MOTS } from "../mots.js";
import { envOf, missing, nothingHtml, readEnv, tablePage } from "../page.js";
import { itemKey, verdictColumn } from "../verdicts.js";

export default {
  async load(c) {
    const [data, env] = await Promise.all([getJSON(`/api/cases/${c.id}/activity`), readEnv(c)]);
    return { ...data, env };
  },
  render(ctx, data, ui) {
    const env = envOf(ctx, data.env);
    const source = (r) => MOTS.sources[r.source] || r.source;
    const view = { key: "actions", id: "actions", rows: data.rows, rowKey: (r) => r.item_key, own: itemKey, masked: { attribution: [attrName("legitimate")] },
      tone: (r) => (r.malicious === true ? "bad" : (r.flags || []).length && r.malicious === null ? "todo" : ""),
      empty: nothingHtml(data.activity_state, ctx.id),
      exports: [{ table: "activity", keyName: "event_ids", keys: (rs) => rs.map((r) => r.event_id) }],
      columns: [dateColumn("ts_utc", "Date"), opColumn(), ...whatColumns(), ipColumn(env), attrColumn(), flagsColumn("Étiquettes", { off: true }), rangeColumn(),
        listed("source", "Journal", { off: true, html: (r) => source(r), text: source, values: (r) => [source(r)] }), textColumn("session_id", "Session", { off: true }), verdictColumn()] };
    const page = tablePage(ctx, { say: "Qu'a fait le compte pendant que l'attaquant était connecté ?", missing: missing(data, ctx.id), views: [view],
      detail: (r) => eventDetail(ctx, env, { ...r, actor: r.upn }, { pairs: [["Plage", placeText(r.range_id)], ["Journal", source(r)], ["Session", r.session_id && `<span class="mono">${r.session_id.replace(/[^\w:.-]/g, "")}</span>`]] }) }, ui);
    env.onReputation = () => page.redraw();
    return page;
  },
};
