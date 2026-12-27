// Chronologie : toutes les sources du dossier en un seul fil. Un même événement n'y est qu'une fois, avec ses journaux.
import { esc, getJSON } from "../api.js";
import { attrColumn, countryColumn, dateColumn, flagsColumn, opColumn, rangeColumn, textColumn, whatColumns } from "../colonnes.js";
import { shortHtml } from "../dates.js";
import { eventDetail, placeText } from "../evenement.js";
import { ipColumn } from "../ip.js";
import { MOTS } from "../mots.js";
import { envOf, missing, readEnv, tablePage } from "../page.js";
import { sessionDetail } from "../session.js";
import { itemKey, sessionKey, verdictColumn } from "../verdicts.js";

const names = (r) => r.sources.map((s) => MOTS.sources[s] || s);
const level = (r) => MOTS.niveaux[r.level] || r.level;

export default {
  async load(c) {
    const [data, env] = await Promise.all([getJSON(`/api/cases/${c.id}/timeline`), readEnv(c)]);
    return { ...data, env };
  },
  render(ctx, data, ui) {
    const env = envOf(ctx, data.env), own = (r) => (r.session_key ? sessionKey(r) : itemKey(r));
    for (const r of data.rows) if (r.operation === "session") r.operation = "Session";
    const view = { key: "tout", id: "chronologie", rows: data.rows, rowKey: (r) => r.item_key, own, empty: "Rien n'a encore été lu.",
      tone: (r) => ({ malveillant: "bad", "pré-marqué": "todo" }[r.malicious === true ? "malveillant" : r.malicious === false ? "autre" : r.level] || ""),
      exports: [{ table: "timeline", keyName: "item_keys", keys: (rs) => rs.map((r) => r.item_key) }],
      columns: [dateColumn("ts_utc", "Date"), opColumn(), ...whatColumns("detail_full"), ipColumn(env), attrColumn(),
        { key: "sources", label: "Journal", off: true, html: (r) => esc(names(r).join(", ")), text: (r) => names(r).join(", "), value: (r) => names(r).join(", "), values: names },
        { key: "level", label: "Signalé", off: true, html: (r) => esc(level(r)), text: level, value: level, values: (r) => [level(r)] },
        countryColumn("country_code", "Pays", { off: true }), textColumn("asn", "ASN", { off: true }), flagsColumn("Étiquettes", { off: true }), rangeColumn(), verdictColumn(own)] };
    const page = tablePage(ctx, { missing: missing(data, ctx.id), views: [view], detail(r) {
      if (!r.session_key) return eventDetail(ctx, env, r, { pairs: [["Plage", placeText(r.range_id)], ["Journal", esc(names(r).join(", "))]] });
      return sessionDetail(ctx, env, r.session_key, { ip: r.ip, countries: r.country_code, n_signins: r.n_signins, flags: r.flags, malicious: r.malicious });
    },
    say: data.ranges.length ? `Tout le dossier, dans l'ordre. L'attaque : ${data.ranges.slice(0, 2).map((r) => `plage ${esc(r.range_id)}, ${shortHtml(r.from_utc)} – ${shortHtml(r.to_utc)}`).join(" ; ")}${
      data.ranges.length > 2 ? ` ; et ${data.ranges.length - 2} autres plages` : ""}` : "Tout le dossier, dans l'ordre" }, ui);
    env.onReputation = () => page.redraw();
    return page;
  },
};
