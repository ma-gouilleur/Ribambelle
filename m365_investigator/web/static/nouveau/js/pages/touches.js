// Qui d'autre est touché ? : une ligne par personne que l'attaquant a pu atteindre ; dessous, ses événements, avec leur
// verdict. Ce que l'employé a fait, ce qui est hors de l'attaque et ce qui est jugé légitime attendent derrière une étiquette.
import { esc, getJSON } from "../api.js";
import { attrColumn, dateColumn, flagsColumn, listed, NA, opColumn, whatColumns } from "../colonnes.js";
import { envOf, missing, nothingHtml, readEnv, tablePage } from "../page.js";
import { createTable } from "../table.js";
import { itemKey, verdictColumn } from "../verdicts.js";
import { itemDetail } from "./changements.js";
import { sentDetail } from "./sorties.js";

const TABS = [["tout", "Tout"], ["mails", "Mails reçus"], ["fichiers", "Fichiers partagés"], ["boites", "Boîtes lues"], ["teams", "Teams"]];
const SAID = [["mail", "mail reçu", "mails reçus"], ["shared", "fichier partagé", "fichiers partagés"], ["opened", "accès à un fichier partagé", "accès à des fichiers partagés"], ["box"], ["teams", "lien envoyé par Teams", "liens envoyés par Teams"]];
const masked = (e) => e.aside || e.malicious === false;  // recalculé ici : un verdict change la liste aussitôt
// Le même texte que touched.happened, sur les événements montrés.
function happened(events) {
  return SAID.map(([kind, one, more]) => { const n = events.filter((e) => e.what_kind === kind).length; return !n ? "" : kind === "box" ? `sa boîte lue${n > 1 ? ` ${n} fois` : ""}` : `${n} ${n > 1 ? more : one}`; }).filter(Boolean).join(", ");
}

export default {
  async load(c) {
    const [data, env] = await Promise.all([getJSON(`/api/cases/${c.id}/touched`), readEnv(c)]);
    return { ...data, env };
  },
  render(ctx, data, ui) {
    const env = envOf(ctx, data.env);
    let all = Boolean(ui.all);
    // Personnes d'un onglet : nombre et dates sont ceux des événements montrés ; sans événement, pas de ligne.
    function peopleOf(tab) {
      const mine = new Map();
      for (const e of data.events) if ((tab === "tout" || e.tab === tab) && (all || !masked(e))) for (const k of e.people) { if (!mine.has(k)) mine.set(k, []); mine.get(k).push(e); }
      return data.people.filter((p) => mine.has(p.key)).map((p) => { const events = mine.get(p.key); return { ...p, events, what: happened(events), first_ts_utc: events[0].ts_utc, last_ts_utc: events.at(-1).ts_utc, count: events.length }; });
    }
    const columns = [{ key: "person", label: "Personne", strong: true, html: (p) => `${esc(p.person)}${p.person_name ? ` <span class="mut">${esc(p.person_name)}</span>` : ""}`, text: (p) => `${p.person} ${p.person_name || ""}` },
      listed("client", "Chez le client ?", { html: (p) => (p.client ? esc(p.client) : p.known ? NA : ""), text: (p) => p.client || "", values: (p) => [p.client || "Personne non nommée"] }), { key: "what", label: "Ce qui s'est passé", soft: true },
      dateColumn("first_ts_utc", "Première fois"), dateColumn("last_ts_utc", "Dernière fois"), { key: "count", label: "Événements" }];
    const states = new Map();  // réglages du tableau d'une personne, tant que la page est ouverte
    function eventsBox(p) {
      const box = document.createElement("section");
      box.className = "mini";
      box.innerHTML = `<div class="tools"><h3>${p.count > 1 ? `Ses ${p.count} événements` : "Son événement"}</h3></div><div class="slot"></div>`;
      const t = createTable({ id: "touches_evenements", label: "Événements de cette personne", rows: p.events, rowKey: (e) => e.item_key, dateKey: "ts_utc", ui: states.get(p.key), onDraw: () => { if (t0.table) states.set(p.key, t0.table.getState()); },
        tone: (e) => (e.malicious === true ? "bad" : (e.flags || []).length && e.malicious === null ? "todo" : ""),
        columns: [dateColumn("ts_utc", "Date"), opColumn(), ...whatColumns(), listed("actor", "Fait par"), attrColumn(), flagsColumn("Étiquettes", { off: true }), verdictColumn()],
        detail: (e) => (e.by_account ? itemDetail : sentDetail)(ctx, env, e) });
      t0.table = t;
      box.querySelector(".tools").append(t.tools.search, t.tools.filters, t.tools.chips, t.tools.count, Object.assign(document.createElement("span"), { className: "r" }));
      box.querySelector(".tools .r").append(t.tools.columns);
      box.querySelector(".slot").append(t.el);
      return box;
    }
    const t0 = { table: null };
    const keys = (rs) => rs.map((p) => `${all ? "tous" : "vus"} ${p.key}`);
    const eventKeys = (own) => (rs) => [...new Set(rs.flatMap((p) => p.events.filter((e) => e.by_account === own).map((e) => e.item_key)))];
    const base = { rowKey: (p) => p.key, dateKey: "first_ts_utc", empty: nothingHtml(data.activity_state, ctx.id), columns,
      exports: [{ table: "touched", keyName: "item_keys", keys, group: "Les personnes" }, { table: "account_propagation", keyName: "item_keys", keys: eventKeys(true), group: "Leurs événements" }, { table: "exfiltration_shared", keyName: "item_keys", keys: eventKeys(false), group: "Leurs événements" }] };
    const aside = document.createElement("span");
    aside.className = "chips";
    const drawAside = () => { const n = data.events.filter(masked).length;
      aside.innerHTML = !n ? "" : `<button type="button" class="chip" data-aside aria-pressed="${all}" title="Ce que l'employé a fait, ce qui est hors de l'attaque, et ce que vous avez jugé légitime.">${all ? `Masquer de nouveau ${n > 1 ? `ces ${n} événements` : "cet événement"}` : `Montrer aussi ${n} ${n > 1 ? "événements masqués" : "événement masqué"}`}</button>`; };
    const views = TABS.map(([key, label]) => ({ ...base, key, label, id: `touches_${key}`, rows: () => peopleOf(key), tools: () => [aside] }));
    const page = tablePage(ctx, { say: "Les personnes que l'attaquant a pu atteindre depuis ce compte", missing: missing(data, ctx.id), views, copy: { alone: true },
      detail: (p) => ({ sig: JSON.stringify(p.events.map((e) => [e.item_key, e.malicious])), sections: () => [eventsBox(p)] }),
      judged(key, value) { for (const e of data.events) if (itemKey(e) === key) e.malicious = value; if (ctx.alive()) refresh(); } }, ui);
    const refresh = () => { drawAside(); for (const v of views) page.tableOf(v).setRows(peopleOf(v.key)); page.redraw(); };
    drawAside();
    ctx.work.addEventListener("click", (ev) => { if (ev.target.closest("[data-aside]")) { all = !all; refresh(); } }, { signal: ctx.gone });
    env.onReputation = refresh;
    return { snapshot: () => ({ ...page.snapshot(), all }) };
  },
};
