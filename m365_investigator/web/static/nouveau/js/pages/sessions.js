// Sessions : la liste et quatre regroupements ; juger une session, ou toutes celles que laissent les filtres.
import { esc, getJSON, plain, postJSON } from "../api.js";
import { countryColumn, dateColumn, flagsColumn, listed, NA, yesNo } from "../colonnes.js";
import { countryText } from "../countries.js";
import { datesHtml, datesText, shortHtml, tsText } from "../dates.js";
import { ipColumn } from "../ip.js";
import { LABELS } from "../mots.js";
import { envOf, missing, readEnv, tablePage } from "../page.js";
import { sessionDetail } from "../session.js";
import { sessionKey, verdictColumn } from "../verdicts.js";

const L = LABELS.SESSION_LABELS;
const NAMES = { ...LABELS.SYNTHESIS_LABELS, succeeded: "Connexions réussies", failed: "En échec" };
const GROUPS = [
  ["synthesis_provenance", "Par provenance", ["country_code", "organization", "os", "user_agent", "succeeded", "failed"]],
  ["synthesis_countries", "Par pays", ["session", "flags", "country_code", "user_agent", "succeeded", "failed", "note"]],
  ["synthesis_networks", "Par réseau", ["country_code", "connection_type", "organization", "network", "top_ip", "succeeded", "failed"]],
  ["synthesis_devices", "Par machine", ["device_name", "registered_utc", "os", "trust_type", "user_agent", "country_code", "ips", "succeeded", "failed", "note"]],
];
const many = (n, one, more) => `${n} ${n > 1 ? more : one}`;
const shown = (key, r) => (key === "country_code" ? plain(countryText(r[key])) : plain(r[key]));

function groupColumn(key) {
  const col = { key, label: NAMES[key], text: (r) => shown(key, r) };
  if (key === "succeeded" || key === "failed") return col;
  if (key === "session") {
    return { ...col, date: true, value: (r) => r.first_ts_utc, text: (r) => `${tsText(r.first_ts_utc)} ${r.session_key}`,
      html: (r) => `${shortHtml(r.first_ts_utc)} <span class="mut mono" title="${esc(r.session_key)}">${esc(r.session_key.slice(0, 13))}</span>` };
  }
  if (key === "registered_utc") return dateColumn(key, col.label);
  if (key === "flags") return flagsColumn();
  if (key === "note") return { ...col, text: (r) => (r.note ? datesText(r.note, (r.dates || {}).note) : ""), html: (r) => (r.note ? datesHtml(r.note, (r.dates || {}).note) : "") };
  // Une valeur qui peut être exclue a son bouton à côté d'elle.
  return { ...col, value: (r) => (r[key] === null ? null : shown(key, r)), text: (r) => [shown(key, r), key === "organization" ? r.network_note : ""].filter(Boolean).join(" "),
    html: (r) => `${r[key] === null ? NA : esc(shown(key, r)).replace(/\n/g, ", ")}${key === "organization" && r.network_note ? ` <span class="mut">${esc(r.network_note)}</span>` : ""}${
      r.exclude[key] ? ` <button type="button" class="btn small" data-exclude="${esc(key)}" title="${esc(`${NAMES[key]} : ${shown(key, r)}`)}">Exclure</button>` : ""}` };
}

export default {
  async load(c) {
    const [data, env] = await Promise.all([getJSON(`/api/cases/${c.id}/sessions`), readEnv(c)]);
    return { ...data, env };
  },
  render(ctx, data, ui) {
    const env = envOf(ctx, data.env), rows = data.rows, syn = data.synthesis;
    const malicious = () => rows.filter((r) => r.malicious === true);

    // Une session dont toutes les connexions sont exclues est masquée, sauf si elle est malveillante. Décochée ensuite, elle reste là jusqu'à ce que
    // la page soit rouverte ou qu'une autre exclusion soit posée.
    let kept = new Set([...malicious().map((r) => r.session_key), ...(ui.kept || [])]);
    let gone = new Set(syn.excluded);
    let see = Boolean(ui.see);  // montre les sessions masquées qui ont une étiquette
    let pick = ui.pick || null;  // « Voir ces sessions » : {label, keys}
    const isMasked = (r) => gone.has(r.session_key) && !kept.has(r.session_key);
    const shows = (r) => (see ? isMasked(r) && (r.flags || []).length > 0 : !isMasked(r) && (!pick || pick.keys.includes(r.session_key)));

    const list = { key: "liste", label: "Liste", id: "sessions", rows, rowKey: (r) => r.session_key, dateKey: "period", own: sessionKey, prefilter: shows,
      exports: [{ table: "sessions", keyName: "session_keys", keys: (rs) => rs.map((r) => r.session_key) }], extra: () => ({ masked_only: see }),
      tone: (r) => (r.malicious === true ? "bad" : (r.flags || []).length && r.malicious === null ? "todo" : ""), empty: "Aucune session.",
      columns: [
        dateColumn("period", L.period, { value: (r) => r.first_ts_utc, text: (r) => `${tsText(r.first_ts_utc)} ${tsText(r.last_ts_utc)} ${r.is_pseudo ? "sans identifiant" : ""}`,
          html: (r) => `${shortHtml(r.first_ts_utc)} – ${shortHtml(r.last_ts_utc)}${r.is_pseudo ? ' <span class="tag no" title="Microsoft n\'a pas donné d\'identifiant : ces connexions sont réunies par IP et par jour.">sans identifiant</span>' : ""}${
            gone.has(r.session_key) ? ' <span class="tag no">toutes ses connexions sont exclues</span>' : ""}` }),
        { ...ipColumn(env, "top_ip") }, countryColumn("countries", L.countries), listed("top_device", "Appareil"), listed("top_os", "Système"),
        { key: "n_signins", label: L.n_signins, html: (r) => `<span class="num">${esc(r.n_signins)}</span>${r.any_success === false ? ' <span class="mut">en échec</span>' : ""}` },
        yesNo("any_success", L.any_success, { off: true }), yesNo("any_interactive", L.any_interactive, { off: true }), flagsColumn("Étiquettes"), verdictColumn(sessionKey)],
      tools: () => [judgeAll, exclusions], above: () => notice };

    // --- Étiquettes au-dessus de la liste : le regroupement choisi, et les exclusions ---
    const exclusions = document.createElement("span");
    exclusions.className = "chips";
    function drawExclusions() {
      const masked = rows.filter(isMasked), signalled = masked.filter((r) => (r.flags || []).length).length, n = syn.exclusions.length;
      exclusions.innerHTML = `${pick ? `<button type="button" class="chip" data-unpick title="Montrer toutes les sessions">${esc(pick.label)} <span aria-hidden="true">✕</span></button>` : ""}${
        n ? `<button type="button" class="chip" data-unexclude title="Ne plus rien exclure">${many(n, "exclusion", "exclusions")}, ${many(masked.length, "session masquée", "sessions masquées")} <span aria-hidden="true">✕</span></button>` : ""}${
        signalled || see ? `<button type="button" class="chip todo" data-see aria-pressed="${see}">${see ? "Revenir à la liste" : `Voir ${signalled > 1 ? `les ${signalled} masquées` : "la session masquée"} avec une étiquette`}</button>` : ""}`;
    }
    const notice = document.createElement("div");
    const judgeAll = document.createElement("span");
    judgeAll.innerHTML = `<button type="button" class="btn" data-judge-all>Juger les sessions affichées</button>`;

    // --- Regroupements ---
    const groups = syn.n_signins ? GROUPS.map(([t, label, keys]) => ({ key: t, label, id: t, detail: false, dateKey: null, rowKey: (r) => r.item_key, rows: () => syn.tables[t].rows,
      exports: [{ table: t, keyName: "item_keys", keys: (rs) => rs.map((r) => r.item_key) }], section: false, apart: "synthese", empty: "Aucune ligne.",
      columns: [...keys.map(groupColumn), { key: "voir", label: "Sessions", sortable: false, text: (r) => String(r.session_keys.length), value: (r) => r.session_keys.length,
        html: (r) => `<span class="num">${r.session_keys.length}</span>${r.session_keys.length ? ` <button type="button" class="btn small" data-pick="${esc(r.item_key)}">Voir ces sessions</button>` : ""}` }],
      above: () => chipsOf(t) })) : [];
    function chipsOf() {
      const el = document.createElement("div");
      el.className = "chips-row";
      el.innerHTML = syn.exclusions.length ? `<span class="mut">Exclus :</span> ${syn.exclusions.map((e, i) => `<button type="button" class="chip" data-restore="${i}" title="Ne plus exclure">${esc(e.label)} <span aria-hidden="true">✕</span></button>`).join("")}` : "";
      return el;
    }

    const page = tablePage(ctx, { missing: missing(data, ctx.id), say: `<span data-say></span>`, views: [list, ...groups],
      copy: { tab: "sessions", grouped: true, extra: () => ({ masked_only: see }) },
      detail: (r) => sessionDetail(ctx, env, r.session_key, { ip: r.top_ip, countries: r.countries, n_signins: r.n_signins, flags: r.flags, malicious: r.malicious }),
      judged: (key, value) => { if (value) kept.add(key.slice(2)); say(); drawExclusions(); } }, ui);
    env.onReputation = () => page.tableOf(list).redraw();

    function say() {
      const n = malicious().length;
      ctx.work.querySelector("[data-say]").textContent = rows.length ? `${many(n, "session malveillante", "sessions malveillantes")} sur ${rows.length}` : "Qui s'est connecté, d'où, et était-ce l'employé ?";
    }
    const redraw = () => { drawExclusions(); page.tableOf(list).setPrefilter(shows); };
    say();
    drawExclusions();

    async function setExclusion(changes, posed) {
      try { for (const [field, value, excluded] of changes) Object.assign(syn, await postJSON(`/api/cases/${ctx.id}/exclusions`, { field, value, excluded })); }
      catch (e) { ctx.say(`Exclusions inchangées : ${e.message}`); return; }
      if (!ctx.alive()) return;
      gone = new Set(syn.excluded);
      if (posed) kept = new Set(malicious().map((r) => r.session_key));
      if (see && !rows.some((r) => isMasked(r) && (r.flags || []).length)) see = false;
      for (const g of groups) page.tableOf(g).setRows(syn.tables[g.key].rows);
      redraw();
      page.redraw();
    }
    ctx.work.addEventListener("click", async (ev) => {
      const b = ev.target.closest("button");
      if (!b) return;
      const d = b.dataset;
      if (d.pick !== undefined) {
        const g = page.current(), r = syn.tables[g.key].rows.find((x) => x.item_key === d.pick);
        const keys = GROUPS.find(([t]) => t === g.key)[2].filter((k) => ["country_code", "organization", "os", "connection_type", "device_name", "session"].includes(k));
        pick = { label: keys.map((k) => (k === "session" ? tsText(r.first_ts_utc) : shown(k, r).replace(/\n/g, ", "))).join(", "), keys: r.session_keys };
        see = false;
        redraw();
        page.select("liste");
      } else if (d.unpick !== undefined) { pick = null; redraw(); }
      else if (d.see !== undefined) { see = !see; pick = null; redraw(); }
      else if (d.exclude !== undefined) {
        const r = page.tableOf(page.current()).rowOf(b);
        await setExclusion([[...r.exclude[d.exclude], true]], true);
      } else if (d.restore !== undefined) { const e = syn.exclusions[+d.restore]; await setExclusion([[e.field, e.value, false]], false); }
      else if (d.unexclude !== undefined) await setExclusion(syn.exclusions.map((e) => [e.field, e.value, false]), false);
      else if (d.judgeAll !== undefined) askAll();
      else if (d.all !== undefined && b.closest("[data-confirm]")) await judgeThem({ true: true, false: false, null: null }[d.all]);
    }, { signal: ctx.gone });

    // « Juger les sessions affichées » : le même verdict pour toutes les lignes que laissent les filtres, après confirmation de leur nombre.
    let asked = [];
    function askAll() {
      asked = page.tableOf(list).filtered().map((r) => r.session_key);
      notice.innerHTML = asked.length ? `<div class="note" data-confirm role="group" aria-label="Confirmation"><p>Donner le même verdict à ${asked.length > 1 ? `ces ${asked.length} sessions` : "cette session"} ?</p>
        <p class="buttons"><button type="button" class="btn go" data-all="true">Juger ${asked.length > 1 ? "malveillantes" : "malveillante"}</button> <button type="button" class="btn" data-all="false">Juger ${asked.length > 1 ? "légitimes" : "légitime"}</button>
        <button type="button" class="btn" data-all="null">Retirer ${asked.length > 1 ? "leurs verdicts" : "son verdict"}</button> <button type="button" class="btn" data-all="cancel">Ne rien changer</button></p></div>` : `<p class="note">Aucune session affichée.</p>`;
      const first = notice.querySelector("button");
      if (first) first.focus();
    }
    async function judgeThem(value) {
      notice.innerHTML = "";
      if (value === undefined) return;
      try { await postJSON(`/api/cases/${ctx.id}/verdicts`, { session_keys: asked, malicious: value }); }
      catch (e) { ctx.say(`Verdicts pas enregistrés : ${e.message}`); return; }
      for (const r of rows) if (asked.includes(r.session_key)) { r.malicious = value; if (value) kept.add(r.session_key); }
      if (ctx.alive()) { say(); page.tableOf(list).redraw(); ctx.reload(); }
    }
    return { snapshot: () => ({ ...page.snapshot(), kept: [...kept], see, pick }) };
  },
};
