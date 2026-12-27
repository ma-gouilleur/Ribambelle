// Demandes déjà faites : chaque envoi, le résultat de chaque demande, les recherches laissées chez le client, et le journal
// détaillé avec les appels à Microsoft. Ce qu'une version précédente de l'outil n'a pas gardé est dit « non enregistré ».
import { esc, getJSON, plain } from "../api.js";
import { dateColumn, listed, NA, textColumn } from "../colonnes.js";
import { copyButton, downloadButton } from "../copies.js";
import { briefsHtml, datesText, eventHtml, fmtTs, minutesHtml, phraseHtml, saidHtml, shortHtml, whenHtml } from "../dates.js";
import { LABELS, MOTS, opName, pageName } from "../mots.js";
import { missing, tablePage } from "../page.js";
import { fieldTable } from "../panel.js";
import { createTable } from "../table.js";

const OUTCOMES = { done: ["Terminé", "no"], stopped: ["Arrêté à votre demande", "no"], killed: ["Arrêté en route", "bad"], error: ["En échec", "bad"], running: ["En cours", "todo"], choice: ["Arrêté : compte à choisir", "todo"] };
const STATUS_TONES = { denied_role: "bad", error: "bad", incomplete: "todo" };  // « Lu, rien trouvé » n'est pas un échec
const CHANGES = { verified: "constaté dans son journal d'audit", unverified: "pas vérifié" };
const RESULTS = { read: "résultat lu", unread: "créée, résultat pas lu", failed: "créée, résultat pas lu" };
const LOST = `<span class="mut">non enregistré à cette demande</span>`;
const { API_LABELS, CALL_LABELS } = LABELS;
// Un envoi porte le nom qu'a aujourd'hui sa ligne de « Demander des données ».
const asked = (label) => { const old = Object.keys(MOTS.anciennes_demandes).find((k) => label.startsWith(k)); return old ? MOTS.anciennes_demandes[old] + label.slice(old.length) : label; };
const cap = (t) => (t ? t[0].toLocaleUpperCase("fr") + t.slice(1) : t);
const statusTag = (r) => (STATUS_TONES[r.status] ? `<span class="tag ${STATUS_TONES[r.status]}">${esc(r.result)}</span>` : `<span class="${r.status === "collected" ? "" : "mut"}">${esc(r.result)}</span>`);
const soughtHtml = (r) => briefsHtml(r.sought.text, r.sought.dates);
const soughtText = (r) => datesText(r.sought.text, r.sought.dates);
const many = (n, one, more) => `${n} ${n > 1 ? more : one}`;
const whyHtml = (e) => (e.said ? minutesHtml(e.said.text, e.said.dates, (part) => phraseHtml(part)) : phraseHtml(e.reason));
const val = (v) => (v === null || v === undefined || v === "" ? NA : esc(plain(v)));
const codes = (list) => (list && list.length ? list.map((s) => `<code>${esc(s)}</code>`).join(" ") : NA);
const line = (n, h) => (h ? `<dt>${esc(n)}</dt><dd>${h}</dd>` : "");
const outcome = (l) => (l.nothing_sent ? ["Dossier mis à jour, rien envoyé", "no"] : OUTCOMES[l.outcome] || [l.outcome, "no"]);
const account = (l) => (l.auth && l.auth.account) || "";
// Échecs d'un envoi : ils se voient sans l'ouvrir.
const failures = (l) => [...(l.sources || []), ...l.intervals].filter((s) => ["error", "denied_role", "incomplete"].includes(s.status)).length;

function resultsHtml(l) {
  const rows = [...(l.sources || []).map((s) => [s.source_id, s]), ...l.intervals.map((i) => [i.display_name || `recherche ${i.n}`, i])];  // le nom interne, au survol
  if (!rows.length) return "";
  return `<section><h3>Résultats</h3><ul data-results>${rows.map(([name, s]) => `<li title="${esc(name)}"><b>${esc(s.request)}</b> : ${soughtHtml(s)}. ${statusTag(s)}${s.event_count === null || s.event_count === undefined ? "" : `, ${many(s.event_count, "enregistrement", "enregistrements")}`}${
    s.from_utc ? `<div class="mut">${shortHtml(s.from_utc)} – ${shortHtml(s.to_utc)}${s.api_used ? `, API ${esc(API_LABELS[s.api_used] || s.api_used)}` : ""}</div>` : ""}${s.reason ? `<div>${whyHtml(s)}</div>` : ""}</li>`).join("")}</ul></section>`;
}
function connectionHtml(l) {
  if (l.nothing_sent) return "";
  const a = l.auth, lost = l.missing.includes("auth");
  if (!a && !lost) return "";
  const granted = l.auth_view && l.auth_view.granted_scopes;
  return `<section><h3>Connexion</h3>${lost ? LOST : `<dl>${line("Compte", val(a.account))}${line("Identifiant", `<span class="mono">${val(a.account_object_id)}</span>`)}${line("Application", `<span class="mono">${val(a.client_id)}</span>`)}${
    line("Page Microsoft", a.interactive_login_utc ? `ouverte le ${whenHtml(a.interactive_login_utc)}` : "pas ouverte, connexion déjà faite")}${line("Droits demandés", codes(a.requested_scopes))}${
    line("Droits obtenus", granted ? granted.map((g) => `<code>${esc(g.scope)}</code>${g.already_granted ? " (déjà accordé chez ce client)" : ""}`).join(" ") : NA)}</dl>`}</section>`;
}
function leftHtml(l) {
  if (l.nothing_sent) return "";
  if (l.task === "geo" || l.task === "hibp") return `<section><h3>Envoyé hors du poste</h3><p>${l.missing.includes("sent") ? LOST : val(l.sent)}</p></section>`;
  const queries = l.missing.includes("queries") ? LOST : l.queries.length ? `<ul>${l.queries.map((q) => `<li>${esc(q.name || "")} <span class="mono">${esc(q.id || "")}</span>, créée le ${whenHtml(q.created_utc)}${q.result ? `, ${esc(RESULTS[q.result] || q.result)}` : ""}</li>`).join("")}</ul>` : "aucune";
  const t = l.tenant_changes, changes = l.task !== "collect" ? "" : !t ? NA : `${esc(CHANGES[t.status] || t.status)}${t.reason ? `, ${phraseHtml(t.reason)}` : ""}${(t.items || []).length ? `<ul>${t.items.map((x) => `<li>${esc(x.activity)}, ${fmtTs(x.activity_utc)}${x.target ? `, ${esc(x.target)}` : ""}${x.note ? `, ${esc(x.note)}` : ""}</li>`).join("")}</ul>` : ""}`;
  return `<section><h3>Laissé chez le client</h3><dl>${line("Recherches Purview", queries)}${line("Autres créations", changes)}</dl></section>`;
}

// Le détail d'une lecture : ce que l'outil et Microsoft en disent sous leurs noms, et les décomptes de l'activité, opération par opération.
const resultDetail = (r) => ({ sig: JSON.stringify([r.status, r.event_count]), sections: () => [
  fieldTable([["Nom interne", `<span class="mono">${esc(r.source_id)}</span>`], ["API", r.api_used && esc(API_LABELS[r.api_used] || r.api_used)], [/^(GET|POST|Get-|Search-)/.test(r.endpoint || "") ? "Adresse appelée" : "Recherche Purview", r.endpoint && `<span class="mono">${esc(r.endpoint)}</span>`]]),
  r.counts.length ? `<section><h3>Dans toute l'activité lue</h3><table class="t"><thead><tr><th>Sorte</th><th>Action</th><th>Nombre</th></tr></thead><tbody>${r.counts.map((c) => (c.operations.length ? c.operations : [null]).map((o, i) => `<tr><td>${i ? "" : `${esc(c.label)}${c.count === null ? "" : ` : ${c.count}`}`}</td><td>${o ? `<span title="${esc(o.operation)}">${esc(opName(o.operation))}</span>` : `<span class="mut">${c.reason ? whyHtml(c) : "aucune"}</span>`}</td><td class="num">${o ? o.count : ""}</td></tr>`).join("")).join("")}</tbody></table></section>` : null] });

// Journal et appels d'un envoi, lus à l'ouverture seulement.
function journalSection(ctx, l) {
  const el = document.createElement("section"), id = ctx.id;
  if (!l.log) { el.innerHTML = `<h3>Journal</h3><p>${LOST}</p>`; return el; }
  el.innerHTML = `<details data-journal data-part="journal"><summary>Lire le journal détaillé</summary><pre>Chargement…</pre></details>${l.task === "geo" || l.task === "hibp" ? "" : `<details data-calls data-part="appels"><summary>Voir chaque appel à Microsoft</summary><div data-calls-box><p class="mut">Chargement…</p></div></details>`}`;
  const [journal, calls] = [el.querySelector("[data-journal]"), el.querySelector("[data-calls]")];
  journal.addEventListener("toggle", async () => {
    if (!journal.open || journal.dataset.read) return;
    journal.dataset.read = "1";
    const pre = journal.querySelector("pre");
    try {
      const found = (await getJSON(`/api/cases/${id}/logs?task=${l.task}`)).logs.find((g) => g.file === l.log);
      pre.innerHTML = found ? found.lines.map((x) => `${x.ts_utc ? whenHtml(x.ts_utc) : ""}  ${eventHtml(x, id)}`).join("\n") : "Journal introuvable.";
    } catch (e) { delete journal.dataset.read; pre.textContent = e.message; }
  });
  if (calls) {
    calls.addEventListener("toggle", async () => {
      if (!calls.open || calls.dataset.read) return;
      calls.dataset.read = "1";
      const box = calls.querySelector("[data-calls-box]");
      let data;
      try { data = await getJSON(`/api/cases/${id}/calls?log=${encodeURIComponent(l.log)}`); }
      catch (e) { delete calls.dataset.read; box.innerHTML = `<p class="note bad">${esc(e.message)}</p>`; return; }
      if (!data.recorded) { box.innerHTML = `<p>${LOST}</p>`; return; }
      const said = [data.incomplete, data.unreadable ? `Détail des appels illisible (${data.unreadable}).` : null].filter(Boolean);
      box.innerHTML = `${said.map((t) => `<p class="note bad">${saidHtml(t)}</p>`).join("")}<div class="tools"></div><div data-list></div>`;
      const table = createTable({ id: "appels", label: "Appels à Microsoft", rows: data.rows, rowKey: (r) => r.item_key, dateKey: null, emptyText: "Aucun appel.", columns: [dateColumn("ts_utc", "Date"), listed("service", CALL_LABELS.service),
        textColumn("request", CALL_LABELS.request), textColumn("filters", CALL_LABELS.filters), textColumn("response", CALL_LABELS.response), textColumn("message", CALL_LABELS.message), { key: "duration_s", label: CALL_LABELS.duration_s }, { key: "event_count", label: CALL_LABELS.event_count }, dateColumn("end_utc", CALL_LABELS.end_utc, { off: true })] });
      const body = () => ({ log: l.log, item_keys: table.filtered().map((r) => r.item_key) });
      box.querySelector(".tools").append(table.tools.search, table.tools.filters, table.tools.columns, downloadButton({ caseId: ctx.caseId, parts: () => [{ table: "calls", body: body() }], place: "appels" }),
        copyButton({ caseId: ctx.caseId, page: ctx.page, one: () => ({ route: "export", body: { table: "calls", ...body(), format: "llm" } }) }), table.tools.chips, table.tools.count);
      box.querySelector("[data-list]").replaceWith(table.el);
    });
  }
  return el;
}

export default {
  needsBase: false,
  load: (c) => getJSON(`/api/cases/${c.id}/collection`),
  render(ctx, d, ui) {
    const changes = ((d.report || {}).tenant_changes || {}).items || [];
    const views = [
      { key: "envois", label: "Envois", id: "envois", dir: -1, rows: d.launches, rowKey: (l) => l.item_key, dateKey: "started_utc", tone: (l) => (failures(l) || ["error", "killed"].includes(l.outcome) ? "bad" : ""), empty: "Aucune demande n'a encore été envoyée.",
        exports: [{ table: "launches" }],
        columns: [dateColumn("started_utc", "Date"), { key: "label", label: "Demande", grow: true, html: (l) => esc(asked(l.label)), text: (l) => asked(l.label), values: (l) => [asked(l.label)] }, { key: "outcome", label: "Résultat", html: (l) => { const n = failures(l), [t, tone] = outcome(l); return `<span class="tag ${tone}">${esc(t)}</span>${n ? ` <span class="tag bad">${many(n, "échec", "échecs")}</span>` : ""}`; },
          text: (l) => `${outcome(l)[0]} ${failures(l) ? many(failures(l), "échec", "échecs") : ""}`, value: (l) => outcome(l)[0], values: (l) => [failures(l) ? "Avec un échec" : outcome(l)[0]] },
          { key: "account", label: "Compte utilisé", html: (l) => (account(l) ? esc(account(l)) : `<span class="mut">aucun</span>`), text: account, value: account, values: (l) => [account(l) || "aucun"] }, dateColumn("finished_utc", "Fin", { off: true })] },
      { key: "sources", label: "Résultat de chaque demande", id: "resultats", rows: d.results, rowKey: (r) => `${r.source_id} ${r.from_utc} ${r.endpoint}`, dateKey: null, exports: [{ table: "extraction" }], empty: "Rien n'a encore été lu.",
        tone: (r) => (STATUS_TONES[r.status] === "bad" ? "bad" : ""), detail: true,
        columns: [{ ...listed("request", "Demande"), html: (r) => `<b>${esc(r.request)}</b>` }, { key: "sought", label: "Ce qui a été cherché", wrap: true, html: soughtHtml, text: soughtText, value: soughtText },
          { key: "status", label: "Résultat", html: (r) => `${statusTag(r)}${r.shown_utc ? ` <span class="mut">affichée : lecture du ${shortHtml(r.shown_utc)}</span>` : ""}`, text: (r) => r.result, value: (r) => r.result, values: (r) => [r.result] },
          { key: "event_count", label: "Trouvé" }, dateColumn("from_utc", "Depuis"), dateColumn("to_utc", "Jusqu'à"), { key: "reason", label: "Raison", wrap: true, html: (r) => (r.reason ? whyHtml(r) : ""), text: (r) => (r.said ? r.said.text : r.reason || "") },
          { key: "page", label: "Voir", html: (r) => (r.page ? `<a href="#/dossier/${esc(ctx.id)}/${esc(r.page)}">${esc(pageName(r.page.split("?")[0]))}</a>` : ""), text: (r) => (r.page ? pageName(r.page.split("?")[0]) : "") }] },
      { key: "recherches", label: "Recherches Purview", id: "recherches", rows: d.audit_queries, rowKey: (q) => `${q.id} ${q.displayName}`, dateKey: "created_utc", detail: false, exports: [], empty: "Aucune recherche créée chez le client.",
        columns: [dateColumn("created_utc", "Créée le"), { key: "displayName", label: "Nom", grow: true }, textColumn("id", "Identifiant"), listed("origin", "Pour"), { key: "result", label: "Résultat", html: (q) => esc(RESULTS[q.result] || ""), text: (q) => RESULTS[q.result] || "" }] },
      { key: "creations", label: "Créations chez le client", id: "creations", rows: changes, rowKey: (i) => `${i.audit_event_id} ${i.activity}`, dateKey: "activity_utc", detail: false, exports: [], empty: d.report && d.report.tenant_changes ? `Rien trouvé dans son journal d'audit : ${esc(CHANGES[d.report.tenant_changes.status] || d.report.tenant_changes.status)}.` : "Rien n'a encore été lu.",
        columns: [dateColumn("activity_utc", "Date"), textColumn("activity", "Action"), textColumn("target", "Sur quoi", { grow: true }), textColumn("audit_event_id", "Identifiant dans son audit"), textColumn("note", "Note")] }];
    return tablePage(ctx, { say: "Ce qui a été envoyé, quand, et avec quel compte", missing: missing({ limits: [...(d.unreadable || []).map((f) => `Fichier illisible : ${f.file} (${f.reason}). Ce qu'il contient manque ici.`), d.report_lost].filter(Boolean).map((text) => ({ text, dates: [] })) }, ctx.id), views,
      detail: (l, v) => (v.key === "sources" ? resultDetail(l) : { sig: JSON.stringify([l.outcome, l.finished_utc]),
        sections: () => [fieldTable([["Résultat", `<span class="tag ${outcome(l)[1]}">${esc(outcome(l)[0])}</span>${l.reason ? ` ${saidHtml(l.reason)}` : ""}`], ["Envoyée", `${whenHtml(l.started_utc)}${l.finished_utc ? ` – ${whenHtml(l.finished_utc)}` : ""}`],
          ["Période", l.period && `${shortHtml(l.period.from_utc)} – ${shortHtml(l.period.to_utc)}`], ["Fenêtre du point d'entrée", l.window && `${shortHtml(l.window.from_utc)} – ${shortHtml(l.window.to_utc)}`]]), resultsHtml(l), l.trace ? `<section><h3>Suivi des messages</h3><p>${many(l.trace.requests || 0, "recherche", "recherches")}, ${many(l.trace.message_ids || 0, "message demandé", "messages demandés")}, ${many(l.trace.found || 0, "trouvé", "trouvés")}.${l.trace.reason ? ` ${phraseHtml(l.trace.reason)}` : ""}</p></section>` : null,
          connectionHtml(l), leftHtml(l), journalSection(ctx, l)] }) }, ui);
  },
};
