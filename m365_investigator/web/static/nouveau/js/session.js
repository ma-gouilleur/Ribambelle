// Le détail d'une session, dans Sessions, la Chronologie et la Synthèse : la raison de chaque étiquette ; fermés, ce
// qu'elle a servi à faire, l'après de la réaction du client, son adresse IP et son identifiant ; puis ses connexions, avec leurs outils.
import { esc, getJSON } from "./api.js";
import { signinColumns } from "./colonnes.js";
import { copyButton, downloadButton } from "./copies.js";
import { countryText } from "./countries.js";
import { datesHtml, minutesHtml, shortHtml } from "./dates.js";
import { ipPart } from "./ip.js";
import { flagParts } from "./mots.js";
import { fieldTable, part, rawSection } from "./panel.js";
import { createTable } from "./table.js";
import { verdictHtml } from "./verdicts.js";

const seen = new Map();  // dernière réponse d'une session : son détail ne clignote pas quand il se refait
const tables = new Map();  // réglages du tableau des connexions d'une session, gardés dans l'onglet
const many = (n, one, more) => `${n} ${n > 1 ? more : one}`;
const REACTION = "Après la réaction du client", CONNECTIONS = "Connexions", ENTRA = "Audit Entra";

const readTrail = (id, key) => getJSON(`/api/cases/${id}/signins?session_key=${encodeURIComponent(key)}`);
// Événements d'une session dans un journal, pour « Voir les événements » (page.js).
export async function eventsOf(id, key, journal) {
  const line = (await readTrail(id, key)).trail.find((l) => l.table && l.short.head === journal);
  return line ? line.table.ids.map((i) => `event:${i}`) : [];
}

// « 15 lus, 12 envoyés » → « 15 mails lus, 12 envoyés », une fois sorti de sa colonne.
const NOUNS = { Mails: ["mail", "mails"], Fichiers: ["fichier", "fichiers"] };
const DONE = /^(\d+) (?=(?:lu|envoyé|supprimé|déplacé|téléchargé|ouvert|copié|déposé|modifié)s?\b)/;
const named = (l) => { const noun = NOUNS[l.short.head]; return noun ? l.table.found.replace(DONE, (_, n) => `${n} ${noun[n > 1 ? 1 : 0]} `) : `${l.short.head} : ${l.table.found}`; };
function trailSummary(journals) {
  const used = journals.filter((l) => l.table.n && l.short.head !== CONNECTIONS);
  if (used.length) return used.map(named).join(" ; ");
  return journals.some((l) => /^rien trouvé/.test(l.table.found)) ? (journals.some((l) => l.short.head !== CONNECTIONS && /en partie|demandé|échec/.test(l.table.found)) ? "rien trouvé, lu en partie" : "rien trouvé") : "pas encore demandé";
}
// Un tableau, une ligne par journal ; ce qui n'est pas un journal reste une phrase, dessous.
function trailHtml(id, key, trail) {
  const journals = trail.filter((l) => l.table), other = trail.filter((l) => !l.table && !(l.short && l.short.head === REACTION) && l.text);
  const link = (l) => (!l.table.ids.length ? "" : `<a href="#/dossier/${esc(id)}/${l.short.head === ENTRA ? "changements?onglet=entra&" : "actions?"}suivi=${encodeURIComponent(key)}&journal=${encodeURIComponent(l.short.head)}">Voir les événements</a>`);
  const rows = journals.map((l) => `<tr><th scope="row">${esc(l.short.head)}${l.head !== l.short.head && l.head !== "Autres" ? `<div class="mut">${esc(l.head)}</div>` : ""}</th><td>${esc(l.table.found)}</td><td class="num">${l.table.n || ""}</td><td class="num">${l.table.first ? shortHtml(l.table.first) : ""}</td><td class="num">${l.table.last ? shortHtml(l.table.last) : ""}</td>
    <td>${l.table.left ? minutesHtml(...l.table.left) : "tout est lu"}</td><td class="mut">${l.table.notes.map(([t, at]) => `<div>${minutesHtml(t, at)}</div>`).join("")}</td><td>${link(l)}</td></tr>`).join("");
  return `${rows ? `<div class="sc"><table class="t" data-trail><thead><tr>${["Journal", "Trouvé", "Événements", "Premier", "Dernier", "Pas lu", "À savoir", ""].map((h) => `<th scope="col">${h}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table></div>` : ""}
    ${other.map((l) => `<p>${l.head === "Suivi" ? "" : `<b>${esc(l.head)}</b> : `}${minutesHtml(l.text, l.dates)}</p>`).join("")}`;
}
const reactionLines = (trail) => trail.filter((l) => l.short && l.short.head === REACTION);

// --- Ses connexions : un petit tableau, avec son défilement, et les outils des grands ---
function signinsBox(ctx, env, sessionKey, key, rows) {
  const box = document.createElement("section");
  box.className = "mini";
  box.dataset.signins = "";
  box.innerHTML = `<div class="tools"><h3>Ses ${many(rows.length, "connexion", "connexions")}</h3></div><div class="slot"></div>`;
  let table = null;
  const keep = () => { if (table) tables.set(key, table.getState()); };
  table = createTable({ id: "connexions", label: "Connexions de la session", columns: signinColumns(env), rows, rowKey: (r) => r.raw_ref, dateKey: "ts_utc", ui: tables.get(key), emptyText: "Aucune connexion.", onDraw: keep,
    detail: (r) => ({ sig: r.raw_ref, sections: () => [rawSection(ctx.caseId, [r.raw_ref], ctx.page)] }) });
  table.el.addEventListener("scroll", keep, { passive: true });
  table.el.addEventListener("click", () => setTimeout(keep));
  const body = () => ({ session_keys: [sessionKey], event_ids: table.filtered().map((r) => r.event_id).filter(Boolean) }), right = document.createElement("span");
  right.className = "r";
  right.append(table.tools.columns, downloadButton({ caseId: ctx.caseId, parts: () => [{ table: "signins", body: body() }], place: `${ctx.page} connexions` }),
    copyButton({ caseId: ctx.caseId, page: ctx.page, one: () => ({ route: "export", body: { table: "signins", ...body(), format: "llm" } }) }));
  box.querySelector(".tools").append(table.tools.search, table.tools.filters, table.tools.chips, table.tools.count, right);
  box.querySelector(".slot").append(table.el);
  requestAnimationFrame(() => table.placed());
  return box;
}

// row : {ip, countries, n_signins, flags, malicious} de la ligne qui s'ouvre.
export function sessionDetail(ctx, env, sessionKey, row) {
  const key = `${ctx.caseId} ${sessionKey}`;
  return { sig: JSON.stringify([row.flags, row.ip]), verdict: verdictHtml(row.malicious ?? null, `s:${sessionKey}`), sections: () => {
    const el = document.createElement("div");
    const flags = flagParts(row.flags);
    el.dataset.session = sessionKey;
    function draw(got) {
      const journals = got.trail.filter((l) => l.table), after = reactionLines(got.trail);
      el.replaceChildren(...[
        flags.length ? Object.assign(document.createElement("div"), { innerHTML: fieldTable([["Étiquettes", flags.map(([t, hint]) => `<div><span class="tag todo">${esc(t)}</span>${hint ? ` <span class="mut">${esc(hint)}</span>` : ""}</div>`).join("")]]) }) : null,
        part("suivi", "Ce que cette session a servi à faire", esc(journals.length ? trailSummary(journals) : "impossible à suivre"), () => trailHtml(ctx.id, sessionKey, got.trail)),
        after.length ? part("reaction", REACTION, esc([...new Set(after.map((l) => l.short.text))].join(" ; ")), () => after.map((l) => `<p>${l.head === "Encore utilisée" ? `<b>${esc(l.head)}</b> : ` : ""}${datesHtml(l.text, l.dates)}</p>`).join("")) : null,
        row.ip ? ipPart(row.ip, env, row.countries ? countryText(row.countries, row.n_signins ?? null) : null) : null,
        part("identifiant", "Identifiant", `<span class="mono">${esc(sessionKey)}</span>`, () => `<p class="mono">${esc(sessionKey)}</p>`),
        signinsBox(ctx, env, sessionKey, key, got.rows)].filter(Boolean));
      const kept = open.get(key) || {};
      for (const p of el.querySelectorAll(":scope > details[data-part]")) { if (kept[p.dataset.part]) p.open = true; }
    }
    el.addEventListener("toggle", (ev) => { if (ev.target.parentElement === el) open.set(key, { ...(open.get(key) || {}), [ev.target.dataset.part]: ev.target.open }); }, true);
    if (seen.has(key)) draw(seen.get(key)); else el.innerHTML = `<p class="mut">Chargement…</p>`;
    // Suivi et connexions relus : ce qui est ouvert, filtré ou défilé reste.
    (async () => {
      const before = seen.has(key) ? JSON.stringify(seen.get(key)) : null;
      try { const got = await readTrail(ctx.id, sessionKey); seen.set(key, got); if (JSON.stringify(got) !== before) draw(got); }
      catch (e) { if (e.name !== "AbortError" && before === null) el.innerHTML = `<p class="note bad">${esc(e.message)}</p>`; }
    })();
    return [el];
  } };
}
const open = new Map();  // parties ouvertes d'une session : son détail se dessine après la réponse du serveur
