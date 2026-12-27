// Demander des données : le seul endroit d'où part une demande. Un tableau dit où en est
// chaque ligne, un autre ce qui a été lu sous chaque nom du compte ; au-dessus s'ouvrent ce qui va partir, l'avancement, puis le résultat. Rien ne part
// avant la confirmation.
import { esc, getJSON, getWithin, postJSON } from "../api.js";
import { remembered } from "../choices.js";
import { countryName } from "../countries.js";
import { briefHtml, briefsHtml, filedHtml, minuteHtml, minutesHtml, saidHtml, shortHtml } from "../dates.js";
import { windowForm } from "../fenetre.js";
import { followed, TASKS } from "../follow.js";
import { pageName } from "../mots.js";
import { headHtml } from "../page.js";
import { fieldTable } from "../panel.js";
import { datesChanged, extendedPeriod, extendedText, fieldsOf } from "../period.js";
import { popover } from "../table.js";
import { confirmed, itemsHtml, liveHtml, silentLine } from "../taches.js";

const GROUPS = { compte: "Le compte", attaquant: "L'attaquant", exterieur: "Services extérieurs" };
// L'état, dans les mots de la page ; seuls ces trois-là sont colorés.
const STATES = { lu: "Lu", "en partie": "En partie", "en échec": "Échec", "jamais demandé": "Pas demandé", "en cours": "En cours", "pas encore possible": "Pas encore possible", "rien à chercher": "Rien à chercher" };
const TONES = { "en échec": "bad", "en partie": "todo", "jamais demandé": "todo" };
const CELL_TONES = { "échec": "bad", "en partie": "todo" };
const stateHtml = (text, tone) => (tone ? `<span class="tag ${tone}">${esc(text)}</span>` : `<span class="mut">${esc(text)}</span>`);
const LINKS = { activite: "activity", entree: "entry", partages: "shared", applications: "applications", identifiant: "sessions", fuites: "hibp", pays: "geo", connexions: "signins", audit: "entra_audit" };
const STATE_LINES = ["account", "mailbox"];
const SCOPES = [["all", "Toutes les boîtes"], ["account", "Ce compte seulement"]];
const cap = (t) => t[0].toLocaleUpperCase("fr") + t.slice(1);
const nowUtc = () => `${new Date().toISOString().slice(0, 19)}Z`;
const saidOf = (pieces, none = "Rien") => (pieces.length ? pieces.map((p) => minutesHtml(p.text, p.dates, saidHtml)).join(" ; ") : `<span class="mut">${none}</span>`);
const spansHtml = (spans) => spans.map(([a, b]) => `du ${minuteHtml(a)} au ${minuteHtml(b)}`).join(" et ");
const many = (n, one, more) => `${n} ${n > 1 ? more : one}`;
const EMPTY = { ticks: {}, names: {}, apps: {}, sessions: {}, again: false, typed: null, step: "pick", asked: null, seen: null, open: [], openNames: [], sent: false };
const clearHtml = (pieces) => pieces.map((p) => briefsHtml(p.text, p.dates, saidHtml)).join(" ");

// Ce que [from, to] a et que les lectures (covered) n'ont pas demandé.
function outside(from, to, covered) {
  const out = [];
  let at = from;
  for (const [a, b] of covered) {
    if (a > at && at < to) out.push([at, a < to ? a : to]);
    if (b > at) at = b;
  }
  if (at < to) out.push([at, to]);
  return out;
}

// Ce qui a échoué : ce que cela veut dire, quoi faire, puis la réponse exacte, fermée.
const failuresHtml = (found, id, key) => (!found.length ? "" : `${found.map((f) => `<p data-why><b>${esc(f.why)}</b> ${saidHtml(f.todo)}${/droits|rôle/.test(f.todo) ? ` <a href="#/dossier/${esc(id)}/droits">Voir les droits chez le client</a>` : ""}</p>`).join("")}
  <details class="sec" data-keep="${esc(key)} réponse"><summary><span class="st">Réponse de Microsoft</span> <span class="ss">${many(found.reduce((n, f) => n + f.answers.length, 0), "refus", "refus")}</span></summary><div class="sb">${found.flatMap((f) => f.answers).map((a) => `<p class="mono" data-answer>${filedHtml(a)}</p>`).join("")}</div></details>`);
const daysHtml = (s) => `${briefHtml(s.first_utc)} – ${briefHtml(s.last_utc)}`;
const placeOf = (s) => (s.countries ? s.countries.split(", ").map((c) => countryName(c.replace(/ \(\d+\)$/, ""))).join(", ") : "pays inconnu");
const sessionHtml = (s) => `${daysHtml(s)}, ${esc(placeOf(s))}, <span class="num">${esc(s.ip || "IP inconnue")}</span>`;

export default {
  began: true,
  load: (c) => getJSON(`/api/cases/${c.id}/requests`),
  render(ctx, data, ui) {
    const kept = remembered(ctx.caseId, "demander", EMPTY), id = ctx.id;
    const lineOf = (key) => data.lines.find((r) => r.line === key);
    if (ctx.ask && ctx.ask.ligne) {  // lien d'une autre page : cette ligne, ou celles-là, et elles seules
      const wanted = ctx.ask.ligne.split(",").map((x) => LINKS[x] || x).filter(lineOf);
      if (wanted.length) {
        kept.ticks = Object.fromEntries(data.lines.map((r) => [r.line, wanted.includes(r.line)]));
        kept.step = "pick";
        if (wanted.length === 1 && !kept.open.includes(wanted[0])) kept.open.push(wanted[0]);
      }
    }
    if (ctx.ask && ctx.ask.ouvrir) {  // « Changer ces dates » : la ligne est ouverte, rien n'est coché
      const wanted = LINKS[ctx.ask.ouvrir] || ctx.ask.ouvrir;
      if (lineOf(wanted)) {
        kept.ticks = Object.fromEntries(data.lines.map((r) => [r.line, false]));
        if (!kept.open.includes(wanted)) kept.open.push(wanted);
      }
    }
    let chain = data.chain, busy = Boolean(ctx.updating) || Boolean(data.lock) || data.running.some((t) => t !== "hibp");
    let live = null;  // {step, since, log : HTML}

    // --- Dates du dossier -----------------------------------------------------------------------
    const start = data.editable ? [...fieldsOf(data.dates.from_utc), ...fieldsOf(data.dates.to_utc)] : [];
    const NAMES = ["from_day", "from_time", "to_day", "to_time"];
    let bounds = null, refused = null, incomplete = false;
    function readDates() {
      bounds = refused = null;
      if (!data.editable) return;
      try {
        if (incomplete) throw new Error("Date ou heure incomplète.");
        const typed = kept.typed || start;
        bounds = extendedPeriod(data.period, Object.fromEntries(NAMES.map((n, i) => [n, typed[i]])), data.dates);
      } catch (e) { refused = e.message; }
    }
    readDates();
    const changed = () => Boolean(bounds) && datesChanged(data.period, bounds);
    const missingSpans = (r) => (changed() && r.covered.length ? outside(bounds.from_utc || data.period.from_utc, bounds.to_utc || nowUtc(), r.covered) : null);

    // --- Ce qui est coché ------------------------------------------------------------------------------------------------------
    const follows = (r) => changed() && r.asked && (r.line === "entra_audit" || (STATE_LINES.includes(r.line) && (!bounds.to_utc || bounds.to_utc > data.period.to_utc)));
    const locked = (r) => r.line === "signins" && (changed() || (r.locked && data.lines.some((o) => o.group === "compte" && o.line !== "signins" && kept.ticks[o.line])));
    const able = (r) => r.can || (r.after && ticked(lineOf(r.after)) && lineOf(r.after).can);
    function ticked(r) {
      if (locked(r)) return true;
      const on = r.line in kept.ticks ? kept.ticks[r.line] : (r.ticked && r.group !== "exterieur") || follows(r);
      if (r.line === "activity" && r.can && r.status !== "lu" && kept.ticks.sessions && lineOf("sessions").can && sessionsWanted().length) return true;  // la recherche par identifiant se fait avec l'activité
      return on && (r.can || Boolean(r.after && r.line !== r.after && ticked(lineOf(r.after)) && lineOf(r.after).can));
    }
    const picked = () => data.lines.filter(ticked);
    const nameOn = (n) => n.locked || (n.key in kept.names ? kept.names[n.key] : n.checked);
    const searched = () => data.names_table.rows.filter(nameOn).map((n) => n.key);
    // Une session est cochée d'avance s'il lui reste quelque chose à chercher sous un des noms cochés.
    const sessionOn = (s) => Boolean(s.id) && (s.id in kept.sessions ? kept.sessions[s.id] : s.left.some((n) => searched().includes(n)));
    const sessionsWanted = () => lineOf("sessions").sessions.filter(sessionOn).map((s) => s.id);
    const appOf = (a) => ({ on: a.checked || a.malicious === null || a.malicious === true, scope: a.search.scope || "all", ...kept.apps[a.app_id] });
    const appsWanted = () => data.apps.filter((a) => a.app_id && appOf(a).on).map((a) => ({ app_id: a.app_id, scope: appOf(a).scope }));
    const request = () => {
      const lines = picked().map((r) => r.line);
      return { lines, ...(data.resumable && lines.some((l) => lineOf(l).group === "compte") ? { resume: true } : {}), ...(changed() ? { period: bounds } : {}), ...(data.names.length ? { names: data.names.filter(nameOn).map((n) => n.key) } : {}),
        ...(lines.includes("applications") ? { apps: appsWanted() } : {}), ...(lines.includes("sessions") ? { sessions: sessionsWanted() } : {}), include_analyzed: kept.again };
    };

    // --- La liste --------------------------------------------------------------------------------------------------------------
    const work = ctx.work;
    work.className = "work";
    work.innerHTML = `${headHtml(pageName("demander"), "Cochez ce que vous voulez lire. Tout part d'ici.")}<div data-alerts></div><section class="stage" data-stage aria-label="Envoi" hidden></section>
      <div class="tools"><p data-sum></p><span class="r"><button type="button" class="btn" data-pick="failed">Renvoyer ce qui a échoué</button><button type="button" class="btn" data-pick="miss">Cocher tout ce qui manque</button>
      <button type="button" class="btn" data-pick="none">Décocher tout</button></span></div><div data-dates-line></div>
      <table class="simple asks"><thead><tr><th></th><th>Demande</th><th>État</th><th>En clair</th><th></th></tr></thead><tbody></tbody></table>
      <section class="next" data-names><h2>Les noms du compte</h2><p class="mut">Un nom coché est cherché par toutes les demandes qui partent. Le cocher ne coche aucune demande.</p><div data-names-lost></div><div class="sc"><table class="simple names"><thead></thead><tbody></tbody></table></div></section>
      <div class="band" data-band hidden></div>`;
    const tbody = work.querySelector(".asks > tbody"), alerts = work.querySelector("[data-alerts]"), stage = work.querySelector("[data-stage]"), band = work.querySelector("[data-band]"), named = work.querySelector("[data-names]");
    const dates = popover("Changer les dates du dossier", drawDates);
    dates.button.disabled = !data.editable || busy;
    if (!data.editable) dates.button.title = data.resumable ? "Reprenez d'abord la collecte arrêtée." : "Lisez d'abord les connexions.";
    work.querySelector(".tools .r").append(dates);

    function drawDates(box) {
      const bound = (name, label, hint) => `<fieldset><legend>${label}, en UTC</legend><label><span>Jour</span> <input type="date" name="${name}_day"></label><label><span>Heure, facultative</span> <input type="time" name="${name}_time"></label><p class="mut">${hint}</p></fieldset>`;
      box.innerHTML = `<p>Période du dossier : <b>${esc(extendedText(data.period, { from_utc: null, to_utc: data.period.to_utc }))}</b></p><form data-dates data-keeps novalidate>${bound("from", "Début", "Plus tôt que le début actuel, ou inchangé.")}${bound("to", "Fin", "Jour vide : maintenant. Sans heure : 23:59:59.")}
        <p class="buttons"><button type="button" class="btn" data-until-now>Aller jusqu'à maintenant</button> <button type="button" class="btn" data-as-before>Garder les dates actuelles</button></p><p>Après l'envoi : <b data-period aria-live="polite"></b></p></form>`;
      const form = box.querySelector("form"), fields = NAMES.map((n) => form.elements[n]);
      const fill = () => fields.forEach((f, i) => { f.value = (kept.typed || start)[i]; });
      const said = () => { form.querySelector("[data-period]").textContent = refused || extendedText(data.period, bounds); };
      const retype = () => {
        const typed = fields.map((f) => f.value);
        incomplete = fields.some((f) => f.validity.badInput);
        kept.typed = typed.every((v, i) => v === start[i]) && !incomplete ? null : typed;
        readDates(); said(); back(); draw();
      };
      form.addEventListener("input", retype);
      form.addEventListener("keyup", retype);
      form.addEventListener("submit", (ev) => ev.preventDefault());
      form.querySelector("[data-until-now]").addEventListener("click", () => { fields[2].value = fields[3].value = ""; retype(); });
      form.querySelector("[data-as-before]").addEventListener("click", () => { kept.typed = null; fill(); retype(); });
      fill();
      said();
    }

    // Fenêtre du point d'entrée : un seul formulaire, replacé quand la liste se redessine.
    const entry = data.entry, form = entry.settable ? windowForm(ctx, entry) : null;
    const spanHtml = (w) => `du ${minuteHtml(w.from_utc)} au ${minuteHtml(w.to_utc)}`;
    const windowHtml = () => `<section><h3>Dates à chercher</h3><p>${!entry.window ? "Aucune fenêtre : aucune session n'est jugée malveillante." : entry.set_utc ? `Choisie à la main le ${minuteHtml(entry.set_utc)} : ${spanHtml(entry.window)}.${entry.computed_window ? ` Calculée : ${spanHtml(entry.computed_window)}.` : ""}` : `Calculée d'après la première connexion de l'attaquant : ${spanHtml(entry.window)}.`}</p>
      ${entry.alert ? `<p class="note">${saidHtml(entry.alert)}</p>` : ""}${form ? `<div data-window-slot></div>` : `<p class="mut">Lisez d'abord les connexions.</p>`}</section>`;

    function optionsHtml(r) {
      const out = [failuresHtml(r.failures, id, r.line)], spans = missingSpans(r);
      if (r.why && !able(r)) out.push(`<p>${saidHtml(r.why)}</p>`);
      if (r.line === "entry") out.push(windowHtml());
      if (r.line === "sessions" && r.sessions.length) out.push(`<section><h3>Sessions à chercher</h3><ul class="picks">${r.sessions.map((s, i) => `<li>${s.id ? `<label><input type="checkbox" data-session="${i}"${sessionOn(s) ? " checked" : ""}${busy ? " disabled" : ""}> ${sessionHtml(s)} : ${esc(s.said)}</label>` : `${sessionHtml(s)} : Microsoft ne permet pas de la chercher`}${
        s.detail.length ? `<details data-keep="session ${i}"><summary>Voir ce qui a été lu</summary><p>${saidOf(s.detail)}</p></details>` : ""}</li>`).join("")}</ul></section>`);
      if (r.line === "activity" && data.ranges.length) out.push(`<section><h3>Plages de l'attaque</h3><ul>${data.ranges.map((g) => `<li>Plage ${esc(g.range_id)}, du ${shortHtml(g.from_utc)} au ${shortHtml(g.to_utc)} : ${many(g.sessions.length, "session", "sessions")}, ${g.ips.map((ip) => `<span class="num">${esc(ip)}</span>`).join(", ") || "aucune IP"}</li>`).join("")}</ul></section>`);
      if (r.line === "applications" && data.apps.length) out.push(`<section><h3>Applications à chercher</h3><ul class="picks">${data.apps.map((a, i) => { const mine = appOf(a); return `<li><label><input type="checkbox" data-app="${i}"${mine.on && a.app_id ? " checked" : ""}${a.app_id ? "" : " disabled"}> <b>${esc(a.name)}</b>${a.malicious === true ? ` <span class="tag bad">malveillante</span>` : a.malicious === false ? ` <span class="tag no">légitime</span>` : ""}</label>
        ${a.app_id ? `<select data-scope="${i}" aria-label="Où chercher ${esc(a.name)}">${SCOPES.map(([k, t]) => `<option value="${k}"${k === mine.scope ? " selected" : ""}>${t}</option>`).join("")}</select>` : ""} <span class="mut">${a.disabled ? esc(a.disabled) : saidHtml(cap(a.search.text))}</span></li>`; }).join("")}</ul>
        <p class="mut">« Ce compte seulement » ne cherche ni les autres boîtes, ni les fichiers pris par l'application sans utilisateur.</p></section>`);
      if (r.line === "geo" && r.again) out.push(`<p><label><input type="checkbox" data-again${kept.again ? " checked" : ""}> Envoyer aussi les adresses déjà cherchées</label></p>`);
      const lacks = spans ? (spans.length ? spansHtml(spans) : "Rien") : saidOf(r.missing);
      if (r.can || r.read.length || r.missing.length) out.push(fieldTable([["Déjà lu", saidOf(r.read)], ["Ce qui manque", lacks]]));
      const told = r.said.filter((s) => !r.read.some((x) => s.text === `lue ${x.text}`));
      if (told.length || r.note) out.push(`<p>${[...told.map((s) => cap(minutesHtml(s.text, s.dates, saidHtml))), ...(r.note ? [saidHtml(r.note)] : [])].join("<br>")}</p>`);
      if (r.line === "applications" && r.items.length) out.push(`<details class="sec" data-keep="applications une par une"><summary><span class="st">Une par une</span> <span class="ss">${many(r.items.length, "application", "applications")}</span></summary><div class="sb"><ul>${r.items.map((i) => `<li><b>${esc(i.name)}</b> : ${saidOf(i.said)}</li>`).join("")}</ul></div></details>`);
      return out.filter(Boolean).join("");
    }

    function rowHtml(r) {
      const open = kept.open.includes(r.line), on = ticked(r), spans = missingSpans(r), free = able(r), hold = locked(r);
      const said = spans && spans.length ? `Il manque : ${spansHtml(spans)}` : clearHtml(r.clear);
      return `<tr data-line="${r.line}" class="${r.status === "en échec" ? "bad" : ""}${free ? "" : " off"}"><td><input type="checkbox" id="ask-${r.line}" aria-label="${esc(r.label)}"${on ? " checked" : ""}${busy || !free || hold ? " disabled" : ""} aria-describedby="why-${r.line}"></td>
        <td><b>${esc(r.label)}</b><div class="mut">${esc(r.about)}</div>${hold ? `<div class="mut">${esc(changed() ? data.dates_why.replace("« Connexions » ne peut pas être décochée", "cette ligne ne peut pas être décochée") : r.why || "")}</div>` : ""}</td>
        <td data-state>${stateHtml(STATES[r.status], TONES[r.status])}</td><td id="why-${r.line}" data-clear>${said}</td>
        <td><button type="button" class="arrow" data-open="${r.line}" aria-expanded="${open}" aria-label="Détail et options : ${esc(r.label)}"></button></td></tr>${
        open ? `<tr class="more" data-more="${r.line}"><td></td><td colspan="4"><div class="fold">${optionsHtml(r)}</div></td></tr>` : ""}`;
    }
    // Garde l'élément qui a le curseur et les parties ouvertes d'un tableau qu'on redessine.
    const KEYS = ["open", "app", "scope", "session", "again", "name", "openName"];
    function redrawn(box, html) {
      const at = document.activeElement, mine = at && box.contains(at) && !at.closest("[data-window]") ? at : null, inWindow = at && at.closest && at.closest("[data-window]") && box.contains(at) ? at : null;
      const key = mine && KEYS.find((k) => k in mine.dataset), attr = key && `data-${key.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}`;
      const sel = mine && (mine.id ? `#${CSS.escape(mine.id)}` : key ? `[${attr}="${CSS.escape(mine.dataset[key])}"]` : null);
      const opened = [...box.querySelectorAll("details[open][data-keep]")].map((d) => d.dataset.keep);
      box.innerHTML = html;
      for (const d of box.querySelectorAll("details[data-keep]")) d.open = opened.includes(d.dataset.keep);
      const slot = box.querySelector("[data-window-slot]");
      if (slot && form) slot.append(form);
      const again = inWindow || (sel && box.querySelector(sel));
      if (again) again.focus({ preventScroll: true });
    }
    function sumText() {
      const n = (status) => data.lines.filter((r) => r.status === status).length, bad = n("en échec"), part = n("en partie"), never = data.lines.filter((r) => r.status === "jamais demandé" && r.can).length;
      const out = [];
      if (bad) out.push(`${many(bad, "demande a échoué", "demandes ont échoué")}`);
      if (part) out.push(`${part}${out.length ? "" : part > 1 ? " demandes" : " demande"} ${part > 1 ? "sont incomplètes" : "est incomplète"}`);
      if (never) out.push(`${never}${out.length ? "" : never > 1 ? " demandes" : " demande"} ${never > 1 ? "n'ont jamais été faites" : "n'a jamais été faite"}`);
      return out.length ? out.join(", ") : "Tout ce qui pouvait être demandé est lu.";
    }
    function draw() {
      let group = "";
      redrawn(tbody, data.lines.map((r) => `${r.group !== group ? (group = r.group, `<tr class="grp"><td></td><td colspan="4">${GROUPS[group]}</td></tr>`) : ""}${rowHtml(r)}`).join(""));
      work.querySelector("[data-sum]").textContent = sumText();
      for (const b of work.querySelectorAll("[data-pick]")) b.disabled = busy;
      work.querySelector("[data-pick=failed]").hidden = !data.lines.some((r) => r.failed);
      work.querySelector("[data-dates-line]").innerHTML = refused ? `<p class="note bad">${esc(refused)}</p>` : changed() ? `<p class="note">Nouvelles dates à l'envoi : ${esc(extendedText(data.period, bounds))}.</p>` : "";
      drawNames();
    }

    // --- Les noms du compte -----------------------------------------------------------------------------------------------
    function drawNames() {
      const t = data.names_table, uses = data.lines.filter((r) => t.columns.some((c) => c.line === r.line) && r.status !== "lu");
      named.querySelector("thead").innerHTML = `<tr><th></th><th>Nom</th>${t.columns.map((c) => `<th>${esc(c.label)}${c.before ? ` d'avant le ${briefHtml(c.before).replace(/ \d\d:\d\d(?=<)/, "")}` : ""}</th>`).join("")}<th></th></tr>`;
      const lost = !kept.sent && t.rows.length > 1 && !Object.keys(kept.names).length && uses.length && ["collect", "activity", "entry", "applications"].some((x) => ["stopped", "interrupted"].includes(data.last[x]));
      named.querySelector("[data-names-lost]").innerHTML = lost ? `<p class="note" data-check-names>La dernière demande s'est arrêtée avant la fin. Vérifiez les noms cochés avant de reprendre : le dossier ne garde pas toujours ceux d'une demande arrêtée.</p>` : "";
      const about = (of, line) => { if (!of) return ""; const s = line === "sessions" && lineOf("sessions").sessions.find((x) => x.id && x.id.toLowerCase() === of), a = line === "applications" && data.apps.find((x) => x.app_id === of); return `${s ? `Session du ${daysHtml(s)}` : a ? esc(a.name) : esc(of)} : `; };
      const detail = (n) => `<table class="t"><thead><tr><th>Demande</th><th>Lu sous ce nom</th><th>Ce qui manque</th></tr></thead><tbody>${t.columns.map((c) => { const x = n.cells[c.line], say = (part) => x.parts.map((p) => `<div>${about(p.of, c.line)}${saidOf(p[part])}</div>`).join("");
        return `<tr><th scope="row">${esc(c.label)}</th>${x.parts.length ? `<td>${say("read")}</td><td>${say("missing")}</td>` : `<td colspan="2" class="mut">${esc(cap(x.state))}</td>`}</tr>`; }).join("")}</tbody></table>`;
      redrawn(named.querySelector("tbody"), t.rows.map((n, i) => { const open = kept.openNames.includes(n.key); return `<tr data-row-name="${i}"><td><input type="checkbox" data-name="${i}" aria-label="${esc(n.label)}"${nameOn(n) ? " checked" : ""}${n.locked || busy ? " disabled" : ""}></td>
        <td><span class="${n.key === "id" ? "" : "mono"}">${esc(n.label)}</span><div class="mut">${minutesHtml(n.note, n.note_dates)}</div></td>${t.columns.map((c) => `<td data-cell="${c.line}">${stateHtml(cap(n.cells[c.line].state), CELL_TONES[n.cells[c.line].state])}</td>`).join("")}
        <td><button type="button" class="arrow" data-open-name="${i}" aria-expanded="${open}" aria-label="Détail : ${esc(n.label)}"></button></td></tr>${open ? `<tr class="more" data-more-name="${i}"><td></td><td colspan="${t.columns.length + 2}"><div class="fold">${detail(n)}</div></td></tr>` : ""}`; }).join(""));
    }

    // --- Ce qui passe avant tout : le compte à choisir, une tâche d'une autre fenêtre, une collecte arrêtée ----------------------
    function drawAlerts() {
      alerts.innerHTML = "";
      if (data.choice && !(chain && chain.running)) { alerts.append(choiceBlock()); return; }
      if (data.lock) {
        alerts.innerHTML = `<div class="note${data.lock.doubtful ? " bad" : ""}" data-lock><p>${saidHtml(data.lock.text)}</p>${data.lock.doubtful ? `<p class="buttons"><button type="button" class="btn" data-unlock>Débloquer ce dossier</button></p><div data-unlock-area></div>` : ""}</div>`;
        const btn = alerts.querySelector("[data-unlock]");
        if (btn) btn.addEventListener("click", () => { btn.disabled = true; confirmed({ area: alerts.querySelector("[data-unlock-area]"), url: `/api/cases/${id}/unlock`, go: "Débloquer ce dossier", alive: ctx.alive, settled: (s) => { if (s !== "started") btn.disabled = false; }, started: (res) => ctx.reload(res.text) }); });
      } else if (data.resumable && !(chain && chain.running)) {
        alerts.innerHTML = `<div class="note"><p>La collecte a été arrêtée avant la fin${data.dates ? `, sur la période ${esc(extendedText(data.dates, { from_utc: null, to_utc: data.dates.to_utc }))}` : ""}. Une recherche déjà créée chez le client sera relue, pas recréée.</p>
          <p class="buttons"><button type="button" class="btn go" data-resume${busy ? " disabled" : ""}>Reprendre la collecte arrêtée</button></p></div>`;
        alerts.querySelector("[data-resume]").addEventListener("click", () => {
          // Les lignes cochées, comme pour tout envoi ; sans aucune, celles que l'arrêt a laissées. Une ligne jamais demandée n'est pas ajoutée.
          const mine = data.lines.filter((r) => r.group === "compte"), on = mine.filter(ticked), again = on.length ? on : mine.filter((r) => !["lu", "jamais demandé"].includes(r.status));
          kept.ticks = Object.fromEntries(data.lines.map((r) => [r.line, again.includes(r)]));
          draw(); preview();
        });
      }
    }
    // L'adresse du dossier n'est à personne : à qui est-elle ? Rien de choisi d'avance.
    function choiceBlock() {
      const el = document.createElement("div"), c = data.choice;
      el.className = "note";
      el.dataset.choice = "";
      const row = (n, html) => `<li><label><input type="radio" name="account" value="${n}"> ${html}</label></li>`;
      el.innerHTML = `<h2>À qui est cette adresse ?</h2><p><span class="mono">${esc(c.address)}</span> n'est l'adresse principale d'aucun compte.${c.found.length ? " Trouvé :" : ` ${saidHtml(c.nobody)}`}</p>
        <ul class="picks">${c.found.map((f, n) => row(n, `<b>${esc(f.name || "nom non disponible")}</b>, <span class="mono">${esc(f.address || "adresse non disponible")}</span> : ${f.links.map((l) => minutesHtml(l.text, l.dates)).join(" ; ")}`)).join("")}${row("typed", saidHtml(c.as_typed))}</ul>
        ${c.refused.map((t) => `<p class="mut">${saidHtml(t)}</p>`).join("")}<p class="buttons"><button type="button" class="btn go" data-choose disabled title="Choisissez un compte.">Demander les données de ce compte</button></p><div data-choose-area></div>`;
      const btn = el.querySelector("[data-choose]");
      el.addEventListener("change", () => { btn.disabled = false; btn.title = ""; });
      btn.addEventListener("click", async () => {
        const n = el.querySelector("input:checked").value;
        btn.disabled = true;
        try { await postJSON(`/api/cases/${id}/collect/choice`, n === "typed" ? {} : { n: Number(n) }); }
        catch (e) { if (ctx.alive()) { btn.disabled = false; el.querySelector("[data-choose-area]").innerHTML = `<p class="note bad">${saidHtml(e.message)}</p>`; } return; }
        if (!ctx.alive()) return;
        data.choice = null;  // la question et son message s'en vont, l'avancement prend leur place
        begin(null);
      });
      return el;
    }

    // --- Ce qui est coché, ce qui va partir, l'avancement, le résultat ---------------------------------------------------
    // Un choix changé : la confirmation, ou le résultat du dernier envoi, laisse la place à ce qui est coché.
    const back = () => { if (kept.step === "confirm") kept.step = "pick"; if (chain && !chain.running) kept.seen = chain.number; drawStage(); };
    function drawStage() {
      const running = chain && chain.running, ended = chain && !chain.running && !chain.alone && kept.seen !== chain.number, asking = !running && !ended && kept.step === "confirm" && kept.asked;
      stage.hidden = !(running || ended || asking);
      if (running) drawRunning(); else if (ended) drawEnd(); else if (asking) drawConfirm(); else stage.innerHTML = "";
      drawBand(Boolean(running || asking));
    }
    function drawBand(hide) {
      const lines = picked();
      band.hidden = hide || !lines.length;
      if (band.hidden) { band.innerHTML = ""; return; }
      const off = busy || Boolean(refused) || Boolean(data.choice), why = data.choice ? "Choisissez d'abord le compte." : refused || (data.lock ? "Une autre fenêtre utilise ce dossier." : busy ? "Une demande est déjà en cours." : "Rien ne part avant votre confirmation.");
      band.innerHTML = `<b>${many(lines.length, "demande cochée", "demandes cochées")}</b> <span class="mut">${esc(why)}</span> <button type="button" class="btn go" data-ok${off ? " disabled" : ""}>Voir ce qui va partir</button><div data-band-area></div>`;
    }
    const show = () => stage.scrollIntoView({ block: "start" });
    async function preview() {
      if (chain && !chain.running) kept.seen = chain.number;  // la confirmation prend la place du dernier résultat
      const body = request(), area = () => band.querySelector("[data-band-area]");
      kept.step = "pick";
      drawStage();
      if (area()) area().innerHTML = `<p class="mut" role="status">Calcul de ce qui va partir…</p>`;
      const btn = band.querySelector("[data-ok]");
      if (btn) btn.disabled = true;
      let res;
      try { res = await postJSON(`/api/cases/${id}/requests`, body); }
      catch (e) { if (ctx.alive()) { drawStage(); if (area()) area().innerHTML = `<p class="note bad">${saidHtml(e.message)}</p>`; else ctx.say(e.message); } return; }
      if (!ctx.alive()) return;
      kept.asked = { ...res, body };
      kept.step = "confirm";
      drawStage();
      show();
      const go = stage.querySelector("[data-send], [data-back]");
      if (go) go.focus({ preventScroll: true });
    }
    // Ce qu'une ligne va chercher, d'après ce que le serveur annonce.
    function whatHtml(line, part, shown) {
      const r = lineOf(line), item = (name) => part.items.find((i) => i.id === name);
      if (line === "activity") return (shown.intervals || []).length ? spansHtml(shown.intervals.filter((i) => !item("entry_queries") || !item("entry_queries").intervals.some((x) => x.from_utc === i.from_utc && x.to_utc === i.to_utc)).map((i) => [i.from_utc, i.to_utc])) || "Rien de plus" : "Rien de plus";
      if (line === "entry") return shown.window ? spanHtml(shown.window) : "Rien de plus";
      if (line === "sessions") { const found = [...new Set((shown.sessions || []).map((s) => s.session.toLowerCase()))]; return found.length ? `<ul>${found.map((k) => { const s = r.sessions.find((x) => x.id && x.id.toLowerCase() === k); return `<li>${s ? sessionHtml(s) : esc(k)}</li>`; }).join("")}</ul>` : "Rien de plus"; }
      if (line === "shared") return shown.paths ? many(shown.paths.length, "fichier partagé", "fichiers partagés") : "Ce que l'activité montrera";
      if (line === "applications") return [...new Set((shown.apps || []).map((a) => { const x = data.apps.find((y) => y.app_id === a.app); return `${x ? x.name : a.app} (${(SCOPES.find(([k]) => k === a.scope) || ["", ""])[1].toLowerCase()})`; }))].map(esc).join(", ");
      if (line === "geo") return many(shown.n_ips || 0, "adresse IP", "adresses IP");
      if (line === "hibp") return "L'adresse du compte";
      const spans = missingSpans(r);
      return spans && spans.length ? spansHtml(spans) : r.missing.length ? saidOf(r.missing) : "Déjà lu : sera relu en entier";
    }
    function drawConfirm() {
      const { parts, names, shown } = kept.asked, sent = parts.filter((p) => p.items), n = sent.reduce((sum, p) => sum + p.lines.length, 0), out = parts.some((p) => p.items && (p.task === "geo" || p.task === "hibp"));
      const rows = parts.map((p) => { const many_ = p.lines.length > 1; return `<tr data-part="${p.task}"><td><b>${esc(p.label)}</b></td>${p.refused ? `<td colspan="2"><p class="note bad">Ne partira pas : ${saidHtml(p.refused)}</p></td>` : p.nothing ? `<td colspan="2" class="mut">${saidHtml(p.nothing)}</td>`
        : `<td>${p.lines.map((l) => `<div>${many_ ? `<b>${esc(lineOf(l).label)}</b> : ` : ""}${whatHtml(l, p, shown[p.task] || {})}</div>`).join("")}</td><td>${(p.messages || []).map((m) => `<p>${saidHtml(m)}</p>`).join("")}<ul>${itemsHtml(p.items)}</ul></td>`}</tr>`; }).join("");
      stage.innerHTML = `<h2>${sent.length ? "Confirmer l'envoi" : "Rien à envoyer"}</h2><div data-confirm><table class="simple confirm"><thead><tr><th>Demande</th><th>Ce qui sera cherché</th><th>Ce qui sera créé chez le client, ou envoyé</th></tr></thead><tbody>${rows}</tbody></table>
        ${names ? `<p>${saidHtml(names)}</p>` : ""}${sent.some((p) => p.items.some((i) => /Purview/.test(i.text))) ? "<p>Les administrateurs du client verront les recherches Purview.</p>" : ""}<p class="mut">Droits utilisés : lecture seule. <a href="#/dossier/${esc(id)}/droits">Voir les droits</a></p>
        <p class="mut">${out ? "Sort du poste : ce qui est dit ici pour les services extérieurs. Microsoft ne le voit pas." : "Rien n'est envoyé à un autre service que Microsoft."}</p>
        <p class="buttons">${sent.length ? `<button type="button" class="btn go" data-send>Envoyer ${n > 1 ? `ces ${n} demandes` : "cette demande"}</button> ` : ""}<button type="button" class="btn" data-back>${sent.length ? "Ne rien envoyer" : "Revenir à la liste"}</button></p></div><div data-stage-area></div>`;
    }
    async function send() {
      const { body, shown } = kept.asked;
      for (const b of stage.querySelectorAll("button")) b.disabled = true;
      let res;
      try { res = await postJSON(`/api/cases/${id}/requests`, { ...body, confirmed: true, shown }); }
      catch (e) { if (ctx.alive()) { for (const b of stage.querySelectorAll("button")) b.disabled = false; stage.querySelector("[data-stage-area]").innerHTML = `<p class="note bad">${saidHtml(e.message)}</p>`; } return; }
      kept.step = "pick";
      kept.asked = null;
      kept.sent = true;  // les choix de cet envoi restent, jusqu'à ce que tout soit lu
      if (ctx.alive()) begin(res.chain);
    }

    const STEPS = { waiting: ["En attente", ""], running: ["En cours", "todo"], done: ["Terminé", "no"], error: ["Échec", "bad"], stopped: ["Arrêté", "no"], not_sent: ["Pas partie", "todo"], choice: ["Compte à choisir", "todo"] };
    const stepHtml = (s, i) => { const [word, tone] = STEPS[s.state]; return `<li data-step="${i}"><b>${esc(s.label)}</b>${tone ? `<span class="tag ${tone}">${word}</span>` : `<span class="mut">${word}</span>`}${s.why ? `<small>${saidHtml(s.why)}</small>` : ""}${s.whys && s.whys.length ? `<div class="whys">${failuresHtml(s.whys, id, `étape ${i}`)}</div>` : ""}</li>`; };
    function drawRunning() {
      const done = chain.steps.filter((s) => !["waiting", "running"].includes(s.state)).length;
      if (!stage.querySelector("[data-running]")) {
        stage.innerHTML = `<div data-running><h2>Demandes en cours</h2><div class="prog"><i></i></div><p class="sr" role="status" data-said></p><ul class="log"></ul><div data-silent-slot></div><details data-live><summary>Lire le journal détaillé</summary><pre aria-live="off"></pre></details>
          <p class="buttons"><button type="button" class="btn" data-stop>Arrêter les demandes en cours</button></p><div data-stop-area></div><p class="mut">Vous pouvez changer de page : l'avancement reste affiché en haut. Une recherche Purview prend souvent de 2 à 11 minutes.</p></div>`;
        stage.querySelector("[data-silent-slot]").replaceWith(silent);
      }
      stage.hidden = false;
      stage.querySelector(".prog i").style.width = `${(done / chain.steps.length) * 100}%`;
      stage.querySelector("ul.log").innerHTML = chain.steps.map(stepHtml).join("");
      stage.querySelector("[data-said]").textContent = `${many(done, "demande finie", "demandes finies")} sur ${chain.steps.length}`;
    }
    function drawEnd() {
      const bad = chain.steps.filter((s) => s.state === "error" || s.state === "not_sent"), stopped = chain.steps.some((s) => s.state === "stopped") || chain.stopping;
      stage.innerHTML = `<h2>${stopped ? "Arrêté à votre demande" : bad.length ? "Terminé, avec un échec" : chain.steps.some((s) => s.state === "choice") ? "Arrêté : compte à choisir" : "Terminé"}</h2>${stopped ? `<p>Ce qui est fini est gardé.</p>` : ""}<ul class="log" data-result>${chain.steps.map(stepHtml).join("")}</ul>
        <p class="buttons">${bad.length || stopped ? `<button type="button" class="btn go" data-retry${busy ? ' disabled title="Une demande est déjà en cours."' : ""}>${bad.some((s) => s.state === "error") ? "Renvoyer ce qui a échoué" : "Demander ce qui reste"}</button> ` : ""}<button type="button" class="btn" data-again-list>Fermer</button></p>
        <p><a href="#/dossier/${esc(id)}/demandes">Lire le journal de ces demandes</a></p>`;
    }

    // --- Suivi : une réponse qui manque est redemandée, jamais prise pour une fin -----------------------------------------------
    const silent = silentLine();
    async function begin(first) {
      if (live) return;
      busy = true;
      chain = first || chain || { running: true, at: 0, steps: [] };
      chain.running = true;
      live = { step: 0, since: 0 };
      const ends = Object.keys(TASKS).map((t) => followed(ctx.caseId, t, ctx.alive));  // la page se relit elle-même à la fin
      drawAlerts(); draw(); drawStage(); show();
      ctx.refreshCase();
      let quiet = performance.now(), finished = -1;
      try {
        while (ctx.alive()) {
          const st = await getWithin(`/api/cases/${id}/requests/status?step=${live.step}&since=${live.since}`, 10000).catch(() => null);
          if (!ctx.alive()) return;
          if (!st) { if (performance.now() - quiet > 10000) { silent.innerHTML = `L'outil ne répond plus. Nouvel essai en cours ; si sa fenêtre est fermée, relancez-le.`; silent.hidden = false; } }
          else {
            quiet = performance.now();
            silent.hidden = true;
            if (!st.chain) break;  // outil relancé, ou tâche finie qui n'était pas d'une suite
            chain = st.chain;
            const pre = stage.querySelector("[data-live] pre"), low = pre && pre.scrollHeight - pre.scrollTop - pre.clientHeight < 8;
            drawRunning();
            if (st.events.length) { const out = stage.querySelector("[data-live] pre"); out.insertAdjacentHTML("beforeend", `${st.events.map((e) => liveHtml(e, id)).filter(Boolean).join("\n")}\n`); if (low !== false) out.scrollTop = out.scrollHeight; }
            live.since = st.next;
            const now = chain.steps.filter((s) => !["waiting", "running"].includes(s.state)).length;
            if (now !== finished) { if (finished >= 0) refreshRows(); finished = now; }
            const passed = chain.steps[live.step] && !["waiting", "running"].includes(chain.steps[live.step].state);
            if (!chain.running) break;
            if (passed && live.step < chain.steps.length - 1) { live.step += 1; live.since = 0; continue; }
          }
          await new Promise((r) => setTimeout(r, 1000));
        }
      } finally { for (const end of ends) end(); live = null; }
      if (!ctx.alive()) return;
      // Tout est lu : les choix reviennent à ceux du dossier ; arrêté ou en échec, ils restent.
      const steps = chain ? chain.steps : [];
      if (steps.length && steps.every((s) => s.state === "done")) Object.assign(kept, structuredClone(EMPTY), { open: kept.open });
      else for (const s of steps) for (const l of s.lines) if (s.state === "done" || (s.failed.length && !s.failed.includes(l))) delete kept.ticks[l];
      ctx.reload();
    }
    async function refreshRows() {
      try { const fresh = await getJSON(`/api/cases/${id}/requests`); if (ctx.alive()) { Object.assign(data, { lines: fresh.lines, apps: fresh.apps, ranges: fresh.ranges, names_table: fresh.names_table }); draw(); } } catch (_) { /* relue à la fin */ }
    }

    // --- Gestes ------------------------------------------------------------------------------------------------------------------
    tbody.addEventListener("change", (ev) => {
      const t = ev.target, d = t.dataset;
      if (t.id.startsWith("ask-")) {
        const line = t.id.slice(4);
        kept.ticks[line] = t.checked;
        if (line === "activity" && !t.checked) kept.ticks.sessions = false;
      } else if (d.session !== undefined) kept.sessions[lineOf("sessions").sessions[+d.session].id] = t.checked;
      else if (d.app !== undefined) kept.apps[data.apps[+d.app].app_id] = { ...kept.apps[data.apps[+d.app].app_id], on: t.checked };
      else if (d.scope !== undefined) kept.apps[data.apps[+d.scope].app_id] = { ...kept.apps[data.apps[+d.scope].app_id], scope: t.value };
      else if (d.again !== undefined) kept.again = t.checked;
      draw(); back();
    });
    named.addEventListener("change", (ev) => {
      if (ev.target.dataset.name === undefined) return;
      kept.names[data.names_table.rows[+ev.target.dataset.name].key] = ev.target.checked;
      draw(); back();
    });
    const flip = (list, key) => (list.includes(key) ? list.filter((x) => x !== key) : [...list, key]);
    work.addEventListener("click", (ev) => {
      const b = ev.target.closest("button"), d = b ? b.dataset : {};
      const row = !ev.target.closest("button, a, input, label, select, summary, .more") && !String(window.getSelection()) && ev.target.closest("tr[data-line], tr[data-row-name]");
      if (d.open || (row && row.dataset.line)) { kept.open = flip(kept.open, d.open || row.dataset.line); draw(); }
      else if (d.openName !== undefined || row) { kept.openNames = flip(kept.openNames, data.names_table.rows[+(d.openName !== undefined ? d.openName : row.dataset.rowName)].key); draw(); }
      else if (d.ok !== undefined) preview();
      else if (d.pick === "failed") {
        kept.ticks = Object.fromEntries(data.lines.map((r) => [r.line, r.failed]));
        draw(); back(); preview();
      } else if (d.pick) {
        kept.ticks = Object.fromEntries(data.lines.map((r) => [r.line, d.pick === "miss" && r.group !== "exterieur" && r.can && r.status !== "lu"]));
        draw(); back();
      }
    }, { signal: ctx.gone });
    stage.addEventListener("click", (ev) => {
      const b = ev.target.closest("button"), d = b ? b.dataset : {};
      if (d.back !== undefined) { kept.step = "pick"; kept.asked = null; drawStage(); }
      else if (d.send !== undefined) send();
      else if (d.againList !== undefined) { kept.seen = chain.number; draw(); drawStage(); }
      else if (d.retry !== undefined) {
        const left = chain.steps.filter((s) => s.state !== "done").flatMap((s) => (s.failed && s.failed.length ? s.failed : s.lines));
        kept.ticks = Object.fromEntries(data.lines.map((r) => [r.line, left.includes(r.line)]));
        kept.seen = chain.number;
        draw(); drawStage(); preview();
      } else if (d.stop !== undefined) {
        b.disabled = true;
        confirmed({ area: stage.querySelector("[data-stop-area]"), url: `/api/cases/${id}/requests/stop`, go: "Arrêter les demandes en cours", alive: ctx.alive,
          settled: (issue) => { if (issue !== "started") b.disabled = false; }, started: (res) => { const area = stage.querySelector("[data-stop-area]"); if (area) area.innerHTML = `<p role="status">${saidHtml(res.text)}</p>`; } });
      }
    }, { signal: ctx.gone });

    drawAlerts();
    draw();
    drawStage();
    const linked = ctx.ask && (ctx.ask.ligne || ctx.ask.ouvrir);
    if (linked) { const first = linked.split(",")[0], row = tbody.querySelector(`[data-line="${LINKS[first] || first}"]`); if (row) row.scrollIntoView({ block: "center" }); }
    if (!ctx.updating && ((chain && chain.running) || (data.running.length && !data.lock))) begin(chain && chain.running ? chain : null);
    return { snapshot: () => ({}) };
  },
};

