import { esc, getWithin, postJSON } from "./api.js";
import { eventHtml, fmtTs, minuteHtml, saidHtml } from "./dates.js";

// Ce qui va partir, tel que le serveur l'annonce.
export const itemsHtml = (items) => items.map((it) => `<li>${saidHtml(it.text)}${it.scopes
  ? `<div>${it.scopes.map((s) => `<code>${esc(s)}</code>`).join(" ")}</div>` : ""}${it.queries
  ? `<ul>${it.queries.map((q) => `<li>« ${esc(q.name)} », créée le ${fmtTs(q.created_utc)}</li>`).join("")}</ul>` : ""}${it.paths
  ? `<ul>${it.paths.map((p) => `<li><code>${esc(p)}</code></li>`).join("")}</ul>` : ""}${it.intervals
  ? `<ul>${it.intervals.map((i) => `<li>${fmtTs(i.from_utc)} – ${fmtTs(i.to_utc)}</li>`).join("")}</ul>` : ""}${it.note
  ? `<p class="mut">${saidHtml(it.note)}</p>` : ""}</li>`).join("");
// Ce qui a été montré, à renvoyer avec la confirmation : le serveur refuse s'il a changé.
export const shownBack = (res) => ({ intervals: res.intervals, ...(res.paths ? { paths: res.paths } : {}), ...(res.window ? { window: res.window } : {}),
  ...(res.sessions ? { sessions: res.sessions } : {}), ...(res.apps ? { shown: res.apps } : {}) });

// Petite action avec sa confirmation sur place : arrêter, débloquer, réparer, chercher le pays d'une IP. go : nom du bouton qui confirme.
export async function confirmed({ area, url, body = {}, go, started, alive = () => true, settled = () => {} }) {
  area.innerHTML = "";
  let res;
  try { res = await postJSON(url, body); }
  catch (e) { if (alive()) { area.innerHTML = `<p class="note bad">${saidHtml(e.message)}</p>`; settled("error"); } return; }
  if (!alive()) return;
  if (res.confirm_required) {
    area.innerHTML = `<div class="note" role="group" aria-label="Confirmation" data-confirm>${(res.messages || []).map((m) => `<p>${saidHtml(m)}</p>`).join("")}${res.intro ? `<p>${saidHtml(res.intro)}</p>` : ""}
      <ul>${itemsHtml(res.items)}</ul><p class="buttons"><button type="button" class="btn go" data-continue>${esc(go)}</button> <button type="button" class="btn" data-cancel>Ne rien faire</button></p></div>`;
    area.querySelector("[data-continue]").addEventListener("click", () => confirmed({ area, url, body: { ...body, confirmed: true, ...shownBack(res) }, go, started, alive, settled }));
    area.querySelector("[data-cancel]").addEventListener("click", () => { area.innerHTML = ""; settled("cancel"); });
    area.querySelector("[data-continue]").focus();
    return;
  }
  if (res.nothing) { area.innerHTML = `<p class="mut" role="status">${saidHtml(res.text)}</p>`; settled("nothing"); return; }
  area.innerHTML = "";
  settled("started");
  started(res);
}

// Ligne lisible d'un événement en direct, en HTML. id : dossier.
export function liveHtml(e, id) {
  if (e.type !== "geo_done") return eventHtml(e, id);
  const r = e.result, out = [`${r.enriched.length} IP avec une réponse sur ${r.ips}.`];
  for (const s of Object.values(r.services)) if (s.stopped) out.push(`${s.label} : ${s.stopped}`);
  for (const s of r.skipped) out.push(`${s.label} sauté : ${s.reason}`);
  return esc(out.join("\n"));
}

// --- Suivi d'une tâche -------------------------------------------------
const ANSWER = 10000;  // une réponse qui n'est pas arrivée après ce délai est redemandée
const SILENT = 10000;  // sans réponse depuis ce délai : dit au-dessus du journal
const TICK = 500;
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

// Place de « L'outil ne répond plus… », au-dessus d'un journal en direct.
export function silentLine() {
  const el = document.createElement("p");
  el.className = "note";
  el.dataset.silent = "";
  el.setAttribute("role", "status");
  el.hidden = true;
  return el;
}

// Suit une tâche jusqu'à sa fin, draw(nouvelles lignes) à chaque réponse. Une réponse qui manque ou qui revient en erreur est
// redemandée, jamais prise pour une fin. Rend le dernier état, ou null si la page a été quittée ou redessinée. L'outil relancé ne
// connaît plus la tâche : state est null.
export async function followTask({ statusOf, alive, line, draw }) {
  let since = 0, answered = new Date(), quiet = 0, last = performance.now();
  // Un poste en veille n'a pas attendu de réponse : un intervalle ne compte jamais plus que sa durée prévue.
  const timer = setInterval(() => {
    const now = performance.now();
    quiet += Math.min(now - last, 2 * TICK);
    last = now;
    if (quiet < SILENT || !line.hidden) return;
    line.innerHTML = `L'outil ne répond plus depuis le ${minuteHtml(answered.toISOString())}. Nouvel essai en cours ; si sa fenêtre est fermée, relancez-le.`;
    line.hidden = false;
  }, TICK);
  try {
    for (;;) {
      const st = await getWithin(statusOf(since), ANSWER).catch(() => null);
      if (!alive()) return null;
      if (st) {
        answered = new Date();
        quiet = 0;
        line.hidden = true;
        if (st.next < since) return { state: null };  // une autre tâche a pris la place de celle-ci
        since = st.next;
        if (st.events.length) draw(st.events);
        if (st.state !== "running") return st;
      }
      await pause(1000);
      if (!alive()) return null;
    }
  } finally { clearInterval(timer); line.hidden = true; }
}
