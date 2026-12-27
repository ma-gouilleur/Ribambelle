// Adresse IP : sa cellule, et sa partie d'un détail : un tableau, une ligne par source, et les deux recherches en ligne, qui sont les
// seules demandes à partir d'une page d'enquête. env : {caseId, enrich: {ip: résultat}, geo: {ip: détail}, onGeoDone(texte), onReputation()}.
import { esc, getJSON, plain, postJSON } from "./api.js";
import { countryText } from "./countries.js";
import { fmtTs } from "./dates.js";
import { endText, followed } from "./follow.js";
import { part } from "./panel.js";
import { confirmed, followTask, liveHtml, silentLine } from "./taches.js";

const NA = `<span class="na">non disponible</span>`;
const GEO_STATUS = { ok: "réponse", error: "erreur", stopped: "arrêté pour ce lot", skipped: "sauté (aucune clé)" };
const disagrees = (g) => Boolean(g && g.disagreement && (g.disagreement.country_code || g.disagreement.asn));

const scoreText = (e) => `score ${plain(e.score)}, ${plain(e.verdict_label)}`;
export function ipCell(ip, env) {
  if (!ip) return `<span class="mut">aucune</span>`;
  const e = env.enrich[ip];
  return `<span class="num">${esc(ip)}</span>${e && e.summary ? ` <span class="mut">${esc(scoreText(e))}</span>` : ""}${disagrees(env.geo[ip]) ? ` <span class="tag todo">pays incertain</span>` : ""}`;
}
export const ipText = (ip, env) => (ip ? [ip, env.enrich[ip] && env.enrich[ip].summary ? scoreText(env.enrich[ip]) : "", disagrees(env.geo[ip]) ? "pays incertain" : ""].join(" ").trim() : "aucune");
export const ipColumn = (env, key = "ip", label = "IP") => ({ key, label, html: (r) => ipCell(r[key], env), text: (r) => ipText(r[key], env), value: (r) => r[key] });

function enrichHtml(e) {
  if (e.error) return `<p class="note bad">${esc(e.error)}</p>`;
  if (!e.summary) return `<pre>${esc(JSON.stringify(e.raw, null, 2))}</pre>`;
  const signals = (e.signals || []).map((s) => `<li>${esc(s.label || "")} <span class="mut">(${esc(s.source || "")})</span></li>`).join("");
  return `<p>${esc(scoreText(e))}</p><ul>${signals || "<li>aucun signal</li>"}</ul>`;
}

// Une ligne par source : chaque valeur avec son origine et sa date, « non disponible » compris. networks : ce que disent IPinfo et Entra ; g : les
// services en ligne, et ce que l'outil en a retenu ; une égalité s'écrit « DE ou FR ».
const HEADS = ["Opérateur", "ASN", "Pays", "Type", "VPN connus"];
const val = (v) => (v === null || v === undefined || v === "" || v === "non disponible" ? NA : esc(v));
function networkTable(networks, g) {
  const row = (name, cells) => `<tr><th scope="row">${name}</th>${cells.map(([value, from]) => `<td>${value}${from ? `<div class="mut">${from}</div>` : ""}</td>`).join("")}</tr>`;
  const known = networks.map((n) => row(esc(n.title), HEADS.map((h) => { const l = n.lines.find((x) => x.label === h); return l ? [val(l.value), esc(l.source)] : [NA, ""]; })));
  const online = !g ? [] : Object.values(g.services).map((s) => { const at = fmtTs(s.queried_utc), told = (v) => [val(v), `en ligne, le ${at}`];
    return s.status === "ok" ? row(esc(s.label), [[NA, ""], told(s.asn), told(countryText(s.country_code)), [NA, ""], [NA, ""]])
      : `<tr><th scope="row">${esc(s.label)}</th><td colspan="5">${esc(GEO_STATUS[s.status] || s.status)}${s.error ? `, ${esc(s.error)}` : ""} <span class="mut">(${at})</span></td></tr>`; });
  const r = (g && g.retained) || {};
  const kept = !g ? "" : row(`Retenu${g.parquet_error ? " sans la base IPinfo du poste" : ""}`, [["", ""], [r.asn === null && r.asn_tie ? esc(r.asn_tie.join(" ou ")) : val(r.asn), ""], [val(countryText(r.country_code || (r.country_tie || []).join(" ou "))), ""],
    [disagrees(g) ? `<span class="tag todo">les services ne sont pas d'accord</span>` : "", ""], ["", ""]]);
  return `<div class="sc"><table class="t"><thead><tr><th scope="col">Source</th>${HEADS.map((h) => `<th scope="col">${h}</th>`).join("")}</tr></thead><tbody>${known.join("")}${online.join("")}${kept}</tbody></table></div>`;
}
function searchesHtml(g) {
  if (!g) return "";
  const pair = (x) => `${val(countryText(x.country_code))}, ${val(x.asn)}`;
  const past = (g.analyses || []).map((a) => `<li>${fmtTs(a.queried_utc)} : ${Object.values(a.services).map((s) => `${esc(s.label)} ${esc(GEO_STATUS[s.status] || s.status)}`).join(", ")}</li>`).join("");
  return `<p>Base IPinfo du poste : ${g.parquet_error ? `<span class="mut">${esc(g.parquet_error)}</span>` : pair(g.parquet || {})}</p>${past ? `<p>Recherches faites :</p><ul>${past}</ul>` : ""}`;
}

// Partie « Adresse IP » d'un détail. country : pays de la ligne, déjà en toutes lettres.
export const ipPart = (ip, env, country = null) => part("ip", "Adresse IP", [`<span class="num">${esc(ip)}</span>`, country && esc(country)].filter(Boolean).join(", "), () => ipBody(ip, env));
function ipBody(ip, env) {
  const el = document.createElement("div");
  el.dataset.ip = ip;
  const id = encodeURIComponent(env.caseId);
  el.innerHTML = `<div data-network><p class="mut">Chargement…</p></div><div data-geo>${searchesHtml(env.geo[ip])}</div><div data-reputation>${env.enrich[ip] ? enrichHtml(env.enrich[ip]) : ""}</div>
    <p class="buttons"><button type="button" class="btn" data-rep>Voir sa réputation</button> <button type="button" class="btn" data-where>Chercher son pays en ligne</button></p>
    <p class="mut">Ces deux boutons envoient l'adresse IP hors du poste : le premier à l'outil Mourineez, le second à VirusTotal, IPinfo, IPGeolocation et AbuseIPDB.</p><div data-where-area></div>`;
  const $ = (s) => el.querySelector(s), alive = () => el.isConnected;
  getJSON(`/api/cases/${id}/network?ip=${encodeURIComponent(ip)}`)
    .then((r) => { $("[data-network]").innerHTML = networkTable(r.networks, env.geo[ip]); })
    .catch((e) => { if (e.name !== "AbortError") $("[data-network]").innerHTML = `<p class="note bad">${esc(e.message)}</p>`; });
  $("[data-rep]").addEventListener("click", async (ev) => {
    const btn = ev.currentTarget;
    btn.disabled = true;
    let found;
    try { found = await postJSON("/api/enrich/ip", { ip, case_id: env.caseId }); } catch (e) { found = { error: e.message }; }
    env.enrich[ip] = found;
    btn.disabled = false;
    $("[data-reputation]").innerHTML = enrichHtml(found);
    if (env.onReputation) env.onReputation();
  });
  $("[data-where]").addEventListener("click", (ev) => {
    const btn = ev.currentTarget, area = $("[data-where-area]");
    btn.disabled = true;
    confirmed({ area, url: `/api/cases/${id}/geo`, body: { ip }, go: "Envoyer cette adresse IP", alive,
      settled: (issue) => { if (issue !== "started") btn.disabled = false; },
      started: async () => {
        const end = followed(env.caseId, "geo", alive), line = silentLine(), log = document.createElement("pre");
        area.replaceChildren(line, log);
        try {
          const st = await followTask({ statusOf: (since) => `/api/cases/${id}/geo/status?since=${since}`, alive, line,
            draw: (fresh) => log.insertAdjacentHTML("beforeend", fresh.map((e) => liveHtml(e, id)).join("\n") + "\n") });
          if (!st) return;
          btn.disabled = false;
          const ok = st.state === "done" || st.state === "stopped";
          env.onGeoDone(ok ? null : `${endText("geo", st.state)}. Page mise à jour.`);
        } finally { end(); }
      } });
  });
  return el;
}
