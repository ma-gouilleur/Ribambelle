
const NA = "non disponible";
// Configuration lue au démarrage (GET /api/config) ; ces valeurs servent tant qu'elle n'est pas arrivée.
// posts : enregistrements et demandes en cours, et combien ont fini ; une relecture les attend (follow.js).
// held : fichiers de l'outil qu'un autre programme tenait pendant les lectures ; une page qui se relit le vide d'abord (main.js).
export const state = { config: { llm_max_rows: 500, export_sources: {} }, posts: { open: 0, done: 0 }, held: new Set() };

let navSignal = null;
export function setNavSignal(signal) { navSignal = signal; }

export function esc(v) {
  return String(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// Erreur d'une réponse : la phrase que l'outil a écrite, seule ; sinon le code HTTP, seule information, avec le texte
// du protocole ou, pour une requête mal formée, les champs en cause.
async function errorText(resp) {
  let detail = null;
  try { detail = (await resp.json()).detail; } catch (_) { /* corps non JSON */ }
  if (typeof detail === "string" && detail && detail !== resp.statusText) return detail;
  const fields = Array.isArray(detail) ? detail.map((d) => `${(d.loc || []).join(".")} : ${d.msg}`).join(" ; ") : "";
  return `HTTP ${resp.status} : ${fields || resp.statusText}`;
}

// Fichiers tenus que nomme une réponse : elle est faite sans eux, même s'ils sont rendus depuis.
export const heldFiles = (resp) => (resp.headers.get("X-Held-Files") || "").split(", ").filter(Boolean);

export async function api(path, opts = {}) {
  const init = { headers: { "Content-Type": "application/json" }, ...opts };
  if ((init.method || "GET").toUpperCase() === "GET" && !init.signal && navSignal) init.signal = navSignal;
  if (init.body && typeof init.body !== "string") init.body = JSON.stringify(init.body);
  const asks = init.method === "POST";
  if (asks) state.posts.open += 1;
  try {
    const resp = await fetch(path, init);
    if (!asks) for (const f of heldFiles(resp)) state.held.add(f);
    if (!resp.ok) throw Object.assign(new Error(await errorText(resp)), { status: resp.status });
    return resp;
  } finally {
    if (asks) { state.posts.open -= 1; state.posts.done += 1; }
  }
}
export const getJSON = async (p) => (await api(p)).json();
// Lecture abandonnée après ms sans réponse : celle d'un outil muet n'arriverait peut-être jamais.
export async function getWithin(path, ms) {
  const stop = new AbortController(), nav = navSignal, end = () => stop.abort();
  const timer = setTimeout(end, ms);
  if (nav) nav.addEventListener("abort", end);
  try { return await (await api(path, { signal: stop.signal })).json(); }
  finally { clearTimeout(timer); if (nav) nav.removeEventListener("abort", end); }
}
export const postJSON = async (p, body) => (await api(p, { method: "POST", body })).json();

// --- Affichage des valeurs (dates : dates.js) --------------------------------
export function plain(v) {
  if (v === null || v === undefined || v === "") return NA;
  if (typeof v === "boolean") return v ? "oui" : "non";
  if (Array.isArray(v)) return v.join(", ");
  return String(v);
}

// --- Exports -----------------------------------------------------------------
export function download(name, blob) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 0);
}

// Stockage du navigateur : préférences seulement (colonnes, thème, colonne repliée, « Laisser lisible »).
// Un navigateur qui le refuse garde les valeurs par défaut.
export function load(key, fallback) {
  try {
    const raw = window.localStorage.getItem(key);
    return raw === null ? fallback : JSON.parse(raw);
  } catch (_) { return fallback; }
}

export function save(key, value) {
  try { window.localStorage.setItem(key, JSON.stringify(value)); } catch (_) { /* refusé : sans effet */ }
}
