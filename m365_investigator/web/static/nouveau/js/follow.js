import { state } from "./api.js";
import { MOTS } from "./mots.js";

const EVERY = 2000;  // entre deux regards sur les tâches
const BLOCKED = 500;  // page empêchée par une tâche d'une autre fenêtre : elle ne montre rien en attendant
const RETRY = 1000;  // avant de refaire une relecture que l'outil a refusée ou manquée
const HOLD_CHECK = 250;  // entre deux regards sur l'action en cours, quand une relecture l'attend
const TYPING = 2000;
export const WAITING = "Nouvelles données : la page se mettra à jour ensuite.";
export const TASKS = MOTS.taches;
const ENDS = { done: "terminé", stopped: "arrêté", error: "en échec", interrupted: "interrompu", choice: "arrêté, compte à choisir" };
// « Pays des IP : en échec » ; state null : l'outil a été relancé, la tâche n'existe plus.
export const endText = (task, state) => `${TASKS[task] || task} : ${ENDS[state || "interrupted"] || ENDS.error}`;

// --- Tâches que la page suit déjà elle-même : elle se relit seule à leur fin ----------------------------------------------
const following = new Set();
export function followed(caseId, task, alive) {
  const mine = { caseId, task, alive };
  following.add(mine);
  return () => following.delete(mine);
}
export const follows = (caseId, task) => [...following].some((f) => f.caseId === caseId && f.task === task && f.alive());

// --- Ce qui a changé ------------------------------------------------------------------------------------------------------
const later = (a, b) => (!a || (b && b.at > a.at) ? b : a);

// Entre deux regards : began, une tâche a commencé (ou fini sans rien dire) ; why, « ended », « refreshed » ou « rebuilt » quand
// la page doit se relire, avec text, ce qui s'est passé.
export function difference(was, now) {
  const out = { began: was.task !== now.task, why: null, text: "", task: null };
  if (now.ended && (!was.ended || now.ended.at > was.ended.at)) {
    return { ...out, why: "ended", task: now.ended.task, text: endText(now.ended.task, now.ended.state) };
  }
  if (now.log && now.refreshed > (was.log === now.log ? was.refreshed : 0)) {
    return { ...out, why: "refreshed", task: now.task, text: now.what === "signins" ? "Connexions lues" : "Nouvelles données lues" };
  }
  if (!now.task && now.built && now.built !== was.built) return { ...out, why: "rebuilt", text: "Dossier mis à jour" };
  return out;
}
// Ce que la page sait désormais. Le repère de la base attend la fin de la tâche : la relecture de fin le prendra.
export const known = (was, now) => ({ ...now, ended: later(was.ended, now.ended), built: now.task || !now.built ? was.built : now.built });

// --- Action en cours : la relecture attend --------------------------------------------------------------------------------
let typedAt = -TYPING;
document.addEventListener("input", (ev) => {
  if (ev.target.closest && ev.target.closest("#work") && !["checkbox", "radio"].includes(ev.target.type)) typedAt = performance.now();
}, true);

export function held() {
  if (state.posts.open || performance.now() - typedAt < TYPING) return true;
  // Une boîte ouverte (filtres, téléchargement, copie), une confirmation ou une copie refusée : ce que l'analyste est en train de faire.
  if (document.querySelector(".pop-box:not([hidden]), [data-confirm]")) return true;
  const sel = window.getSelection();
  return Boolean(sel && !sel.isCollapsed && sel.toString().trim() && document.querySelector(".page").contains(sel.anchorNode));
}

// --- Champ où l'on écrit : texte et curseur gardés quand la page est redessinée -------------------------------------------
export function keepField(slot) {
  const el = document.activeElement;
  if (!el || !slot.contains(el) || !el.matches("input, textarea, select")) return () => {};
  const own = [...el.attributes].filter((a) => a.name.startsWith("data-") || a.name === "name" || a.name === "class")
    .map((a) => (a.name === "class" ? [...el.classList].map((c) => `.${CSS.escape(c)}`).join("") : `[${a.name}="${CSS.escape(a.value)}"]`)).join("");
  const selector = `${el.tagName.toLowerCase()}${own}`;
  const rank = [...slot.querySelectorAll(selector)].indexOf(el);
  // Un formulaire qui garde lui-même sa saisie ([data-keeps]) la remet s'il le faut : ici, seulement le curseur. Sinon l'ancienne valeur d'un
  // champ appliqué passerait pour une saisie.
  const text = !["checkbox", "radio"].includes(el.type) && !el.closest("[data-keeps]"), value = el.value;
  let place = null;
  try { place = [el.selectionStart, el.selectionEnd]; } catch (_) { /* champ sans curseur */ }
  return () => {
    let tries = 50;  // un tableau déplié revient après ses propres données
    const put = () => {
      const found = slot.querySelectorAll(selector)[rank];
      if (!found) {
        if ((tries -= 1) > 0 && document.activeElement === document.body) setTimeout(put, 100);
        return;
      }
      if (text && found.value !== value) {
        const was = typedAt;
        found.value = value;
        found.dispatchEvent(new Event("input", { bubbles: true }));
        typedAt = was;
      }
      found.focus({ preventScroll: true });
      try { if (place && place[0] !== null) found.setSelectionRange(...place); } catch (_) { /* champ sans curseur */ }
    };
    put();
  };
}

// --- Message de relecture : sous la barre du haut, à part de ce que la page dit elle-même --------------------------------
export function say(text) {
  const box = document.querySelector("#notes");
  let p = box.querySelector("[data-note]");
  if (!text) { if (p) p.remove(); return; }
  if (!p) { p = document.createElement("p"); p.dataset.note = ""; p.setAttribute("role", "status"); box.append(p); }
  p.textContent = text;
}
// Page relue : son message s'il y en a un ; celui d'attente ne vaut plus.
export function settle(text) {
  const p = document.querySelector("#notes [data-note]");
  if (text || (p && p.textContent === WAITING)) say(text);
}

// --- Boucle ---------------------------------------------------------------------------------------------------------------
let screen = null;  // page ou accueil affiché : {look(), pending, read()}
export function watch(next) { screen = next; }

let looking = false, lookedAt = 0;
async function look() {
  if (!screen || looking || document.visibilityState === "hidden") return;
  looking = true;
  lookedAt = performance.now();
  try { await screen.look(); } catch (_) { /* serveur muet : la page garde son contenu, le regard suivant la rattrape */ }
  looking = false;
}
let reading = false;
async function flush() {
  if (!screen || !screen.pending || reading) return;
  if (held()) { say(WAITING); return; }
  const mine = screen;
  reading = true;
  try {
    if (await mine.read() === false && screen === mine) await new Promise((r) => setTimeout(r, RETRY));
  } catch (_) { await new Promise((r) => setTimeout(r, RETRY)); }
  reading = false;
}
setInterval(() => { if (screen && performance.now() - lookedAt >= (screen.blocked ? BLOCKED : EVERY) - 50) look(); }, BLOCKED);
setInterval(flush, HOLD_CHECK);
document.addEventListener("visibilitychange", look);
