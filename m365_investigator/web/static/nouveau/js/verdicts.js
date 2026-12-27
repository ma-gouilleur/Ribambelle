// Verdict d'une session ou d'un élément : deux boutons, les mêmes partout. Un clic enregistre aussitôt, un second sur le
// même retire. Clé : « s:<session> », « i:<élément> ».
import { esc, postJSON } from "./api.js";

export const sessionKey = (r) => `s:${r.session_key}`;
export const itemKey = (r) => `i:${r.item_key}`;

export function verdictHtml(malicious, key) {
  const f = key.startsWith("s:");
  const b = (value, cls, label) => `<button type="button" class="${cls}" data-v="${value}" data-of="${esc(key)}" aria-pressed="${malicious === (value === "true")}">${label}</button>`;
  return `<span class="v" role="group" aria-label="Verdict">${b("true", "m", f ? "Malveillante" : "Malveillant")}${b("false", "l", "Légitime")}</span>`;
}
export const verdictText = (malicious) => (malicious === true ? "malveillant" : malicious === false ? "légitime" : "");

const column = (key) => ({ key: "malicious", label: "Verdict", html: (r) => (key(r) ? verdictHtml(r.malicious ?? null, key(r)) : ""), text: (r) => verdictText(r.malicious),
  value: (r) => (r.malicious === true ? 2 : r.malicious === false ? 1 : 0), values: (r) => [r.malicious === true ? "Malveillant" : r.malicious === false ? "Légitime" : "Pas encore jugé"] });
// key(row) : clé du verdict, ou null pour une ligne qui n'en a pas.
export const verdictColumn = (key = itemKey) => column(key);

// Enregistre le verdict d'un bouton. set(clé, valeur) : ce que la page montre aussitôt, et remet en cas de refus ; done() : après l'enregistrement ;
// say(texte) : pourquoi il est refusé.
export async function judge(btn, id, { set, done, say }) {
  const key = btn.dataset.of, value = btn.dataset.v === "true", was = btn.closest(".v").querySelector('[aria-pressed="true"]');
  const before = was ? was.dataset.v === "true" : null, next = before === value ? null : value;
  set(key, next);
  try {
    if (key.startsWith("s:")) await postJSON(`/api/cases/${id}/verdict`, { session_key: key.slice(2), malicious: next });
    else await postJSON(`/api/cases/${id}/account/verdict`, { item_key: key.slice(2), malicious: next });
  } catch (e) {
    set(key, before);
    say(`Verdict pas enregistré : ${e.message}`);
    return;
  }
  done();
}
