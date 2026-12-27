// Le détail d'une ligne : ses champs, puis des parties fermées, chacune avec son titre et un résumé de quelques mots.
// table.js le place sous la ligne et garde ce qui y est ouvert.
import { esc, getJSON } from "./api.js";
import { copyInto, copyLabel, readable } from "./copies.js";

// Champs, un par ligne : [[nom, HTML]] ; un champ vide n'y est pas.
export const field = (name, html) => (html === null || html === undefined || html === "" ? "" : `<tr><th scope="row">${esc(name)}</th><td>${html}</td></tr>`);
export const fieldTable = (pairs) => { const body = pairs.map(([n, h]) => field(n, h)).join(""); return body ? `<table class="t kv"><tbody>${body}</tbody></table>` : ""; };

// Partie fermée : son contenu n'est fait qu'à la première ouverture. content() : élément ou HTML ; summary : HTML.
export function part(name, title, summary, content) {
  const el = document.createElement("details");
  el.className = "sec";
  el.dataset.part = name;
  el.innerHTML = `<summary><span class="st">${esc(title)}</span> <span class="ss">${summary || ""}</span></summary><div class="sb"></div>`;
  let made = false;
  el.addEventListener("toggle", () => {
    if (!el.open || made) return;
    made = true;
    const got = content(), box = el.querySelector(".sb");
    if (typeof got === "string") box.innerHTML = got; else box.append(got);
  });
  return el;
}

// Enregistrements de Microsoft d'une ligne : chacun n'est lu qu'à l'ouverture, et n'est lu qu'une fois.
const records = new Map();
export function rawSection(caseId, refs, page) {
  const wanted = [...new Set((refs || []).filter(Boolean))];
  if (!wanted.length) return null;
  const el = document.createElement("div");
  el.append(...wanted.map((ref, i) => part(`enregistrement ${i}`, `Enregistrement de Microsoft${wanted.length > 1 ? ` ${i + 1}` : ""}`, `<span class="mono">${esc(ref)}</span>`, () => recordOf(caseId, ref, page))));
  return el;
}
function recordOf(caseId, ref, page) {
  const el = document.createElement("div"), id = encodeURIComponent(caseId), keep = readable(caseId, page), key = `${caseId} ${ref}`;
  el.innerHTML = `<pre>Chargement…</pre><p class="buttons"><button type="button" class="btn" data-plain disabled title="L'enregistrement n'est pas encore lu.">Copier tel quel</button> <button type="button" class="btn" data-masked>${esc(copyLabel(keep))}</button></p><div role="status" data-out></div>`;
  const pre = el.querySelector("pre"), out = el.querySelector("[data-out]"), plainBtn = el.querySelector("[data-plain]");
  (async () => {
    try {
      if (!records.has(key)) records.set(key, JSON.stringify((await getJSON(`/api/cases/${id}/raw?ref=${encodeURIComponent(ref)}`)).record, null, 2));
      pre.textContent = records.get(key);
      plainBtn.disabled = false;
      plainBtn.title = "";
    } catch (e) { if (e.name !== "AbortError") pre.textContent = e.message; }
  })();
  plainBtn.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(records.get(key)); out.innerHTML = "<p>Enregistrement copié.</p>"; }
    catch (_) {
      const range = document.createRange();
      range.selectNodeContents(pre);
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
      out.innerHTML = "<p>Le navigateur a refusé la copie : l'enregistrement est sélectionné, copiez-le vous-même.</p>";
    }
  });
  el.querySelector("[data-masked]").addEventListener("click", () => copyInto(out, [{ url: `/api/cases/${id}/raw-copy`, body: { ref, keep_clear: keep.get() } }], () => "Enregistrement copié, anonymisé."));
  return el;
}
