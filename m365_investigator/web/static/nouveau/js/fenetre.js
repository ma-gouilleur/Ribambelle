// Fenêtre du point d'entrée : elle se règle dans la ligne « Point d'entrée » de « Demander des données »
//.
import { esc, postJSON } from "./api.js";
import { remembered } from "./choices.js";
import { chosenWindow, daysBefore, fieldsOf, windowEnd, windowText } from "./period.js";

const FIELDS = ["from_day", "from_time", "to_day", "to_time"];

// Fenêtre à poser. Ce qui est changé et pas encore appliqué reste quand la page se relit ou qu'on la quitte, avec les bornes que les champs montraient :
// une borne non touchée garde ses secondes.
export function windowForm(ctx, data) {
  const kept = remembered(ctx.caseId, "fenêtre", { typed: null, base: null });
  const start = Object.fromEntries((data.window ? [...fieldsOf(data.window.from_utc), ...fieldsOf(data.window.to_utc)] : ["", "", "", ""]).map((v, i) => [FIELDS[i], v]));
  const base = () => (kept.typed ? kept.base : data.window);
  const bound = (name, label, hint) => `<fieldset><legend>${label}, en UTC</legend><label><span>Jour</span> <input type="date" name="${name}_day"></label><label><span>Heure, facultative</span> <input type="time" name="${name}_time"></label><p class="mut">${hint}</p></fieldset>`;
  const form = document.createElement("form");
  form.dataset.window = "";
  form.dataset.keeps = "";
  form.noValidate = true;
  form.innerHTML = `${bound("from", "Début", "Sans heure : 00:00:00.")}${bound("to", "Fin", "Sans heure : 23:59:59 ; aujourd'hui sans heure : maintenant.")}
    <p class="buttons"><button type="button" class="btn" data-before="3">Partir de 3 jours avant</button> <button type="button" class="btn" data-before="7">Partir de 7 jours avant</button></p>
    <p>Fenêtre : <b data-period aria-live="polite"></b></p><p class="buttons"><button type="submit" class="btn go">Appliquer cette fenêtre</button>${data.set_utc ? ` <button type="button" class="btn" data-computed>Revenir à la fenêtre calculée</button>` : ""}</p><div role="status" data-window-msg></div>`;
  const fields = FIELDS.map((n) => form.elements[n]), apply = form.querySelector("[type=submit]"), ahead = [...form.querySelectorAll("[data-before]")], back = form.querySelector("[data-computed]"), msg = form.querySelector("[data-window-msg]");
  const typed = () => Object.fromEntries(FIELDS.map((n, i) => [n, fields[i].value]));
  const whole = () => { if (fields.some((f) => f.validity.badInput)) throw new Error("Date ou heure incomplète."); return typed(); };
  let sending = false;
  const draw = () => {
    const out = form.querySelector("[data-period]"), can = (fn) => { try { fn(); return true; } catch (_) { return false; } };
    let ok = true;
    try { out.textContent = windowText(chosenWindow(base(), whole())); } catch (e) { out.textContent = e.message; ok = false; }
    const off = sending || ctx.updating;
    apply.disabled = off || !ok;
    for (const b of ahead) b.disabled = off || !can(() => windowEnd(base(), whole()));
    if (back) back.disabled = off;
  };
  const changed = () => {
    const now = typed();
    if (FIELDS.every((n) => now[n] === start[n]) && !fields.some((f) => f.validity.badInput)) kept.typed = kept.base = null; else { kept.base = base(); kept.typed = now; }
    draw();
  };
  const send = async (bounds) => {
    sending = true;
    msg.innerHTML = "";
    draw();
    try { await postJSON(`/api/cases/${ctx.id}/entry/window`, bounds); } catch (e) {
      sending = false;
      draw();
      if (ctx.alive()) msg.innerHTML = `<p class="note bad">Fenêtre inchangée : ${esc(e.message)}</p>`;
      return;
    }
    kept.typed = kept.base = null;
    if (ctx.alive()) ctx.reload();
  };
  form.addEventListener("input", changed);
  form.addEventListener("keyup", draw);  // une date à moitié tapée ne se dit pas autrement
  for (const b of ahead) b.addEventListener("click", () => { [fields[0].value, fields[1].value] = fieldsOf(daysBefore(windowEnd(base(), whole()), Number(b.dataset.before))); changed(); });
  form.addEventListener("submit", (ev) => { ev.preventDefault(); let bounds = null; try { bounds = chosenWindow(base(), whole()); } catch (_) { draw(); return; } send(bounds); });
  if (back) back.addEventListener("click", () => send({ from_utc: null, to_utc: null }));
  FIELDS.forEach((n, i) => { fields[i].value = (kept.typed || start)[n]; });
  draw();
  return form;
}
