// Lire la réponse d'une IA : ses codes redeviennent les vrais noms, ceux du dossier ouvert seulement. Rien n'est gardé : un
// autre dossier, même si une réponse était attendue, ouvre une page vide.
import { esc, postJSON } from "../api.js";
import { pageName } from "../mots.js";
import { headHtml } from "../page.js";

export default {
  needsBase: false,
  load: async () => ({}),
  render(ctx, _, ui) {
    ctx.work.className = "work";
    ctx.work.innerHTML = `${headHtml(pageName("reponse"), "Remplace les codes de la copie anonymisée par les vrais noms de ce dossier")}
      <div class="form"><label for="reply-in">Collez la réponse de l'IA</label><textarea id="reply-in" name="reply" rows="9" placeholder="USER_1@DOMAIN_1 a reçu une règle créée depuis IP_2."></textarea>
      <p class="buttons"><button type="button" class="btn go" data-back-names>Remettre les vrais noms</button></p><div role="status" data-said></div>
      <label for="reply-out">Avec les vrais noms</label><textarea id="reply-out" rows="9" readonly></textarea></div>`;
    const from = ctx.work.querySelector("#reply-in"), to = ctx.work.querySelector("#reply-out"), said = ctx.work.querySelector("[data-said]");
    from.value = ui.from || "";
    to.value = ui.to || "";
    ctx.work.addEventListener("click", async (ev) => {
      if (!ev.target.closest("[data-back-names]")) return;
      said.innerHTML = "";
      let text;
      try { text = (await postJSON(`/api/cases/${ctx.id}/reidentify`, { text: from.value })).text; }
      catch (e) { if (ctx.alive()) said.innerHTML = `<p class="note bad">${esc(e.message)}</p>`; return; }
      if (ctx.alive()) to.value = text;
    }, { signal: ctx.gone });
    return { snapshot: () => ({ from: from.value, to: to.value }) };
  },
};
