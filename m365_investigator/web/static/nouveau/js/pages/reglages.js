// Réglages (F-174, F-176, F-181, F-182) : le thème, l'heure affichée, les clés des services et les listes de référence. Une clé n'est jamais affichée.
import { api, esc, getJSON, load, postJSON } from "../api.js";
import { fmtTs, minutesHtml, setLocal, useLocal } from "../dates.js";
import { pageName } from "../mots.js";
import { headHtml } from "../page.js";

const TONES = { ok: "no", new: "no", wait: "no", bad: "bad" };
export default {
  async show(ctx) {
    let data = await getJSON("/api/references");
    if (!ctx.alive()) return null;
    const work = ctx.work, theme = load("m365.theme", "auto");
    work.className = "work";
    const radio = (name, value, label, on) => `<label><input type="radio" name="${name}" value="${value}"${on ? " checked" : ""}> ${label}</label>`;
    work.innerHTML = `${headHtml(pageName("reglages"), "Pour ce poste, dans tous les dossiers")}<div class="form"><fieldset><legend>Thème</legend>${radio("theme", "auto", "Celui de Windows", !["light", "dark"].includes(theme))}${radio("theme", "light", "Clair", theme === "light")}${radio("theme", "dark", "Sombre", theme === "dark")}</fieldset>
      <fieldset><legend>Heure affichée</legend>${radio("clock", "utc", "UTC, comme chez Microsoft", !useLocal())}${radio("clock", "local", "L'heure de ce poste", useLocal())}<p class="mut">Les fichiers, les copies et le rapport restent en UTC.</p></fieldset></div>
      <h2 class="next">Clés des services</h2><p class="mut wide">Chiffrées par Windows sur ce poste, et jamais affichées. Le jeton IPinfo, gratuit, sert aussi à recevoir la base des opérateurs.</p><div role="status" data-msg></div>
      <table class="simple"><thead><tr><th>Service</th><th>Clé</th><th></th></tr></thead><tbody data-keys></tbody></table>
      <h2 class="next">Listes de référence</h2><p class="mut wide">Opérateurs, VPN, hébergeurs, pays et user agents signalés. L'outil les vérifie à chaque lancement et télécharge des fichiers entiers : aucune donnée d'un dossier ne part. Un dossier garde ce qu'il a déjà lu.</p>
      <p class="buttons"><button type="button" class="btn" data-update>Télécharger les dernières listes</button></p>
      <table class="simple after"><thead><tr><th>Liste</th><th>Source</th><th>Reçue le</th><th>Lignes</th><th>Vérifiée le</th><th>État</th></tr></thead><tbody data-files></tbody></table><p class="mut after">Opérateurs et pays des IP : IPinfo Lite, licence CC BY-SA 4.0. OpenASN : CC0.</p>`;
    const msg = work.querySelector("[data-msg]"), update = work.querySelector("[data-update]");
    const drawFiles = () => {
      work.querySelector("[data-files]").innerHTML = data.files.map((f) => `<tr data-reference="${esc(f.file)}"><td>${esc(f.label)}</td><td><a href="${esc(f.page)}" target="_blank" rel="noreferrer">${esc(f.source)}</a></td><td>${fmtTs(f.received_utc)}</td>
        <td class="num">${f.rows === null ? "non disponible" : esc(f.rows.toLocaleString("fr-FR"))}</td><td>${fmtTs(f.verified_utc)}</td><td><span class="tag ${TONES[f.level]}">${minutesHtml(f.text, f.dates)}</span>${f.updating ? ` <span class="mut" role="status">Vérification en cours…</span>` : ""}</td></tr>`).join("");
      update.disabled = data.updating;
      update.title = data.updating ? "Une vérification est en cours." : "";
    };
    const drawKeys = () => {
      work.querySelector("[data-keys]").innerHTML = data.keys.map((k) => `<tr data-key="${esc(k.service)}"><td>${esc(k.label)}</td><td data-stored>${k.stored ? "enregistrée" : "aucune"}</td><td><form class="keyform"><input type="password" name="value" autocomplete="off" aria-label="Clé de ${esc(k.label)}">
        <button type="submit" class="btn">${k.stored ? "Remplacer la clé" : "Enregistrer la clé"}</button>${k.stored ? ` <button type="button" class="btn" data-delete>Supprimer la clé</button>` : ""}</form></td></tr>`).join("");
    };
    let following = false;
    async function follow() {
      if (following) return;
      following = true;
      while (ctx.alive() && (data.updating || data.files.some((f) => f.level === "wait"))) {
        await new Promise((r) => setTimeout(r, 1000));
        if (!ctx.alive()) break;
        try { data = await getJSON("/api/references"); drawFiles(); } catch (_) { /* redemandé */ }
      }
      following = false;
    }
    async function change(act) {
      msg.innerHTML = "";
      try { msg.innerHTML = `<p>${esc(await act())}</p>`; } catch (e) { msg.innerHTML = `<p class="note bad">${esc(e.message)}</p>`; return; }
      data = await getJSON("/api/references");
      if (!ctx.alive()) return;
      drawFiles(); drawKeys(); follow();
    }
    work.onchange = (ev) => { if (ev.target.name === "theme") ctx.theme(ev.target.value); if (ev.target.name === "clock") { setLocal(ev.target.value === "local"); ctx.clock(); } };
    work.onsubmit = (ev) => {
      ev.preventDefault();
      const key = ev.target.closest("[data-key]").dataset.key, value = ev.target.elements.value.value;
      change(async () => { await api(`/api/keys/${encodeURIComponent(key)}`, { method: "PUT", body: { value } }); return "Clé enregistrée."; });
    };
    work.onclick = (ev) => {
      if (ev.target.closest("[data-update]")) change(async () => { await postJSON("/api/references/update"); return ""; });
      const del = ev.target.closest("[data-delete]");
      if (del) change(async () => { await api(`/api/keys/${encodeURIComponent(del.closest("[data-key]").dataset.key)}`, { method: "DELETE" }); return "Clé supprimée."; });
    };
    drawFiles(); drawKeys(); follow();
    return null;
  },
};
