// Tableau : tout se passe dans le navigateur, sur les lignes déjà reçues.
//
// Le tableau défile seul, dans les deux sens, sous son en-tête figé ; la page ne bouge pas. Les outils (recherche, filtres, colonnes) sont dans la
// barre de la page : ce module les donne, page.js les place.
//
// Colonne : {key, label, html(row) → HTML déjà échappé, text(row) → texte cherché, value(row) → valeur triée, values(row) → valeurs que liste
// « Filtrer les lignes », date, grow : prend la place qui reste et se coupe par « … », off : masquée d'avance, sortable}. Sans html, la valeur est échappée ; une valeur vide s'écrit « non disponible ».
//
// Options : rowKey(row) ; detail(row) → {sig, verdict, head, sections()} : ce qui s'ouvre sous la ligne, null pour une ligne qui n'a rien de plus à montrer ;
// sans detail, aucune ligne ne s'ouvre. Un détail dont sig n'a pas changé garde son contenu quand le tableau se redessine. tone(row) : « bad », « todo » ou vide ; ui : état repris, lu par
// getState() ; emptyText : HTML, quand la page n'a aucune ligne ; prefilter(row) : lignes que la page montre ; masked : {colonne: [valeurs masquées d'avance]} ; onDraw(lignes filtrées).
import { esc, load, plain, save } from "./api.js";

export const PAGE_SIZE = 200;
const LISTED = 40;  // au-delà, une liste de valeurs n'aide plus : le champ de recherche de la colonne sert
const MIN_WIDTH = 48, STEP = 16;
const ARROW = `<span class="arrow" aria-hidden="true"></span>`, ARROW_WIDTH = 26;
const INTERACTIVE = "button, a, input, select, textarea, label, summary, details";
const empty = (v) => v === null || v === undefined || v === "" || (Array.isArray(v) && !v.length);
const fold = (t) => String(t).toLocaleLowerCase("fr");

function compare(a, b, date) {
  if (typeof a === "number" && typeof b === "number") return a - b;
  const x = String(a), y = String(b);
  if (date) return x < y ? -1 : x > y ? 1 : 0;  // dates ISO comparées comme du texte
  return x.localeCompare(y, "fr", { numeric: true });
}

function htmlToText(html) {
  const t = document.createElement("template");
  t.innerHTML = html;
  return t.content.textContent;
}

export function createTable({ id, columns, rows, dateKey = null, dir = 1, emptyText = "Rien trouvé dans les données lues.", rowKey, detail = null, tone = () => "", ui = null,
  prefilter = null, masked = {}, onDraw = null, label = "" }) {
  const cols = columns.map((c) => ({ sortable: true, ...c }));
  const colOf = (key) => cols.find((c) => c.key === key);
  const columnsKey = `m365.nouveau.table.${id}.colonnes`, widthsKey = `m365.nouveau.table.${id}.largeurs`;
  const chosen = { ...(load(columnsKey, null) || {}) };  // colonnes que l'analyste a montrées ou masquées ; les autres suivent leur réglage d'avance
  let widths = load(widthsKey, null) || {};
  const st = { sortKey: dateKey, dir, needle: "", needles: {}, only: {}, not: structuredClone(masked), page: 0, showAll: false, open: [], parts: {}, keys: null, left: 0, top: 0, ...(ui || {}) };
  let data = rows, pre = prefilter, slice = [], list = [];

  const shownCol = (c) => (c.key in chosen ? chosen[c.key] : !c.off);
  const visible = () => cols.filter(shownCol);
  const valueOf = (c, r) => (c.value ? c.value(r) : r[c.key]);
  const cellHtml = (c, r) => {
    if (c.html) return c.html(r);
    return empty(r[c.key]) ? `<span class="na">${esc(plain(null))}</span>` : esc(plain(r[c.key]));
  };
  // Texte cherché : ce qui est affiché. Calculé une fois par ligne, oublié au redessin et quand l'heure change.
  let texts = new Map();
  const textOf = (c, r) => {
    let t = texts.get(r);
    if (!t) texts.set(r, t = {});
    if (!(c.key in t)) t[c.key] = fold(c.text ? c.text(r) : htmlToText(cellHtml(c, r)));
    return t[c.key];
  };

  const el = document.createElement("div");
  el.className = "tbl";
  el.dataset.table = id;
  el.innerHTML = `<table${label ? ` aria-label="${esc(label)}"` : ""}><colgroup></colgroup><thead><tr></tr></thead><tbody></tbody></table><p class="tbl-empty" hidden></p><div class="tbl-pager" hidden></div>`;
  const table = el.querySelector("table"), group = table.querySelector("colgroup"), head = table.tHead.rows[0], body = table.tBodies[0];
  const emptyBox = el.querySelector(".tbl-empty"), pager = el.querySelector(".tbl-pager");

  // --- Lignes que laissent la page, la recherche et les filtres ---
  function filtered() {
    const needle = fold(st.needle);
    const per = Object.entries(st.needles).filter(([k, v]) => v && colOf(k)).map(([k, v]) => [colOf(k), fold(v)]);
    const only = Object.entries(st.only).filter(([k, v]) => v.length && colOf(k)).map(([k, v]) => [colOf(k), new Set(v)]);
    const not = Object.entries(st.not).filter(([k, v]) => v.length && colOf(k) && !(st.only[k] || []).length).map(([k, v]) => [colOf(k), new Set(v)]);
    const keys = st.keys && new Set(st.keys.keys);
    let out = data.filter((r) => (!pre || pre(r)) && (!keys || keys.has(rowKey(r))) && only.every(([c, set]) => c.values(r).some((v) => set.has(v)))
      && !not.some(([c, set]) => c.values(r).some((v) => set.has(v)))
      && (!needle || cols.some((c) => textOf(c, r).includes(needle))) && per.every(([c, v]) => textOf(c, r).includes(v)));
    const by = colOf(st.sortKey);
    if (by) {
      out = out.map((r, i) => [r, i, valueOf(by, r)]).sort(([, i, a], [, j, b]) => {
        if (empty(a) || empty(b)) return empty(a) === empty(b) ? i - j : empty(a) ? 1 : -1;  // vides en dernier
        return compare(a, b, by.date) * st.dir || i - j;
      }).map(([r]) => r);
    }
    return out;
  }

  // --- Dessin ---
  function drawHead() {
    head.innerHTML = (detail ? `<th class="arr"><span class="sr">Détail</span></th>` : "") + visible().map((c) => {
      const on = st.sortKey === c.key;
      const name = c.sortable ? `<button type="button" data-sort="${esc(c.key)}">${esc(c.label)}${on ? `<span aria-hidden="true">${st.dir === 1 ? " ▲" : " ▼"}</span>` : ""}</button>` : esc(c.label);
      return `<th scope="col" data-key="${esc(c.key)}"${c.key === "malicious" ? ` class="stick"` : ""}${on ? ` aria-sort="${st.dir === 1 ? "ascending" : "descending"}"` : ""}>${name}<span class="grip" data-grip="${esc(c.key)}" role="separator"
        aria-orientation="vertical" tabindex="0" aria-label="Largeur de la colonne ${esc(c.label)}" title="Tirer pour régler la largeur, double-clic : largeur automatique"></span></th>`;
    }).join("");
  }
  const cellClass = (c) => [c.grow ? "g" : "", c.strong ? "what" : "", c.op ? "op" : "", c.soft ? "soft" : "", c.wrap ? "w" : "", c.key === "malicious" ? "stick" : ""].filter(Boolean).join(" ");
  function drawBody() {
    const cs = visible(), back = leaving();  // avant que les lignes changent
    list = filtered();
    const pages = Math.max(1, Math.ceil(list.length / PAGE_SIZE));
    if (st.page >= pages) st.page = pages - 1;
    slice = st.showAll ? list : list.slice(st.page * PAGE_SIZE, (st.page + 1) * PAGE_SIZE);
    body.innerHTML = slice.map((r, i) => {
      const mark = tone(r), more = detail && detail(r), on = more && st.open.includes(rowKey(r));
      return `<tr data-i="${i}"${mark ? ` class="${mark}"` : ""}${more ? ` tabindex="0" aria-expanded="${on}"` : ""}>${detail ? `<td class="arr">${more ? ARROW : ""}</td>` : ""}${cs.map((c) => {
        const cls = cellClass(c);
        return `<td${cls ? ` class="${cls}"` : ""}>${cellHtml(c, r)}</td>`;
      }).join("")}</tr>`;
    }).join("");
    for (const tr of lines()) if (tr.getAttribute("aria-expanded") === "true") unfold(tr);
    back();
    const cut = data.some((r) => !pre || pre(r));
    emptyBox.hidden = list.length > 0;
    emptyBox.innerHTML = cut ? "Aucune ligne ne correspond aux filtres." : emptyText;
    pager.hidden = list.length <= PAGE_SIZE;
    pager.innerHTML = pager.hidden ? "" : st.showAll ? `<button type="button" class="btn" data-pages>Revenir aux pages de ${PAGE_SIZE} lignes</button>`
      : `<button type="button" class="btn" data-prev${st.page === 0 ? " disabled" : ""}>Précédente</button> <span class="num">Page ${st.page + 1} sur ${pages}</span>
        <button type="button" class="btn" data-next${st.page >= pages - 1 ? " disabled" : ""}>Suivante</button>
        <button type="button" class="btn" data-all title="Tout afficher d'un coup peut ralentir la page.">Tout afficher (${list.length} lignes)</button>`;
    layout();
    drawTools();
    if (onDraw) onDraw(list);
  }

  // --- Détail d'une ligne, juste dessous, sur toute la largeur visible ---
  const boxes = new Map();  // clé de la ligne → {el, sig} : ce qui y est déplié, cherché ou défilé reste quand le tableau se redessine
  const lines = () => [...body.rows].filter((tr) => tr.dataset.i !== undefined);
  const mine = (node) => node && node.closest(".tbl") === el;  // le détail peut contenir un autre tableau, qui répond à ses propres gestes
  function boxOf(r) {
    const key = rowKey(r), made = detail(r);
    let box = boxes.get(key);
    if (!box || box.sig !== made.sig) {
      box = { el: document.createElement("div"), sig: made.sig };
      box.el.className = "fold";
      box.el.dataset.fold = key;
      box.el.innerHTML = `<p data-verdict-slot></p>${made.head || ""}`;
      for (const s of made.sections()) {
        if (!s) continue;
        if (typeof s === "string") box.el.insertAdjacentHTML("beforeend", s); else box.el.append(s);
      }
      const kept = st.parts[key] || {};
      for (const p of box.el.querySelectorAll("details[data-part]")) if (p.dataset.part in kept) p.open = kept[p.dataset.part];
      boxes.set(key, box);
    }
    // Les boutons de verdict sont dans leur colonne ; masquée, ils sont ici.
    const slot = box.el.firstElementChild, verdict = colOf("malicious") && shownCol(colOf("malicious")) ? "" : made.verdict || "";
    if (slot.innerHTML !== verdict) slot.innerHTML = verdict;
    slot.hidden = !verdict;
    return box.el;
  }
  function unfold(tr) {
    const line = document.createElement("tr"), cell = document.createElement("td");
    line.className = "detail";
    cell.colSpan = visible().length + 1;
    cell.append(boxOf(slice[+tr.dataset.i]));
    line.append(cell);
    tr.after(line);
  }
  // Ce qu'un redessin ferait perdre : défilement dans un détail, et place du curseur.
  function leaving() {
    const at = document.activeElement, inside = at && at !== document.body && body.contains(at), row = inside && at.matches("tr[data-i]") && mine(at) ? rowKey(slice[+at.dataset.i]) : null;
    const scrolled = [...body.querySelectorAll(".fold .tbl, .fold pre")].filter((n) => n.scrollTop || n.scrollLeft).map((n) => [n, n.scrollTop, n.scrollLeft]);
    return () => {
      for (const [n, top, left] of scrolled) { n.scrollTop = top; n.scrollLeft = left; }
      if (row !== null) { const tr = lineOf(row); if (tr) tr.focus({ preventScroll: true }); } else if (inside && at.isConnected && at.closest(".fold")) at.focus({ preventScroll: true });
    };
  }
  const lineOf = (key) => lines().find((tr) => rowKey(slice[+tr.dataset.i]) === key);
  function toggle(r, on = !st.open.includes(rowKey(r)), focus = true) {
    const key = rowKey(r), tr = lineOf(key);
    if (on && !(detail && detail(r))) return;
    st.open = on ? [...st.open.filter((k) => k !== key), key] : st.open.filter((k) => k !== key);
    if (!tr) return;
    const under = tr.nextElementSibling, shown = under && under.matches("tr.detail");
    if (on && !shown) unfold(tr);
    if (!on && shown) { const { el: fold } = boxes.get(key) || {}; under.remove(); if (fold) fold.remove(); }
    tr.setAttribute("aria-expanded", String(on));
    if (focus) tr.focus({ preventScroll: true });
  }
  el.addEventListener("toggle", (ev) => {  // une partie ouverte ou fermée le reste
    const p = ev.target, fold = p.closest(".fold");
    if (!p.dataset.part || !fold || !mine(p)) return;
    st.parts = { ...st.parts, [fold.dataset.fold]: { ...(st.parts[fold.dataset.fold] || {}), [p.dataset.part]: p.open } };
  }, true);
  const wide = new ResizeObserver(() => el.style.setProperty("--vis", `${el.clientWidth}px`));
  wide.observe(el);

  // --- Largeurs : celles du navigateur, sauf si une colonne est réglée ; toutes sont alors figées, et seule la réglée change ---
  function layout() {
    const cs = visible();
    group.innerHTML = "";
    table.style.width = "";
    table.classList.remove("sized");
    if (el.isConnected) el.style.setProperty("--vis", `${el.clientWidth}px`);
    if (!cs.some((c) => c.key in widths) || !el.isConnected) return;
    const auto = Object.fromEntries([...head.cells].filter((h) => h.dataset.key).map((h) => [h.dataset.key, h.getBoundingClientRect().width]));
    const px = cs.map((c) => Math.max(MIN_WIDTH, widths[c.key] ?? auto[c.key]));
    if (detail) px.unshift(ARROW_WIDTH);
    group.innerHTML = px.map((w) => `<col style="width:${w}px">`).join("");
    table.style.width = `${px.reduce((a, b) => a + b, 0)}px`;
    table.classList.add("sized");
  }
  function resize(key, width) { widths = { ...widths, [key]: Math.max(MIN_WIDTH, Math.round(width)) }; layout(); }
  const keepWidths = () => save(widthsKey, widths);

  // --- Barre d'outils : recherche, filtres, étiquettes des filtres actifs, décompte, colonnes ---
  const tools = {};
  const make = (tag, cls, html = "") => { const n = document.createElement(tag); n.className = cls; n.innerHTML = html; return n; };
  tools.search = make("input", "search");
  Object.assign(tools.search, { type: "search", placeholder: "Chercher dans toutes les colonnes", value: st.needle });
  tools.search.setAttribute("aria-label", "Chercher dans toutes les colonnes");
  tools.chips = make("span", "chips");
  tools.count = make("span", "count num mut");
  tools.count.setAttribute("aria-live", "polite");
  tools.filters = popover("Filtrer les lignes", drawFilters, "left");
  tools.columns = popover("Choisir les colonnes", (box) => {
    box.innerHTML = `${cols.map((c) => `<label><input type="checkbox" data-col="${esc(c.key)}"${shownCol(c) ? " checked" : ""}> ${esc(c.label)}</label>`).join("")}
      <button type="button" class="btn" data-autowidth>Remettre les largeurs automatiques</button>`;
  });

  function drawFilters(box) {
    const within = data.filter((r) => !pre || pre(r));
    const lists = cols.filter((c) => c.values).map((c) => {
      const counts = new Map();
      for (const r of within) for (const v of c.values(r)) counts.set(v, (counts.get(v) || 0) + 1);
      return [c, [...counts].sort(([a], [b]) => a.localeCompare(b, "fr", { numeric: true }))];
    }).filter(([, vs]) => vs.length > 1 && vs.length <= LISTED);
    box.innerHTML = `${lists.map(([c, vs]) => `<fieldset><legend>${esc(c.label)}</legend>${vs.map(([v, n]) =>
      `<label><input type="checkbox" data-only="${esc(c.key)}" value="${esc(v)}"${(st.only[c.key] || []).includes(v) ? " checked" : ""}> <span>${esc(v)}</span> <span class="mut num">${n}</span></label>`).join("")}</fieldset>`).join("")}
      <fieldset class="texts"><legend>Texte dans une colonne</legend>${cols.filter((c) => c.key !== "malicious").map((c) =>
      `<label><span>${esc(c.label)}</span> <input type="search" data-needle="${esc(c.key)}" value="${esc(st.needles[c.key] || "")}"></label>`).join("")}</fieldset>`;
  }
  // Filtres actifs : {column : libellé, ou null pour toutes les colonnes, text}, que l'en-tête d'une copie dit aussi.
  const actives = () => [...(st.keys ? [{ kind: "keys", column: "Choix", text: st.keys.label, said: st.keys.label }] : []),
    ...Object.entries(st.only).flatMap(([k, vs]) => (colOf(k) ? vs.map((v) => ({ kind: "only", key: k, column: colOf(k).label, text: v, said: `${colOf(k).label} : ${v}` })) : [])),
    ...Object.entries(st.not).flatMap(([k, vs]) => (colOf(k) && !(st.only[k] || []).length ? vs.map((v) => ({ kind: "not", key: k, column: `${colOf(k).label}, sans`, text: v, said: `Masqué : ${v}` })) : [])),
    ...Object.entries(st.needles).filter(([k, v]) => v && colOf(k)).map(([k, v]) => ({ kind: "needle", key: k, column: colOf(k).label, text: v, said: `${colOf(k).label} contient « ${v} »` }))];
  function drawTools() {
    const found = actives();
    tools.chips.innerHTML = found.map((f, i) => `<button type="button" class="chip" data-chip="${i}" title="Retirer ce filtre">${esc(f.said)} <span aria-hidden="true">✕</span></button>`).join("");
    const total = pre ? data.filter(pre).length : data.length;
    tools.count.textContent = `${list.length} sur ${total}`;
  }
  const again = () => { st.page = 0; drawBody(); };
  tools.search.addEventListener("input", () => { st.needle = tools.search.value; again(); });
  tools.chips.addEventListener("click", (ev) => {
    const b = ev.target.closest("[data-chip]");
    if (!b) return;
    const f = actives()[+b.dataset.chip];
    if (f.kind === "needle") delete st.needles[f.key];
    else if (f.kind === "keys") st.keys = null;
    else st[f.kind] = { ...st[f.kind], [f.key]: st[f.kind][f.key].filter((v) => v !== f.text) };
    again();
    (tools.chips.querySelector("button") || tools.search).focus({ preventScroll: true });
  });
  tools.filters.addEventListener("change", (ev) => {
    const t = ev.target, k = t.dataset.only;
    if (k === undefined) return;
    const now = new Set(st.only[k] || []);
    if (t.checked) now.add(t.value); else now.delete(t.value);
    st.only = { ...st.only, [k]: [...now] };
    again();
  });
  tools.filters.addEventListener("input", (ev) => { if (ev.target.dataset.needle !== undefined) { st.needles[ev.target.dataset.needle] = ev.target.value; again(); } });
  tools.columns.addEventListener("change", (ev) => {
    const k = ev.target.dataset.col;
    if (k === undefined) return;
    chosen[k] = ev.target.checked;
    if (!ev.target.checked) { delete st.needles[k]; delete st.only[k]; delete st.not[k]; }  // un filtre ne reste pas actif sur une colonne qu'on ne voit plus
    save(columnsKey, chosen);
    drawHead(); drawBody();
  });
  tools.columns.addEventListener("click", (ev) => { if (ev.target.closest("[data-autowidth]")) { widths = {}; keepWidths(); layout(); } });

  // --- Gestes ---
  el.addEventListener("click", (ev) => {
    if (!mine(ev.target)) return;
    const b = ev.target.closest("button");
    if (b) {
      if (b.dataset.sort !== undefined) {
        st.dir = st.sortKey === b.dataset.sort ? -st.dir : 1;
        st.sortKey = b.dataset.sort;
        st.page = 0;
        drawHead(); drawBody();
        head.querySelector(`button[data-sort="${CSS.escape(st.sortKey)}"]`).focus();
      } else if (b.dataset.prev !== undefined) { st.page -= 1; drawBody(); el.scrollTop = 0; }
      else if (b.dataset.next !== undefined) { st.page += 1; drawBody(); el.scrollTop = 0; }
      else if (b.dataset.all !== undefined) { st.showAll = true; drawBody(); }
      else if (b.dataset.pages !== undefined) { st.showAll = false; st.page = 0; drawBody(); }
      return;
    }
    const tr = ev.target.closest("tr[data-i]");
    if (!detail || !tr || !tr.hasAttribute("tabindex") || ev.target.closest(INTERACTIVE)) return;
    const sel = window.getSelection();
    if (sel && !sel.isCollapsed && tr.contains(sel.anchorNode)) return;  // un texte sélectionné n'est pas un clic
    toggle(slice[+tr.dataset.i]);
  });
  el.addEventListener("keydown", (ev) => {
    if (ev.defaultPrevented) return;
    if (ev.key === "Escape") {  // la ligne où l'on est, ou celle dont on lit le détail
      const fold = [...boxes.entries()].find(([key, b]) => st.open.includes(key) && b.el.contains(ev.target)), on = mine(ev.target) && ev.target.matches('tr[aria-expanded="true"]') ? rowKey(slice[+ev.target.dataset.i]) : fold && fold[0];
      const r = on === undefined ? null : data.find((x) => rowKey(x) === on);
      if (r) { ev.preventDefault(); toggle(r, false); }
      return;
    }
    if (!mine(ev.target)) return;
    const grip = ev.target.closest("[data-grip]");
    if (grip && (ev.key === "ArrowLeft" || ev.key === "ArrowRight")) {
      ev.preventDefault();
      const key = grip.dataset.grip;
      resize(key, grip.closest("th").getBoundingClientRect().width + (ev.key === "ArrowRight" ? STEP : -STEP));
      keepWidths();
      return;
    }
    const tr = ev.target;
    if (!detail || tr.tagName !== "TR" || !tr.dataset.i) return;
    if (ev.key === "Enter") { ev.preventDefault(); toggle(slice[+tr.dataset.i]); }
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      const all = lines().filter((x) => x.hasAttribute("tabindex")), next = all[all.indexOf(tr) + (ev.key === "ArrowDown" ? 1 : -1)];
      if (!next) return;
      ev.preventDefault();
      next.focus();
    }
  });
  el.addEventListener("pointerdown", (ev) => {
    const g = ev.target.closest("[data-grip]");
    if (!g || ev.button !== 0 || !mine(g)) return;
    ev.preventDefault();
    const from = g.closest("th").getBoundingClientRect().width;
    const move = (e) => resize(g.dataset.grip, from + e.clientX - ev.clientX);
    const stop = () => { for (const [n, f] of [["pointermove", move], ["pointerup", stop], ["pointercancel", stop]]) window.removeEventListener(n, f); keepWidths(); };
    for (const [n, f] of [["pointermove", move], ["pointerup", stop], ["pointercancel", stop]]) window.addEventListener(n, f);
  });
  el.addEventListener("dblclick", (ev) => {
    const g = ev.target.closest("[data-grip]");
    if (!g || !mine(g)) return;
    const { [g.dataset.grip]: _, ...rest } = widths;
    widths = rest;
    keepWidths(); layout();
  });
  el.addEventListener("tbl-retime", () => { texts = new Map(); if (st.needle || Object.values(st.needles).some(Boolean)) drawBody(); });

  drawHead();
  drawBody();
  return {
    el, tools, id, toggle,
    filtered: () => list,
    rowOf: (node) => slice[+node.closest("tr[data-i]").dataset.i],
    total: () => (pre ? data.filter(pre).length : data.length),
    filters: () => [...(st.needle ? [{ column: null, text: st.needle }] : []), ...actives().map(({ column, text }) => ({ column, text }))],
    setRows(next) { data = next; texts = new Map(); drawBody(); },
    redraw() { texts = new Map(); drawBody(); },
    setPrefilter(fn) { pre = fn; st.page = 0; drawBody(); },
    // Garde les seules lignes de cette valeur : lien d'une autre page.
    keepOnly(key, values) { st.only = { ...st.only, [key]: values }; again(); },
    // Ces lignes seulement, sous une étiquette qu'un clic retire : les événements d'une session.
    keepKeys(label, keys) { st.keys = { label, keys }; st.not = {}; again(); },
    // Ligne demandée par un lien : ses filtres tombent s'ils la cachent, sa page s'affiche, son détail s'ouvre.
    reveal(r) {
      if (!list.includes(r)) { Object.assign(st, { needle: "", needles: {}, only: {}, not: {}, keys: null }); tools.search.value = ""; drawBody(); }
      const at = list.indexOf(r);
      if (at < 0) return;
      if (!st.showAll) { st.page = Math.floor(at / PAGE_SIZE); drawBody(); }
      toggle(r, true);
      const tr = lineOf(rowKey(r));
      if (tr) tr.scrollIntoView({ block: "start" });
    },
    placed() { layout(); el.scrollLeft = st.left; el.scrollTop = st.top; },
    getState: () => ({ sortKey: st.sortKey, dir: st.dir, needle: st.needle, needles: { ...st.needles }, only: structuredClone(st.only), not: structuredClone(st.not), page: st.page, showAll: st.showAll,
      open: [...st.open], parts: structuredClone(st.parts), keys: st.keys, left: el.scrollLeft, top: el.scrollTop }),
  };
}

// --- Bouton qui ouvre une boîte sous lui : filtres, colonnes, téléchargement, copie. Un clic ailleurs ou Échap la ferme.
let popCount = 0;
export function popover(label, draw, side = "right") {
  const el = document.createElement("span");
  el.className = `pop ${side}`;
  const boxId = `pop-${popCount += 1}`;
  el.innerHTML = `<button type="button" class="btn" aria-expanded="false" aria-controls="${boxId}">${esc(label)}</button><div id="${boxId}" class="pop-box" hidden></div>`;
  const [btn, box] = el.children;
  el.box = box;
  el.button = btn;
  el.close = () => { box.hidden = true; btn.setAttribute("aria-expanded", "false"); };
  btn.addEventListener("click", () => {
    if (!box.hidden) { el.close(); return; }
    for (const other of document.querySelectorAll(".pop")) if (other !== el && other.close) other.close();
    if (draw) draw(box);
    box.hidden = false;
    btn.setAttribute("aria-expanded", "true");
  });
  return el;
}
document.addEventListener("pointerdown", (ev) => {
  for (const p of document.querySelectorAll(".pop")) if (p.close && !p.box.hidden && !p.contains(ev.target)) p.close();
});
document.addEventListener("keydown", (ev) => {
  if (ev.key !== "Escape") return;
  const p = [...document.querySelectorAll(".pop")].find((n) => n.close && !n.box.hidden);
  if (p) { ev.stopImmediatePropagation(); p.close(); p.button.focus(); }
}, true);
