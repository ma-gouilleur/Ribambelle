"""Ce que les copies pour LLM et la ligne de commande disent d'une lecture plus ancienne que la dernière tentative, et d'une page à qui il manque des données. À l'écran, une seule ligne les remplace (periods.touched) ; periods lit ici les phrases que cite le rapport.

Pendant une collecte, la page dit aussi ce qu'elle ne montre pas encore (unread_lines).

Après un arrêt ou un échec, chaque source garde sa dernière lecture finie (case.shown_sources). La page qui l'utilise dit de
quand elle date ; les fichiers exportés et les copies pour LLM ne le disent pas.
"""

from __future__ import annotations

import re
from collections.abc import Collection
from datetime import datetime
from typing import NamedTuple

from . import db, entry, lines, parts, tenant_search
from . import sources as sources_mod
from .case import FINISHED, Case, collection_chain, collection_runs, finished_entry, signins_finished
from .collect import CUT_REASON, DATA_STATUSES, PERSISTENCE_SOURCE, SIGNINS_PAIR, TENANT_SOURCE, unread_sources
from .config import Config
from .details import Dated, dated, when
from .timeutil import day, parse_utc, run_iso, run_order, to_iso, utcnow

LABELS = {"licenses": "Licences du tenant", "account_user": "Compte Entra", "signins": "Connexions", "entra_audit": "Audit Entra",
          "account_mfa": "Méthodes d'authentification", "account_devices": "Appareils du compte", "account_oauth": "Consentements",
          "account_apps": "Applications",
          "account_roles": "Rôles du compte", "tenant_domains": "Domaines du client", "mailbox_rules": "Règles de la boîte",
          "mailbox_forwarding": "Transfert de la boîte", "mailbox_permissions": "Permissions de la boîte",
          "mailbox_audit": "Audit de la boîte", "ual_persistence": "Historique de persistance", "ual_tenant": "Effacement des traces"}
# Réglages d'audit : chacun garde sa dernière valeur lue, avec sa date (journals.settings) ; la source n'en a pas une seule
#.
WITHOUT_DATE = "mailbox_audit"
# Sources que chaque page utilise ; les plages et les attributions viennent des connexions.
PAGES = {
    "sessions": ("signins", "account_devices"),
    "activity": ("signins", "entra_audit"),
    "account": ("signins", "account_user", "entra_audit", "account_mfa", "account_devices", "account_oauth", "account_roles",
                "tenant_domains", "ual_persistence", "ual_tenant", "mailbox_rules", "mailbox_forwarding", "mailbox_permissions"),
    "exfiltration": ("signins", "tenant_domains", "mailbox_forwarding"),
    "entry": ("signins", "entra_audit"),
    "entra_audit": ("entra_audit",),
    "applications": ("signins", "entra_audit", "account_oauth", "account_apps"),
    "timeline": ("signins", "account_user", "entra_audit", "account_mfa", "account_devices", "account_oauth", "ual_persistence", "ual_tenant"),
}


# --- Recherches Purview coupées par Microsoft ----------------------------------------------
CUT = "{} du {} UTC au {} UTC : Microsoft a coupé les résultats de la recherche, des événements manquent."
NOT_FOUND_AGAIN = "{} du {} UTC au {} UTC : la recherche n'a pas retrouvé tous les événements déjà connus de cette {}, des événements manquent."
# Pages qui montrent ce que ces recherches ont reçu ; les connexions lues dans l'audit unifié : celles de PAGES.
CUT_PAGES = {
    "Connexions": tuple(page for page, sources in PAGES.items() if "signins" in sources),
    "Historique de persistance": ("account", "timeline"),
    "Effacement des traces": ("account", "timeline"),
    "Activité": ("activity", "account", "exfiltration", "timeline"),
    "Point d'entrée": ("entry", "timeline"),
    "Fichiers partagés": ("exfiltration",),
    "Application": ("applications", "activity", "account", "exfiltration", "timeline"),
}
_PREFIXES = {"signins": "sessions", "synthesis": "sessions", "account": "account", "entry": "entry", "exfiltration": "exfiltration", "applications": "applications"}


def page_of(table: str) -> str | None:
    """Page de PAGES qui porte ce tableau ; None pour ceux de 1 Collecte."""
    return table if table in PAGES else _PREFIXES.get(table.partition("_")[0])


def _attempts(case: Case, source_id: str) -> list[dict]:
    """Toutes les lectures connues d'une source de la collecte : une prolongation en a parfois deux, et l'entrée d'une source parle de
    toutes ses parties, donc d'aucune recherche."""
    report = case.read_collection() or {}
    found = [e for r in collection_runs(report) for e in r.get("sources") or [] if e["source_id"] == source_id]
    for e in report.get("sources") or []:
        if e["source_id"] == source_id:
            found += [p for kept in (e.get("last_read"), e) if kept for p in kept.get("parts") or [kept]]
    return list({(e["run"], e["from_utc"], e["to_utc"]): e for e in found if e.get("run")}.values())


def _signins_searches(case: Case) -> list[dict]:
    """Recherches dont viennent les connexions affichées : celles que la base a reçues, quoi que dise le rapport depuis."""
    if not case.db_path.exists():
        return []
    known, received = _attempts(case, "ual"), db.received_pages(case)
    runs = ({(case.shown_sources().get("ual") or {}).get("run")} if received is None
            else {rel.split("/")[2] for rel in received if rel.startswith("raw/ual/")})
    return [e for e in known if e["run"] in runs]


def _activity_searches(case: Case) -> list[dict]:
    received = db.received_pages(case)
    runs = None if received is None else {rel.split("/")[2] for rel in received if rel.startswith("raw/activity_ual/")}
    return [i for e in (case.read_activity() or {}).get("extractions") or [] for i in e["intervals"] if runs is None or e["run"] in runs]


def _entry_searches(case: Case, cfg: Config | None) -> list[dict]:
    """Celles de la fenêtre affichée ; sans cfg, toutes."""
    found = [i for e in (case.read_entry() or {}).get("extractions") or [] for i in e["intervals"]]
    if cfg is None or not any(i["status"] == "incomplete" for i in found):  # la fenêtre se calcule sur toutes les connexions
        return found
    if (window := entry.frame(case, cfg).window) is None:
        return []
    start, end = window
    return [i for i in found if parse_utc(i["from_utc"]) < end and parse_utc(i["to_utc"]) > start]


def _application_searches(case: Case, page: str | None) -> list[dict]:
    """Recherches par application ; hors de 4 Applications, celles des applications malveillantes, dont les autres pages montrent les
    événements."""
    from . import applications  # applications importe ce module

    found = [i for e in (case.read_applications() or {}).get("extractions") or [] for i in e["intervals"]]
    if not any(i["status"] == "incomplete" for i in found):
        return []
    names = {a.app_id: a.name for a in applications.known(case).apps} if page == "applications" else applications.malicious(case)
    return [{**i, "name": names[i["app"]]} for i in found if i["app"] in names]


# Raisons écrites par collect.py quand Microsoft a gardé moins que la période demandée. Le statut ne suffit pas : « repli utilisé »
# et « incomplète » prennent la place de « rétention partielle » et gardent sa raison.
_RETENTION = re.compile(r"données disponibles depuis|couverture garantie depuis")


def short_retention(entry: dict) -> bool:
    """Lecture dont Microsoft n'avait plus tout le début."""
    return entry["status"] in DATA_STATUSES and bool(entry["status"] == "partial_retention" or _RETENTION.search(entry.get("reason") or ""))


def _completed(cut: dict, searches: list[dict]) -> bool:
    """Une autre recherche, entière, a lu toute la période de celle-ci : la page montre ce qui lui manque. En rétention partielle, elle
    n'a pas pu tout lire. Une recherche par session ne complète que la sienne ; une
    recherche par application, aussi, et sur ce compte seulement elle ne complète pas toutes les boîtes."""
    return any(s.get("session") in (None, cut.get("session")) and s.get("app") == cut.get("app") and s.get("scope") in (cut.get("scope"), "all") and s["status"] in DATA_STATUSES and s["status"] != "incomplete" and not short_retention(s) and s["from_utc"] <= cut["from_utc"] and s["to_utc"] >= cut["to_utc"]
               and set(cut.get("paths") or ()) <= set(s.get("paths") or ()) for s in searches)


def incomplete(searches: list[dict]) -> list[dict]:
    """Recherches coupées, ou qui n'ont pas tout retrouvé, et qu'aucune autre ne complète."""
    return [s for s in searches if s["status"] == "incomplete" and not _completed(s, searches)]


def attempts_of(case: Case, line: str) -> list[dict]:
    """Recherches Purview d'une ligne datée de la collecte."""
    return _signins_searches(case) if line == lines.SIGNINS else _attempts(case, lines.LINES[line][-1]) if line in (lines.PERSISTENCE, lines.TAMPERING) else []


def cut_lines(case: Case, page: str | None, cfg: Config | None = None) -> list[str]:
    """Tête des copies pour LLM d'une page : une ligne par recherche incomplète dont elle montre les données."""
    return list(dict.fromkeys(text for _, text in cut_searches(case, page, cfg)))


def cut_searches(case: Case, page: str | None, cfg: Config | None = None, known: dict | None = None) -> list[tuple[dict, str]]:
    """[(recherche, phrase)] de celles-là. known : recherches déjà lues, quand plusieurs pages les demandent à la suite."""
    known = {} if known is None else known
    read = {"Connexions": lambda: _signins_searches(case),
            "Historique de persistance": lambda: _attempts(case, PERSISTENCE_SOURCE),
            "Effacement des traces": lambda: _attempts(case, TENANT_SOURCE),
            "Activité": lambda: _activity_searches(case), "Point d'entrée": lambda: _entry_searches(case, cfg),
            "Fichiers partagés": lambda: (case.read_shared() or {}).get("extractions") or [], "Application": lambda: _application_searches(case, page)}
    out = []
    for label, pages in CUT_PAGES.items():
        if page in pages:
            key = (label, page == "applications" if label == "Application" else cfg is None)
            if key not in known:
                known[key] = incomplete(read[label]())
            for s in sorted(known[key], key=lambda s: (s["from_utc"], s["to_utc"])):
                said = CUT if CUT_REASON in (s.get("reason") or "") or not (s.get("session") or s.get("app")) else NOT_FOUND_AGAIN
                name = f"Session {s['session']}" if s.get("session") else f"Application {s['name']}" if s.get("app") else label
                out.append((s, said.format(name, *(f"{parse_utc(s[k]):%d/%m/%Y %H:%M}" for k in ("from_utc", "to_utc")), "application" if s.get("app") else "session")))
    return out


def copy_lines(case: Case, page: str | None, cfg: Config | None = None) -> list[str]:
    """Tête des copies pour LLM d'une page : périodes où un journal n'enregistrait pas, recherches coupées, sources sans leur partie nouvelle, et lignes que l'analyste n'a pas
    demandées. Sans elles, le LLM conclurait à une absence d'événements."""
    from . import journals
    from .periods import name_lines  # periods lit ce module

    sids = PAGES.get(page) or ()
    return [*(name_lines(case, cfg, page) if cfg else []), *journals.cut_lines(case, page, cfg), *cut_lines(case, page, cfg), *behind_lines(case, sids).values(), *_lags(case, page, cfg), *(text for text, _ in unasked_lines(case, sids))]


# Sources que la phrase d'une prolongation concerne : la période affichée est celle des connexions, qui ne peuvent pas être en retard sur elle.
BEHIND = ("entra_audit", PERSISTENCE_SOURCE, TENANT_SOURCE)


def _partly(sid: str, found: list[dict]) -> str:
    return f"{LABELS[sid]} : lu du {day(min(p['from_utc'] for p in found))} au {day(max(p['to_utc'] for p in found))} seulement ; "


def _unread(case: Case, stopped: bool) -> set[str]:
    """Sources que la collecte arrêtée, ou en cours, voulait et n'a pas lues : elles ont leurs propres phrases."""
    return set(unread_sources(case)) if stopped or case.collection_unfinished() else set()


def behind_lines(case: Case, sids: Collection[str]) -> dict[str, str]:
    """{source: phrase} des sources qu'une prolongation arrêtée ou en échec n'a pas lues. Celle d'un
    échec est la prolongation que l'échec a touchée, quoi que l'analyste ait relancé depuis."""
    report = case.read_collection() or {}
    chain, stopped = _runs(case)
    unread, runs = _unread(case, True) if stopped else set(), collection_runs(report)
    entries, out = {e["source_id"]: e for e in report.get("sources") or []}, {}
    for sid in (s for s in sids if s in BEHIND):
        found, entry = parts.of(report, sid), entries.get(sid) or {}
        failed = bool(entry.get("last_read"))
        launch = lines.origin(runs, entry["run"]) if failed else chain[0] if sid in unread else None
        if found and launch and launch.get("mode") == "extend":
            out[sid] = f"{_partly(sid, found)}la prolongation du {day(launch['started_utc'])} a {'échoué' if failed else 'été arrêtée'}."
    return out


# --- Ce qui n'a pas été demandé ------------------------------------------------------------------------------
def unasked_lines(case: Case, sids: Collection[str]) -> list[tuple[str, str]]:
    """[(phrase, renvoi)] de unasked. Le renvoi à 1 Collecte ne vaut que dans le terminal."""
    return [(text, link) for _, text, link in unasked(case, sids)]


def unasked(case: Case, sids: Collection[str]) -> list[tuple[list[str], str, str]]:
    """[(sources, phrase, renvoi)] des lignes du bloc qui n'ont jamais été demandées, parmi celles qui servent à ces sources ; d'une ligne lue en
    partie, les sources qui lui manquent."""
    report = case.read_collection()
    never, unread = lines.never_asked(report), _unread(case, False)
    entries, out = {e["source_id"]: e for e in (report or {}).get("sources") or []}, []
    for line, mine in lines.LINES.items():
        if line == lines.SIGNINS or not (used := [sid for sid in mine if sid in sids]) or unread & set(mine):
            continue
        if line in never:
            out.append((used, *lines.NOT_ASKED[line]))
        else:
            out += [([sid], f"{LABELS[sid]} : non demandé.", f"Cocher « {lines.LABELS[line]} » dans 1 Collecte.")
                    for sid in used if (entries.get(sid) or {}).get("status") == "not_requested"]
    return out


def lagging(case: Case, sids: Collection[str]) -> dict[str, str]:
    """{source ou ligne: phrase} de ce qui n'a pas suivi un changement de dates, parce que l'analyste ne l'a pas coché."""
    report, period = case.read_collection() or {}, case.collected_period()
    if period is None or not case.signins_read():
        return {}
    entries, unread, out = {e["source_id"]: e for e in report.get("sources") or []}, _unread(case, False), {}

    def settled(sid: str) -> bool:
        """Lue, sans échec ni arrêt depuis."""
        return sid not in unread and not (entries.get(sid) or {}).get("last_read") and finished_entry(entries.get(sid)) is not None

    for sid in (s for s in sids if s in BEHIND):
        waits = sid in unread or bool((entries.get(sid) or {}).get("last_read"))  # arrêt ou échec : dit autrement
        if not waits and (missing := lines.missing_periods(report, sid, period)):
            spans = " et ".join(f"du {day(a)} au {day(b)}" for a, b in missing)
            out[sid] = f"{_partly(sid, parts.of(report, sid))}pas demandé {spans}."
    ends = parts.of(report, "signins")
    for line in lines.STATE_LINES:
        read = [entries[sid]["run"] for sid in lines.LINES[line] if sid in sids and settled(sid) and not entries[sid].get("before_search")]
        if not read or not ends:
            continue
        oldest = min(read, key=run_order)
        then = [p["to_utc"] for p in ends if run_order(p["run"]) <= run_order(oldest)]
        if then and max(then) < max(p["to_utc"] for p in ends):
            out[line] = f"{lines.LABELS[line]} : lecture du {day(run_iso(oldest))}, pas redemandée depuis."
    return out


def _lags(case: Case, page: str | None, cfg: Config | None) -> list[str]:
    """Phrases de lagging pour cette page ; 4 Point d'entrée ne répète pas jusqu'où l'audit Entra est lu, quand sa rubrique le dit."""
    found = lagging(case, PAGES.get(page) or ())
    if page == "entry" and cfg is not None and "entra_audit" in found and any(t.startswith(("Collecté", "Rien n'a été lu")) for t in uncollected_lines(case, cfg).get("audit", [])):
        del found["entra_audit"]
    return list(found.values())


# --- Fenêtre du point d'entrée et période collectée -----------------------------------------------
# Rubrique qui montre tout ce qui précède la fin de la fenêtre : sa source, et les lectures d'où viennent ses lignes.
_BEFORE_THE_END = {"failures": ("signins", parts.PAIR), "audit": ("entra_audit", ("entra_audit",))}


def _said(at: datetime) -> str:
    return f"{at:%d/%m/%Y %H:%M} UTC"


def received(found: list[dict]) -> tuple[list[parts.Interval], list[parts.Interval]]:
    """(périodes disponibles de ces lectures, les mêmes réunies sans celles où Microsoft n'avait plus rien) : ce qui était disponible,
    pas ce qui a été demandé. Une lecture sans dates, d'un ancien rapport, n'en dit rien."""
    spans = [(parse_utc(p["from_utc"]), parse_utc(p["to_utc"])) for p in found if p.get("from_utc") and p.get("to_utc")]
    return spans, parts.union([(a, b) for a, b in spans if a < b])


NOTHING_LEFT = "Rien n'a été lu : Microsoft ne garde ces données que depuis le {}."


def kept_since(report: dict | None, sources: Collection[str]) -> datetime | None:
    """Heure depuis laquelle Microsoft garde ces données, d'après leurs lectures arrivées trop tard ; de plusieurs journaux, celui qui remonte
    le plus loin. None si aucune ne la dit."""
    found = [max(since) for s in sources if (since := [parse_utc(m[1]) for p in parts.of(report, s) if (m := _KEPT_SINCE.search(p.get("reason") or ""))])]
    return min(found, default=None)


def holes(known: list[parts.Interval]) -> list[parts.Interval]:
    return [(a, b) for (_, a), (b, _) in zip(known, known[1:])]


def beyond_window(case: Case, window: parts.Interval | None) -> dict[str, list[tuple]]:
    """{rubrique: manques} de ce que la fenêtre demande et qu'aucune lecture montrée n'a reçu : ("before" ou "after", heure), ("hole", début, fin), ou
    ("nothing", heure depuis laquelle Microsoft garde ces données). Rien pour une source jamais lue."""
    report, out = case.read_collection(), {}
    for section, (_, sources) in _BEFORE_THE_END.items() if window else ():
        spans, known = received([p for s in sources for p in parts.of(report, s)])
        if not spans:
            continue
        if not known and (since := kept_since(report, sources)):  # quelle que soit la fenêtre
            out[section] = [("nothing", since)]
            continue
        start = known[0][0] if known else min(a for a, _ in spans)  # Microsoft n'avait plus rien de la période demandée
        found = [("before", start)] if window[0] < start else []
        found += [("hole", a, b) for a, b in holes(known) if window[0] < b and window[1] > a]
        found += [("after", known[-1][1])] if known and window[1] > known[-1][1] else []
        if found:
            out[section] = found
    return out


def uncollected_lines(case: Case, cfg: Config) -> dict[str, list[str]]:
    """{rubrique: phrases} de beyond_window pour une copie : un tableau vide passerait pour une preuve. Rien de ce qu'une phrase de
    prolongation dit déjà."""
    behind, out = behind_lines(case, PAGES["entry"]), {}
    said = {"before": "Collecté depuis le {} seulement : rien n'est connu avant.", "after": "Collecté jusqu'au {} seulement : rien n'est connu après.",
            "hole": "Rien n'a pu être lu du {} au {}.", "nothing": NOTHING_LEFT}
    for section, found in beyond_window(case, entry.frame(case, cfg).window).items():
        if texts := [said[kind].format(*map(_said, at)) for kind, *at in found if kind not in ("before", "after") or _BEFORE_THE_END[section][0] not in behind]:
            out[section] = texts
    return out


# --- Jusqu'où remonte « Sécurité du compte » ---------------------------------------------------
PASSWORDS_SEARCHED = "Avant cette date, seuls les changements de mot de passe faits par le compte lui-même ont été cherchés."
# Recherche du tenant.
DEEDS_SEARCHED = "Avant cette date, seuls les mots de passe, les sessions révoquées, l'état du compte, les appareils et les réglages d'audit ont été cherchés."
# Recherche faite avant que l'outil demande les appareils.
DEEDS_WITHOUT_DEVICES = "Avant cette date, seuls les mots de passe, les sessions révoquées, l'état du compte et les réglages d'audit ont été cherchés."
DEEDS_SEARCHABLE = ("« Effacement des traces », dans 1 Collecte, peut retrouver les mots de passe changés, les sessions révoquées, le compte désactivé et les "
                    "appareils enregistrés.")
NO_CUT = "Effacement des traces : aucune coupure de l'audit trouvée {}."
PREMIUM_ONLY = "Avant le {}, seules restent les commandes faites par un compte sous Audit Premium."
STILL_OFF = "L'audit unifié était coupé le {} : une coupure peut n'être visible qu'une fois l'audit rétabli."
# Écrits par collect._retention_status, dans la seule raison.
_KEPT_DAYS, _KEPT_SINCE = re.compile(r"Rétention de (\d+) jours"), re.compile(r"données disponibles depuis (\S+?Z)")


def security_lines(case: Case) -> list[str]:
    """Ce que la section ne peut pas montrer : sans ces phrases, une section vide passerait pour une preuve. Elles suivent les lectures
    affichées, même quand la dernière a échoué ; ce que la tête de la copie dit déjà n'est pas répété : une prolongation, ou une ligne
    que l'analyste n'a pas demandée. À l'écran, seulement tampering_lines."""
    return [*_entra_audit_lines(case), *tampering_lines(case)]


def no_cut(case: Case) -> str | None:
    """« Aucune coupure de l'audit trouvée du … au … », ou None : ce n'est pas un manque, la page « Journaux actifs » le dit."""
    said = next((line for line in tampering_lines(case) if is_no_cut(line)), None)
    return said and said.split(" : ", 1)[1].replace("aucune", "Aucune", 1)


def is_no_cut(line: str) -> bool:
    return line.startswith(NO_CUT.split("{}")[0])


def tampering_lines(case: Case) -> list[str]:
    """Ce que vaut l'absence d'une coupure de l'audit : affirmée seulement là où Microsoft garde les commandes de tous, et où la recherche du
    tenant est finie et entière."""
    from . import journals  # journals lit, par account, des modules que lit celui-ci

    report, period, out = case.read_collection() or {}, case.collected_period(), []
    entry = next((e for e in report.get("sources") or [] if e["source_id"] == TENANT_SOURCE), None)
    if entry and period and not entry.get("last_read") and (found := parts.of(report, TENANT_SOURCE)):
        spans, commands = journals.searched(report), journals.audit_commands(case)
        if spans and not commands and all(p["status"] != "incomplete" for p in found):
            out.append(NO_CUT.format(" et ".join(f"du {day(to_iso(a))} au {day(to_iso(b))}" for a, b in spans)))
        kept = min((p["from_utc"] for p in found if (p.get("asked_from_utc") or p["from_utc"]) < p["from_utc"]), default=None)
        if kept and period["from_utc"] < kept:
            out.append(PREMIUM_ONLY.format(day(kept)))
    unified = journals.settings(case)["unified"]
    return [*out, STILL_OFF.format(day(unified.read_utc))] if unified.value is False else out


def _entra_audit_lines(case: Case) -> list[str]:
    from .tables import status_label  # synthesis, que tables importe, dépend de ce module

    report, period = case.read_collection() or {}, case.collected_period()
    found, name = parts.of(report, "entra_audit"), LABELS["entra_audit"]
    if not found or period is None:
        failed = next((e for e in report.get("sources") or [] if e["source_id"] == "entra_audit"), None)
        if failed is None:
            return [f"{name} : pas encore collecté."] if report else []
        if failed["status"] == "not_requested":
            return []
        return [f"{name} : {status_label(failed['status'])}" + (f" — {failed['reason']}" if failed.get("reason") else "")]
    _, known = received(found)
    out = [f"{name} : rien n'a pu être lu du {_said(a)} au {_said(b)}." for a, b in holes(known)]
    if reach := _audit_reach(case):
        first = (f"rien n'est connu avant le {_said(reach.at)}" + (f", Microsoft ne garde ces événements que {reach.days} jours." if reach.days else ".") if known
                 else f"rien n'a été lu, Microsoft ne garde ces événements que depuis le {_said(reach.at)}.")
        out.insert(0, f"{name} : {first} {reach.searched}")
    return out


class Reach(NamedTuple):
    """Heure depuis laquelle l'audit Entra est lu, nombre de jours que Microsoft garde s'il l'a dit, et ce qu'une autre recherche a couvert avant."""
    at: datetime
    days: str | None
    searched: str


def _audit_reach(case: Case) -> Reach | None:
    """None quand toute la période est lue, ou quand une autre phrase dit ce qui manque : une prolongation, ou une ligne pas redemandée."""
    report, period = case.read_collection() or {}, case.collected_period()
    found = parts.of(report, "entra_audit")
    if not found or period is None:
        return None
    start, end = parse_utc(period["from_utc"]), parse_utc(period["to_utc"])
    _, known = received(found)
    days = None
    if known and known[0][0] > start and not behind_lines(case, ("entra_audit",)) and not lagging(case, ("entra_audit",)):
        at = known[0][0]
        days = next((m[1] for p in found if p.get("from_utc") and parse_utc(p["from_utc"]) == at and (m := _KEPT_DAYS.search(p.get("reason") or ""))), None)
    elif not known and (since := [parse_utc(m[1]) for p in found if (m := _KEPT_SINCE.search(p.get("reason") or ""))]):
        at = max(since)
    else:
        return None
    wanted = set(sources_mod.security_operations())

    def whole(sid: str, more: Collection[str] = ()) -> bool:
        searched = [i for p in parts.of(report, sid) if wanted | set(more) <= set(p.get("operations") or ()) and (i := parts.asked(p))]
        return not parts.outside((start, min(at, end)), searched)
    return Reach(at, days, DEEDS_SEARCHED if whole(TENANT_SOURCE, tenant_search.device_operations()) else DEEDS_WITHOUT_DEVICES if whole(TENANT_SOURCE)
                 else PASSWORDS_SEARCHED if whole(PERSISTENCE_SOURCE) else DEEDS_SEARCHABLE)


def entra_audit_reach(case: Case, oldest: datetime | None = None) -> list[Dated | str]:
    """Les mêmes faits pour « Que récupérer ? ». oldest : le plus ancien événement que le
    dossier a de ce journal ; « depuis le » ne se dit pas après lui."""
    _, known = received(parts.of(case.read_collection(), "entra_audit"))
    out: list[Dated | str] = []
    if reach := _audit_reach(case):
        before = reach.searched.removesuffix(".")
        before = f"avant{before.removeprefix('Avant cette date')}" if before.startswith("Avant cette date") else before
        out.append(dated("lu depuis le " if known else "rien n'a été lu, Microsoft ne garde ces événements que depuis le ", when(to_iso(min(reach.at, oldest or reach.at))),
                         f", Microsoft ne garde que {reach.days} jours" if reach.days else " seulement" if known else "", f" ; {before}"))
    return out + [dated("rien n'a pu être lu du ", when(to_iso(a)), " au ", when(to_iso(b))) for a, b in holes(known)]


def table_copy_lines(case: Case, cfg: Config, table: str) -> list[str]:
    """En-tête de la copie pour LLM d'un tableau : ce que sa page dit de la période."""
    return security_lines(case) if table == "account_securite" else entry_copy_lines(case, cfg, table)


def entry_copy_lines(case: Case, cfg: Config, table: str) -> list[str]:
    """En-tête de la copie pour LLM d'un tableau de 4 Point d'entrée ou de 5 Timeline : la fenêtre posée à la main, puis ce qui n'a
    jamais été collecté. Les fuites ne dépendent pas de la fenêtre."""
    section = table.removeprefix("entry_") if table.startswith("entry_") else None
    if table != "timeline" and section in (None, "leaks"):
        return []
    posed = entry.posed_line(case)
    return [*([" : ".join(posed)] if posed else []), *uncollected_lines(case, cfg).get(section, [])]


def _when(at: str, *others: str) -> str:
    """Le jour, avec l'heure quand les deux dates de la phrase tombent le même jour."""
    hour = f" à {parse_utc(at):%H:%M} UTC" if any(day(o) == day(at) for o in others) else ""
    return f"{day(at)}{hour}"


def _runs(case: Case) -> tuple[list[dict], bool]:
    """(dernière collecte et ses reprises, vrai si elle est arrêtée et que l'outil a gardé les lectures d'avant)."""
    stopped = case.collection_unfinished() and not case.is_locked() and not case.stopped_by_an_old_version()
    return collection_chain(case.read_collection()), stopped


def read_utc(entry: dict | None) -> str | None:
    try:
        return run_iso(entry["run"])
    except (KeyError, TypeError, ValueError):  # rapport sans lancement
        return None


def shown_utc(case: Case, now: datetime | None = None) -> dict[str, str]:
    """Date de la lecture affichée de chaque source, quand ce n'est pas celle de la dernière tentative."""
    gone = SIGNINS_PAIR if lines.lapsed_signins(case, now or utcnow()) else ()
    chain, stopped = _runs(case)
    runs = {r["run"] for r in chain}
    asked = _unread(case, True) if stopped else set()
    out = {}
    for entry in (case.read_collection() or {}).get("sources") or []:
        read = entry.get("last_read") or (entry if stopped and entry.get("run") not in runs and entry["source_id"] in asked
                                          and finished_entry(entry) else None)
        if read and entry["source_id"] not in (WITHOUT_DATE, *gone) and (at := read_utc(read)):
            out[entry["source_id"]] = at
    return out


# Sources que les pages lisent dans la base, avec leurs répertoires de raw/ : reçues, elles n'y sont qu'à sa mise à jour suivante.
IN_THE_BASE = {"signins": SIGNINS_PAIR, "entra_audit": ("entra_audit",)}
# 4 Compte, elle, lit l'audit Entra dans raw/ (account._entra_history) : elle le montre dès qu'il est reçu.
READ_FROM_RAW = {("account", "entra_audit")}


def unread_lines(case: Case, page: str) -> list[str]:
    """Bandeau d'une page pendant une collecte : les sources demandées qu'elle ne montre pas encore."""
    report = case.read_collection() or {}
    runs = collection_runs(report)
    current = runs[-1] if runs and not runs[-1].get("finished_utc") else None
    if current is None:  # la collecte n'a encore rien écrit, ou vient de finir
        return []
    run, asked = current["run"], set(current.get("requested") or [])
    entries = {e["source_id"]: e for e in report.get("sources") or []}
    received = db.received_pages(case) or frozenset()
    missing = db.needed_pages(case) - received
    never, again = [], []
    for sid in PAGES[page]:
        parts = [s for s in (SIGNINS_PAIR if sid == "signins" else (sid,)) if s in asked]
        if not parts:
            continue
        read = all((entries.get(s) or {}).get("run") == run for s in parts)
        folders = () if (page, sid) in READ_FROM_RAW else tuple(f"raw/{s}/" for s in IN_THE_BASE.get(sid, ()))
        waits = [rel for rel in missing if rel.startswith(folders)] if folders else []
        if read and not (waits and all(entries[s]["status"] in (*FINISHED, "not_requested") for s in parts)):
            continue
        if folders:  # ce que la page montre est ce que la base a reçu, quoi que dise le rapport depuis
            shown = [rel.split("/")[2] for rel in received if rel.startswith(folders)]
            at = run_iso(max(shown, key=run_order)) if shown else None
        else:
            at = read_utc(finished_entry(entries.get(sid)))
        label = LABELS[sid]
        if at is None:
            never.append(f"{label[0].lower()}{label[1:]}")
        else:
            again.append(f"{label} : lecture du {_when(at, current['started_utc'])}, pas encore relu par la collecte en cours.")
    return [*([f"Collecte en cours, pas encore lu : {', '.join(never)}."] if never else []), *again]


def older_lines(case: Case, page: str, cfg: Config | None = None, now: datetime | None = None) -> list[str]:
    """Ce que la ligne de commande dit au-dessus d'une page : une ligne par source, puis ce qui n'a pas été demandé."""
    return [*source_lines(case, PAGES[page], now), *_lags(case, page, cfg), *(f"{text} {link}" for text, link in unasked_lines(case, PAGES[page]))]


def source_lines(case: Case, sids: Collection[str], now: datetime | None = None) -> list[str]:
    return list(source_texts(case, sids, now).values())


def source_texts(case: Case, sids: Collection[str], now: datetime | None = None) -> dict[str, str]:
    """{source: phrase} de celles qui ont été demandées et pas lues, ou dont la lecture affichée est plus ancienne que la dernière tentative."""
    gone = lines.lapsed_signins(case, now or utcnow())  # plus rien ne peut rattraper cet échec
    entries = {e["source_id"]: e for e in (case.read_collection() or {}).get("sources") or []}
    chain, stopped = _runs(case)
    runs = {r["run"] for r in chain}
    asked = _unread(case, True) if stopped else set()
    cut = chain[-1]["started_utc"] if stopped else None
    out, behind = {}, behind_lines(case, sids)
    for sid in sids:
        entry, label = entries.get(sid), LABELS[sid]
        if sid in behind:
            out[sid] = behind[sid]
            continue
        if entry is None and stopped and sid in asked:
            out[sid] = f"{label} : pas encore collecté : la collecte a été arrêtée le {day(cut)}."
            continue
        read = finished_entry(entry)
        if sid == "signins" and entry and not signins_finished(entries):
            read = None
        at = read_utc(read)
        if at is None:
            continue
        if stopped and sid in asked and entry.get("run") not in runs:
            out[sid] = f"{label} : lecture du {_when(at, cut)}, pas encore relu par la collecte arrêtée le {_when(cut, at)}."
        elif entry.get("last_read") and entry["status"] != "no_account" and not (gone and sid == "signins"):
            tried = read_utc(entry)
            out[sid] = f"{label} : lecture du {_when(at, tried)} ; celle du {_when(tried, at)} a échoué."
    return out
