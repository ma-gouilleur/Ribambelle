"""Étapes du parcours d'un dossier, lues par la colonne d'étapes et la barre du dossier.

Six étapes numérotées ; l'étape 4 porte six pages. Chaque étape a un état
calculé, de
la forme {"text", "level"}, level parmi todo, failed et idle ; idle veut dire
« rien en attente », jamais « terminé ». Chaque page de l'étape 4 a aussi le
sien ; l'étape prend le plus grave.

Les états sont gardés dans <dossier>/steps-state.json avec l'empreinte de ce
dont ils dépendent (fichiers du dossier, règles du compte, réglages, code) et
une date d'expiration (le point d'entrée change avec la date du jour). Ils ne
sont resservis que si l'empreinte du moment est égale et l'expiration pas
atteinte ; un dossier à tâche en cours ou verrouillé ne passe jamais par cette
mémoire. Le fichier est dérivé : supprimé, il se recalcule.

Les verdicts de la barre comptent ce que montrent les vues : les sessions
malveillantes de la vue Sessions, les éléments jugés de account_verdicts.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection
from datetime import datetime, timedelta
from pathlib import Path

from . import account, activity, applications, asks, db, entry, exfiltration, identity, integrity, leaks, lines, periods, summary
from . import sources as sources_mod
from .case import ABSENT, BLOCKED, DB_FILE, TASK_LABELS, Case, Lock, ToolFileError, _write_json_atomic
from .collect import DATA_STATUSES
from .config import Config
from .timeutil import parse_utc, to_iso, utcnow
from .raw_records import noting_unreadable

# Sources comptées « en échec » par 1 Collecte. unavailable_license n'en est pas :
# réessayer ne change rien tant que la licence manque (elle est grise à l'écran).
FAILED_SOURCES = lines.REPAIRABLE
LEVEL_ORDER = ("idle", "todo", "failed")
NOTHING = "rien en attente"

STEPS = (
    (1, "collecte", "Collecte", ()),
    (2, "sessions", "Sessions", ()),
    (3, "extraction", "Extraction", ()),
    (4, "analyse", "Analyse", (("activite", "Activité"), ("compte", "Compte"), ("applications", "Applications"), ("exfiltration", "Exfiltration"),
                               ("entree", "Point d'entrée"), ("audit", "Audit Entra"))),
    (5, "timeline", "Timeline", ()),
    (6, "rapport", "Rapport", ()),
)


def _count(n: int, one: str, many: str) -> str:
    """Pluriel à la française : 0 et 1 au singulier."""
    return f"{n} {many if n > 1 else one}"


def _state(text: str, level: str) -> dict:
    return {"text": text, "level": level}


def _worst(levels) -> str:
    return max(levels, key=LEVEL_ORDER.index)


def _in_progress(text: str, task: str, running: Collection[str], other: Lock | None) -> str:
    """Tâche en cours ; d'un autre programme, où et depuis quand."""
    return text if task in running or other is None else f"{text}, {other.where}"


def collect_state(case: Case, running: Collection[str], now: datetime, lost: Collection[str] = ()) -> dict:
    """État de l'étape 1. now : une relecture en échec que rien ne peut plus rattraper n'en est plus une. lost : motifs des fichiers sources illisibles sans accord, regardés seulement dans un dossier
    ouvert, jamais à l'accueil."""
    other = case.elsewhere()
    for task in ("collect", "files"):
        if task in integrity.now_running(case, running):
            return _state(_in_progress(f"{TASK_LABELS[task]} en cours", task, running, other), "idle")
    # Une base tenue par la tâche d'une autre fenêtre n'est pas abîmée.
    tool = [p["reason"] for p in case.tool_problems() if not (other and (p["file"], p["reason"]) == (DB_FILE, BLOCKED))]
    sources = (case.read_collection() or {}).get("sources") or []
    stopped = case.collection_unfinished()
    if not sources and not tool and not stopped:
        return _state("aucune collecte : la lancer", "todo")
    texts = []
    failed = len(lines.failed_sources(case, now, FAILED_SOURCES))
    if stopped:  # avant les échecs, que la reprise redemande aussi
        texts.append("collecte arrêtée : reprendre")
    elif failed:
        texts.append(f"{_count(failed, 'source', 'sources')} en échec : relancer")
    if reasons := [*tool, *lost]:
        what = ("fichier absent", "fichiers absents") if set(reasons) == {ABSENT} else ("fichier illisible", "fichiers illisibles")
        texts.append(f"{_count(len(reasons), *what)} : voir 1 Collecte")
    if integrity.stale(case, running):
        texts.append("base pas à jour : voir 1 Collecte")
    return _state(" ; ".join(texts), "failed") if texts else _state(NOTHING, "idle")


def sessions_state(case: Case, running: Collection[str] = ()) -> dict:
    """État de l'étape 2 ; une géolocalisation, « Réanalyser » compris, s'y dit d'où qu'elle soit lancée
   ."""
    if "geo" in integrity.now_running(case, running):
        return _state(_in_progress(f"{TASK_LABELS['geo']} en cours", "geo", running, case.elsewhere()), "idle")
    rows = db.sessions(case) if case.db_path.exists() else []
    n = len(rows)
    if not n:
        return _state("aucune session", "idle")
    m = sum(1 for r in rows if r.get("malicious") is True)
    if not m:
        return _state(f"aucune session cochée sur {n}", "todo")
    f = sum(1 for r in rows if r.get("flags") and r.get("malicious") is not True)
    text = f"{_count(m, 'malveillante', 'malveillantes')} sur {n}"
    if f:
        text += f" ; {f} avec règle levée non {'cochées' if f > 1 else 'cochée'}"
    return _state(text, "idle")


def _overlaps(a, b, c, d) -> bool:
    return a < d and c < b


def _failed_intervals(report: dict | None) -> list[tuple[datetime, datetime]]:
    """Intervalles déjà tentés et en échec d'un rapport d'extraction (activity.json, entry.json), sans les recherches par session."""
    return [(parse_utc(i["from_utc"]), parse_utc(i["to_utc"]))
            for e in (report or {}).get("extractions") or []
            for i in e.get("intervals") or [] if i.get("status") not in DATA_STATUSES and not i.get("session")]


def failed_sessions(case: Case) -> list[str]:
    """Sessions cochées dont la recherche a échoué et reste à faire ; une session jamais cherchée n'en est pas."""
    failed = {i["session"].lower() for e in (case.read_activity() or {}).get("extractions") or []
              for i in e.get("intervals") or [] if i.get("session") and i.get("status") not in DATA_STATUSES}
    return list(dict.fromkeys(s for s, *_ in activity.session_plan(case)["todo"] if s.lower() in failed)) if failed else []


def _extraction(case: Case, cfg: Config, running: Collection[str]) -> tuple[dict, dict]:
    """(état de 3 Extraction, {"intervals": k, "paths": p}) en un seul passage sur la base."""
    here, other = running, case.elsewhere()
    running = integrity.now_running(case, running)
    has_db = case.db_path.exists()
    plan = activity.plan(case, cfg) if has_db else {"ranges": [], "intervals": []}
    todo = plan["intervals"]
    k = len(todo)
    paths = exfiltration.shared_search_state(case)["paths"] if has_db else []
    extractions = (case.read_shared() or {}).get("extractions") or []
    covered = {x for e in extractions if e.get("status") in DATA_STATUSES for x in e.get("paths") or []}
    p = sum(1 for x in paths if x not in covered)
    # Rapport illisible : ce qui reste à faire ne peut pas être connu, et n'est pas « pas encore extrait ».
    a_lost, s_lost = case.report_lost("activity.json"), case.report_lost("shared.json")
    k, p = 0 if a_lost else k, 0 if s_lost else p

    # Activité : texte ou None, level.
    no_range = False
    if "activity" in running:
        a_text, a_level = _in_progress("extraction de l'activité en cours", "activity", here, other), "idle"
    elif a_lost:
        a_text, a_level = a_lost, "failed"
    elif not plan["ranges"]:
        a_text, a_level, no_range = "aucune session malveillante", "idle", True
    elif not k:
        a_text, a_level = None, "idle"
    else:
        tried_failed = _failed_intervals(case.read_activity())
        n = _count(k, "intervalle", "intervalles")
        if any(_overlaps(a, b, c, d) for a, b in todo for c, d in tried_failed):
            a_text, a_level = f"{n} en échec : relancer", "failed"
        else:
            a_text, a_level = f"{n} pas encore {'extraits' if k > 1 else 'extrait'}", "todo"
    if has_db and not a_lost and "activity" not in running and (failed := failed_sessions(case)):
        said = f"{_count(len(failed), 'session', 'sessions')} en échec : relancer"
        a_text, a_level = f"{a_text} ; {said}" if a_text else said, "failed"

    # Recherches par application : une application jamais cherchée n'est pas un travail en attente.
    if "applications" in running:
        said = _in_progress("recherche par application en cours", "applications", here, other)
        a_text = f"{a_text} ; {said}" if a_text and not no_range else said
    elif said := case.report_lost("applications.json"):
        a_text, a_level = f"{a_text} ; {said}" if a_text else said, "failed"
    elif failed := applications.failed_apps(case):
        said = f"{_count(len(failed), 'application', 'applications')} en échec : relancer"
        a_text, a_level = f"{a_text} ; {said}" if a_text else said, "failed"

    # Fichiers partagés.
    if "shared" in running:
        s_text, s_level = _in_progress("recherche des fichiers partagés en cours", "shared", here, other), "idle"
    elif s_lost:
        s_text, s_level = s_lost, "failed"
    elif not p:
        s_text, s_level = None, "idle"
    elif extractions and extractions[-1].get("status") not in DATA_STATUSES:
        s_text, s_level = "recherche des fichiers partagés en échec : relancer", "failed"
    else:
        s_text = f"{_count(p, 'chemin partagé', 'chemins partagés')} pas encore {'cherchés' if p > 1 else 'cherché'}"
        s_level = "todo"

    level = _worst((a_level, s_level))
    texts = [t for t in (a_text, s_text) if t]
    text = " ; ".join(texts) if texts else ("aucune session malveillante" if no_range else NOTHING)
    return _state(text, level), {"intervals": k, "paths": p}


def extraction_state(case: Case, cfg: Config, running: Collection[str]) -> dict:
    return _extraction(case, cfg, running)[0]


# --- Étape 4 : une page, un état ---------------------------------------------------

def account_state(case: Case, cfg: Config, sections: dict | None = None) -> dict:
    """Éléments distincts pré-marqués (au moins un flag) sans verdict, toutes sections. sections : account.view, quand l'appelant l'a déjà."""
    if not case.db_path.exists():
        return _state(NOTHING, "idle")
    keys = {r["item_key"] for s in (account.view(case, cfg) if sections is None else sections).values() for r in s["rows"]
            if r.get("flags") and r.get("malicious") is None}
    if not keys:
        return _state(NOTHING, "idle")
    n = len(keys)
    return _state(f"{_count(n, 'élément pré-marqué', 'éléments pré-marqués')} à juger", "todo")


def exfiltration_rows_to_judge(view: dict) -> int:
    """Lignes mises en évidence sans verdict : sections et accès trouvés par la recherche des fichiers partagés."""
    rows = [r for s in view.values() for r in s.get("rows") or []]
    rows += [r for s in view.values() for r in s.get("shared_rows") or []]
    return sum(1 for r in rows if r.get("highlight") and r.get("malicious") is None)


def exfiltration_state(case: Case, cfg: Config, view: dict | None = None) -> dict:
    if not case.db_path.exists():
        return _state(NOTHING, "idle")
    n = exfiltration_rows_to_judge(exfiltration.view(case, cfg) if view is None else view)
    if not n:
        return _state(NOTHING, "idle")
    return _state(f"{_count(n, 'ligne mise en évidence', 'lignes mises en évidence')} à juger", "todo")


def applications_state(case: Case) -> dict:
    """Applications cherchées et pas encore jugées."""
    n = applications.to_judge(case) if case.db_path.exists() else 0
    return _state(f"{_count(n, 'application', 'applications')} à juger", "todo") if n else _state(NOTHING, "idle")


def _entry_expiry(case: Case, p: dict, now: datetime) -> datetime | None:
    """Premier instant à venir où trace_floor atteint une borne de la fenêtre ou une borne d'un intervalle
    déjà tracé par destinataire : le seul moment où l'état peut changer sans qu'un fichier change."""
    days = timedelta(days=sources_mod.source("message_trace")["history_days"])
    marks = [*p["window"]]
    for c in (case.read_entry() or {}).get("recipient_traced") or []:
        marks += [parse_utc(c["from_utc"]), parse_utc(c["to_utc"])]
    future = [m + days for m in marks if m + days > now]
    return min(future) if future else None


def entry_state(case: Case, cfg: Config, running: Collection[str], now: datetime,
                found: dict[str, dict] | None = None) -> tuple[dict, datetime | None, bool]:
    """(état de 4 Point d'entrée, expiration ou None, reste-t-il quelque chose à extraire pour une session malveillante). found : contrôle des
    fichiers sources, dans un dossier ouvert."""
    if "entry" in integrity.now_running(case, running):
        return _state(_in_progress("extraction du point d'entrée en cours", "entry", running, case.elsewhere()), "idle"), None, False
    if not case.db_path.exists():
        return _state("aucune session malveillante", "idle"), None, False
    p = entry.pending(case, cfg, now)
    if p["window"] is None:
        return _state("aucune session malveillante", "idle"), None, False
    expiry = _entry_expiry(case, p, now)
    if lost := case.report_lost("entry.json"):
        return _state(lost, "failed"), expiry, False
    if not entry.has_work(p):
        if found and (lost := entry.unread_files(case, found)):
            return _state(f"fichier illisible, on ne sait pas s'il reste du travail : {', '.join(lost)}", "failed"), expiry, False
        return _state(NOTHING, "idle"), expiry, False
    left = p["anchor"] is not None
    report = case.read_entry() or {}
    tried_failed = _failed_intervals(report)
    extractions = report.get("extractions") or []
    last_trace = (extractions[-1].get("trace") or {}) if extractions else {}
    to_trace = p["traceable"] and bool(p["ids"] or p["recipient_intervals"])
    if (any(_overlaps(a, b, c, d) for a, b in p["intervals"] for c, d in tried_failed)
            or (last_trace.get("status") == "error" and to_trace)):
        return _state("point d'entrée en échec : relancer", "failed"), expiry, left
    return _state("point d'entrée pas encore extrait", "todo"), expiry, left


def analyse_state(pages: dict[str, dict]) -> dict:
    """Le level le plus grave des pages ; les textes des pages todo ou failed, joints par « ; »."""
    level = _worst(s["level"] for s in pages.values())
    texts = [s["text"] for s in pages.values() if s["text"] and (s["level"] in ("todo", "failed") or " en cours" in s["text"])]
    return _state(" ; ".join(texts) if texts else NOTHING, level)


# --- Calcul -----------------------------------------------------------------------------

def _lost_base(case: Case, running: Collection[str], now: datetime) -> dict:
    """Base illisible : rien de ce que montrent ces étapes ne peut être compté."""
    other = case.elsewhere()
    lost = (_state(f"{TASK_LABELS.get(other.task, 'tâche')} en cours, {other.where}", "idle") if other
            else _state("base illisible : voir 1 Collecte", "failed"))
    pages = {k: lost for k, _ in next(s[3] for s in STEPS if s[0] == 4)}
    return {"steps": [{"n": n, "state": collect_state(case, running, now) if n == 1 else _state(NOTHING, "idle") if n == 6 else lost,
                       **({"pending": {"intervals": 0, "paths": 0, "entry": False}} if n == 3 else {}),
                       **({"pages": pages} if n == 4 else {})} for n, _, _, _ in STEPS], "expires_utc": None, "lost_base": True}


def compute(case: Case, cfg: Config, running: Collection[str], now: datetime, found: dict[str, dict] | None = None) -> dict:
    """{"steps": [{"n", "state", "pending"? (3), "pages"? (4)}], "expires_utc": texte ou None} ; lost_base : base illisible."""
    if case.tool_problem(DB_FILE):
        return _lost_base(case, running, now)
    try:
        return _compute(case, cfg, running, now, found)
    except ToolFileError as exc:  # prise par un autre programme pendant le calcul
        if exc.rel != DB_FILE:
            raise
        return _lost_base(case, running, now)


def _failed_requests(case: Case, cfg: Config, running: Collection[str], now: datetime) -> int:
    """Lignes de « Demander des données » en échec, sans Have I Been Pwned, dont les réponses ne sont pas dans l'empreinte."""
    mine = integrity.now_running(case, running)
    rows = lines.view(case, now, "collect" in mine)["lines"]
    return asks.failed(r for r in asks.view(case, cfg, now, mine, periods.block(periods.Periods(case, cfg, now, mine), rows), {}) if r["line"] != asks.HIBP)


def _compute(case: Case, cfg: Config, running: Collection[str], now: datetime, found: dict[str, dict] | None) -> dict:
    extraction, pending = _extraction(case, cfg, running)
    entree, expiry, left = entry_state(case, cfg, running, now, found)
    pending["entry"] = left  # la case de 3 Extraction
    sections, sorties = (account.view(case, cfg), exfiltration.view(case, cfg)) if case.db_path.exists() else ({}, {})
    pages = {"activite": _state(NOTHING, "idle"), "compte": account_state(case, cfg, sections), "applications": applications_state(case),
             "exfiltration": exfiltration_state(case, cfg, sorties), "entree": entree, "audit": _state(NOTHING, "idle")}
    states = {1: collect_state(case, running, now), 2: sessions_state(case, running), 3: extraction, 4: analyse_state(pages),
              5: _state(NOTHING, "idle"), 6: _state(NOTHING, "idle")}
    out = []
    for n, _, _, _ in STEPS:
        step = {"n": n, "state": states[n]}
        if n == 3:
            step["pending"] = pending
        if n == 4:
            step["pages"] = pages
        out.append(step)
    waiting = summary.waiting(case, cfg, sections, sorties) if sections else []
    # L'échec d'une relecture des connexions cesse d'en être un quand Entra n'a plus leur période.
    ends = [t for t in (expiry, lines.lapses_utc(case)) if t and t > now]
    return {"steps": out, "expires_utc": to_iso(min(ends)) if ends else None, "judge": summary.per_page(waiting), "waiting": len(waiting),
            "failed": _failed_requests(case, cfg, running, now)}


# --- Mémoire des états par empreinte ------------------------------------------------------

STATE_FILE = "steps-state.json"
FORMAT = 2  # 2 : « judge », ce qui reste à juger sur chaque page
# Fichiers du dossier lus par le calcul, chemins relatifs à sa racine.
CASE_FILES = ("case.json", "case.duckdb", "case.duckdb.wal", "collection.json", "activity.json", "shared.json",
              "entry.json", "applications.json", "raw/manifest.json", "pseudonyms.json", integrity.FILE)
_code: str | None = None


def _code_fingerprint() -> str:
    """Contenu des modules du paquet et de sources.yaml (lu une fois par processus) : une mise à jour de
    l'outil, qui peut changer une règle d'état, invalide la mémoire. Calculé une fois par processus."""
    global _code
    if _code is None:
        pkg = Path(__file__).parent
        h = hashlib.sha256()
        for path in sorted([*pkg.glob("*.py"), sources_mod.SOURCES_FILE]):
            h.update(path.name.encode())
            h.update(path.read_bytes())
        _code = h.hexdigest()
    return _code


def _stat(path: Path) -> list[int] | None:
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    return [st.st_mtime_ns, st.st_size]


def fingerprint(case: Case, cfg: Config) -> dict:
    files = {rel: _stat(case.root / rel) for rel in CASE_FILES}
    rules = {p.name: _stat(p) for p in sorted(Path(account.RULES_DIR).glob("*.yaml"))}
    # Un fichier perdu ne se voit pas à sa seule absence : sa copie de secours peut avoir disparu ou paru depuis.
    return {"files": files, "account_rules": rules, "problems": case.tool_problems(),
            "settings": {"activity_margin_before_minutes": cfg.activity_margin_before_minutes,
                         "activity_margin_after_minutes": cfg.activity_margin_after_minutes,
                         "entry_window_hours": cfg.entry_window_hours},
            "code": _code_fingerprint()}


def _read_memory(case: Case) -> dict | None:
    try:
        data = json.loads((case.root / STATE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("format") != FORMAT or not isinstance(data.get("result"), dict):
        return None
    return data


def states(case: Case, cfg: Config, running: Collection[str] = (), now: datetime | None = None) -> dict:
    """Résultat de compute, servi par la mémoire quand l'empreinte est égale et l'expiration pas atteinte."""
    now = now or utcnow()
    if running or case.is_locked():  # jamais par la mémoire, ni en lecture ni en écriture
        return compute(case, cfg, running, now)
    # Empreinte prise avant le calcul : un fichier changé pendant le calcul fera recalculer la fois suivante.
    fp = json.loads(json.dumps(fingerprint(case, cfg)))
    mem = _read_memory(case)
    if mem is not None and mem.get("fingerprint") == fp:
        expires = mem["result"].get("expires_utc")
        try:
            fresh = expires is None or now < parse_utc(expires)
        except (TypeError, ValueError):
            fresh = False
        if fresh:
            return mem["result"]
    with noting_unreadable() as unreadable:
        result = compute(case, cfg, (), now)
    if unreadable:  # calculé sans un fichier de raw/ : recalculé quand il revient
        return result
    # Un fichier de l'outil pris par un autre programme, même pendant le calcul seulement : cet état est passager.
    if result.get("lost_base") or case.tool_problems() != fp["problems"] or any(p["reason"] == BLOCKED for p in fp["problems"]):
        return result
    try:
        _write_json_atomic(case.root / STATE_FILE, {"format": FORMAT, "fingerprint": fp, "result": result}, wait=0.0)
    except OSError:  # fichier tenu par une autre lecture (Windows) : la mémoire attendra le prochain appel
        pass
    return result


# --- Sorties ---------------------------------------------------------------------------------

def step_states(case: Case, cfg: Config, running: Collection[str] = (), now: datetime | None = None) -> list[dict]:
    """[{"n", "state"}] dans l'ordre des étapes (GET /api/cases : sans les états des pages). running : tâches
    en cours du dossier, parmi collect, activity, shared et entry."""
    return [{"n": s["n"], "state": s["state"]} for s in states(case, cfg, running, now)["steps"]]


def verdict_counts(case: Case) -> dict | None:
    """None pour un dossier sans base (jamais collecté)."""
    if not case.db_path.exists() or case.tool_problem(DB_FILE):
        return None
    sessions = sum(1 for r in db.sessions(case) if r["malicious"] is True)
    items = account.judged(case)
    return {"sessions_malicious": sessions,
            "items_malicious": sum(1 for v in items if v is True),
            "items_legitimate": sum(1 for v in items if v is False)}


def _counts(case: Case, result: dict) -> dict:
    """judge : à juger, page par page ; waiting : éléments distincts ; failed : demandes en échec ; read : quelque chose a déjà été lu."""
    return {"judge": result.get("judge") or {}, "waiting": result.get("waiting") or 0, "failed": (result.get("failed") or 0) + (leaks.view(case)["http_status"] not in (None, 200, 404)),
            "read": lines.ever_read(case)}


def overview(case: Case, cfg: Config, running: Collection[str] = (), now: datetime | None = None) -> dict:
    """{"steps", "counts"} d'un dossier de la liste, en un seul calcul."""
    found = states(case, cfg, running, now)
    return {"steps": [{"n": s["n"], "state": s["state"]} for s in found["steps"]], "counts": _counts(case, found)}


def _account(case: Case) -> str | None:
    """Compte enquêté, quand ce n'est pas l'adresse du dossier : il a été renommé, ou choisi par l'analyste."""
    base = identity.of(case).base
    return base if base and base != case.info.upn.lower() else None


def case_steps(case: Case, cfg: Config, running: Collection[str] = (), now: datetime | None = None) -> dict:
    """Barre et colonne d'un dossier. Une base rendue pendant le calcul fait tout recalculer : sans cela, la réponse accuserait un
    autre programme d'une base que plus rien ne tient."""
    for _ in range(3):  # reprise à chaque fois par une tâche : la réponse le dira
        out, released = _case_steps(case, cfg, running, now)
        if not released:
            break
    return out


def _case_steps(case: Case, cfg: Config, running: Collection[str], now: datetime | None) -> tuple[dict, bool]:
    """(la réponse, vrai si la base, tenue pendant le calcul, a été rendue depuis)."""
    info, now = case.info, now or utcnow()
    found = integrity.check(case)  # dossier ouvert : présence, taille et date de chaque fichier source
    lost = integrity.unaccepted(case, found)
    # La mémoire des états ne sait rien des fichiers sources : sans elle dès que l'un ne se lit pas.
    unreadable = any(s["state"] != "modified" for s in found.values())
    result = compute(case, cfg, running, now, found) if unreadable else states(case, cfg, running, now)
    computed = {s["n"]: dict(s) for s in result["steps"]}
    computed[1]["state"] = collect_state(case, running, now, lost.values())
    files = integrity.summary(case, running)
    try:
        verdicts = verdict_counts(case)
    except ToolFileError:
        verdicts = None
    released = bool(result.get("lost_base") or verdicts is None and case.db_path.exists()) and not any(
        p["file"] == DB_FILE for p in files["tool"])
    if released:  # la réponse reste d'accord avec ses étapes
        files["tool"].append({"file": DB_FILE, "reason": BLOCKED})
    out = []
    for n, key, label, pages in STEPS:
        step = computed[n]
        page_states = step.get("pages") or {}
        out.append({"n": n, "key": key, "label": label,
                    "pages": [{"key": k, "label": lab, "state": page_states.get(k)} for k, lab in pages],
                    "state": step["state"],
                    # 3 Extraction : intervalles et chemins restants (action principale de la page).
                    **({"pending": step["pending"]} if "pending" in step else {})})
    return {
        "case": {"case_id": info.case_id, "tenant": info.tenant, "upn": info.upn, "account": _account(case),
                 "from_utc": info.from_utc, "to_utc": info.to_utc, "period": case.collected_period(),
                 "collection_unfinished": "collect" not in integrity.now_running(case, running) and case.period_unfinished(),
                 "verdicts": verdicts, "files": files},
        "steps": out,
        "counts": _counts(case, result),
    }, released
