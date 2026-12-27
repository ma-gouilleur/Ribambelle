"""État des fichiers d'un dossier d'enquête : contrôle, base pas à jour, accords, copies de secours, réparation
.

Rien ici n'envoie de requête. Deux contrôles des fichiers sources : le complet (1 Collecte) relit
tout et compare chaque empreinte à celle du manifeste ; le léger (reste du dossier) regarde la
présence, la taille et la date, et ne relit que ce qui a changé. L'accueil n'en fait aucun.

integrity.json : {"format", "db": {"built_utc", "stale"}, "accepted"}. stale est posé quand une tâche a
enregistré ses données, juste avant la mise à jour de la base, et retiré quand la base est écrite : un
arrêt brutal entre les deux le laisse posé. accepted : fichiers sources perdus sans lesquels l'analyste
a accepté de continuer.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Collection
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from . import db, geo_online, lookups, references
from .case import (ABSENT, BACKUP_DIR, BLOCKED, DB_FILE, MANIFEST_FILE, TOOL_FILES, VERDICTS_FILE, Case, CaseError, CaseLockedError, ToolFileError,
                   collection_runs, file_lock, load_tool_json, patiently, write_atomic, write_with_backup)
from .collect import DATA_STATUSES, refresh_activity_derived
from .config import Config
from .raw_records import UnreadableRawFile, unreadable_reason
from .timeutil import parse_utc, run_iso, run_ts, to_iso, utcnow

FILE = "integrity.json"
FORMAT = 1
MODIFIED = "modifié depuis la collecte"
REBUILDING = {"collect", "activity", "applications", "geo", "files"}  # tâches qui refont la base
SEE = "Voir 1 Collecte"
BACK = "fichier de nouveau lisible"
STALE_TEXT = "La base n'est pas à jour : des données déjà récupérées ne sont pas affichées."
RESUME = "La dernière collecte est arrêtée : la reprendre."
SIGNINS_UNREAD = "Les connexions n'ont pas encore été lues en entier : reprendre la collecte."
FROM_A_BACKUP = "aucune copie de secours lisible : le remettre en place depuis une sauvegarde"
VERDICTS_LOST = "les verdicts et les exclusions de 2 Sessions sont perdus : leur copie de secours manque ou ne se lit pas"


# --- integrity.json ------------------------------------------------------------------------------------------------------

def read(case: Case) -> dict:
    """État du dossier ; sa copie de secours s'il ne se lit pas, un état vide s'il n'a jamais été écrit."""
    for path in (case.root / FILE, case.backup_dir / FILE):
        try:
            data = load_tool_json(path, FILE)
        except ToolFileError:
            continue
        if data and isinstance(data.get("db"), dict) and isinstance(data.get("accepted"), list):
            return data
    return {"format": FORMAT, "db": {"built_utc": None, "stale": None}, "accepted": []}


@contextmanager
def _editing(case: Case):
    with file_lock(case.root / FILE):
        before = read(case)
        data = json.loads(json.dumps(before))
        yield data
        if data != before or not (case.root / FILE).exists():
            write_with_backup(case.root, FILE, json.dumps(data, ensure_ascii=False, indent=2))


def mark_stale(case: Case, task: str, now: datetime | None = None, file: str | None = None,
               reason: str | None = None) -> None:
    """Des données sont enregistrées, la base ne les a pas ; file et reason : le fichier qui l'a arrêtée."""
    with _editing(case) as data:
        since = (data["db"]["stale"] or {}).get("since_utc") or to_iso(now or utcnow())
        data["db"]["stale"] = {"task": task, "since_utc": since, "file": file, "reason": reason}


def mark_built(case: Case, now: datetime | None = None, unread: Collection[str] = ()) -> None:
    """Base écrite : elle est à jour, et l'accord d'un fichier qu'elle a relu s'efface. unread : pages qu'elle n'a pas pu
    lire ; revenues depuis, elles la rendent pas à jour (check)."""
    found = sources(case)
    lost = {*unread, *_broken(found), *_still_lost(case, found)}
    with _editing(case) as data:
        data["db"] = {"built_utc": to_iso(now or utcnow()), "stale": None}
        data["accepted"] = [a for a in data["accepted"] if a["path"] in lost]


def accepted(case: Case) -> dict[str, str]:
    """Fichiers sources sans lesquels l'analyste a accepté de continuer : chemin → date de l'accord."""
    return {a["path"]: a["accepted_utc"] for a in read(case)["accepted"]}


# --- Base pas à jour --------------------------------------------------------------------------------------------------------

def _report(case: Case, rel: str) -> dict:
    """Rapport de l'outil ; tenu ou abîmé, sa copie de secours, écrite juste après lui."""
    for path in (case.root / rel, case.backup_dir / rel):
        try:
            return load_tool_json(path, rel) or {}
        except ToolFileError:
            continue
    return {}


class _Kept(Case):
    """Le dossier tel que ses fichiers ou leurs copies de secours le disent : un rapport tenu ou abîmé se lit dans la sienne.
    Chaque fichier n'est lu qu'une fois."""

    def __init__(self, case: Case):
        self.root, self.info, self.strict = case.root, case.info, False
        self._reports: dict[str, dict] = {}

    def _read(self, rel: str) -> dict | None:
        if rel not in self._reports:
            self._reports[rel] = _report(self, rel)
        return self._reports[rel] or None


def _has_data(run: dict, report: dict) -> bool:
    """Ce lancement de la collecte a-t-il enregistré des données ? Les licences ou le compte, lus d'abord, ne vont pas dans
    la base : ils ne comptent que pour un rattrapage."""
    retry = run.get("mode") in ("failed_only", "select")
    return any(e.get("run") == run.get("run") and e.get("status") in DATA_STATUSES and (retry or e["source_id"] in db.SOURCE_TABLES)
               for e in report.get("sources") or [])


def _has_events(extraction: dict) -> bool:
    return any(i.get("status") in DATA_STATUSES for i in extraction.get("intervals") or [])


def saved_data(report: dict | None) -> bool:
    """Le dernier lancement d'une collecte, ou la dernière extraction d'activité, a-t-il enregistré des données ?"""
    report = report or {}
    if "extractions" in report:
        return any(_has_events(e) for e in report["extractions"][-1:])
    return any(_has_data(r, report) for r in collection_runs(report)[-1:])


def _unreported_activity(case: Case, known: set[str]) -> list[str]:
    """Début des extractions dont des pages comptent sans que activity.json ne les connaisse : il a été tenu entre les deux."""
    folder = case.raw_dir / "activity_ual"
    runs = {p.name for p in folder.iterdir() if p.is_dir()} - known if folder.is_dir() else set()
    if not runs:
        return []
    found = {f["path"].split("/")[2] for f in _report(case, MANIFEST_FILE).get("files") or []
             if f["path"].startswith("raw/activity_ual/") and not f.get("unfinished")}
    return sorted(run_iso(run) for run in runs & found)


def _tasks_with_data(case: Case):
    """(heure de début, tâche, finie) de chaque lancement qui a enregistré des données : collecte, reprise, rattrapage, ou
    extraction d'activité. Une collecte arrêtée par une version précédente de l'outil n'en est pas : ses connexions peuvent
    être incomplètes."""
    report = _report(case, "collection.json")
    old = case.stopped_by_an_old_version()
    for run in collection_runs(report):
        if (run.get("mode") == "failed_only" or "format" in run and not old) and _has_data(run, report):
            yield run["started_utc"], "collect", bool(run.get("finished_utc"))
    extractions = _report(case, "activity.json").get("extractions") or []
    for extraction in extractions:
        if _has_events(extraction):
            yield extraction["started_utc"], "activity", bool(extraction.get("finished_utc"))
    for extraction in _report(case, "applications.json").get("extractions") or []:
        if _has_events(extraction):
            yield extraction["started_utc"], "applications", bool(extraction.get("finished_utc"))
    for start in _unreported_activity(case, {e.get("run") for e in extractions}):
        yield start, "activity", False


def _late_tasks(case: Case, ending: bool = False) -> list[tuple[str, str]]:
    """Lancements dont la base n'a pas les données : ceux d'une page finie qu'elle n'a pas reçue. Une base écrite avant la liste de ses pages n'a que les dates : les lancements partis après elle, puisque leur
    propre mise à jour les suit. Rien n'est écrit pour le savoir : integrity.json peut être le fichier tenu
   . ending : fin d'une tâche arrêtée, qui a pu partir dans la seconde où la base
    a été écrite."""
    if (missing := missing_pages(case)) is not None:
        found = {(run_iso(rel.split("/")[2]), "activity" if rel.startswith("raw/activity_ual/") else "applications" if rel.startswith("raw/application_ual/") else "collect") for rel in missing}
        return sorted(found)
    tasks = list(_tasks_with_data(case))
    if not tasks:
        return []
    built = _built_utc(case)
    return [(at, task) for at, task, finished in tasks
            if (not finished if built is None else at > built or ending and not finished and at == built)]


def missing_pages(case: Case) -> set[str] | None:
    """Pages finies qui ont leur place dans la base et qu'elle n'a pas reçues ; None si elle ne le dit pas. Une collecte arrêtée
    par une version précédente de l'outil n'en a pas : la base garde les connexions d'avant."""
    received = db.received_pages(case)
    if received is None:
        return None
    kept = _Kept(case)
    missing = db.needed_pages(kept) - received
    return {rel for rel in missing if rel.startswith(("raw/activity_ual/", "raw/application_ual/"))} if missing and kept.stopped_by_an_old_version() else missing


def _built_utc(case: Case) -> str | None:
    """Date de la dernière base ; pour un dossier d'avant integrity.json, celle que disent ses journaux, sinon la
    fin de sa dernière tâche."""
    if built := read(case)["db"]["built_utc"]:
        return built
    if not case.db_path.exists():
        return None
    logged = [line["ts_utc"] for task in REBUILDING for log in case.read_logs(task) for line in log["lines"]
              if line.get("type") == "built" and line.get("ts_utc")]
    if logged:
        return max(logged)
    ended = [r.get("finished_utc") for r in (*collection_runs(case.read_collection()), case.read_collection() or {},
                                             *((case.read_activity() or {}).get("extractions") or []))]
    return max(filter(None, ended), default=None)


def unsaved(case: Case) -> bool:
    """À la fin d'une tâche arrêtée : a-t-elle enregistré des données que la base n'a pas ?"""
    return stale(case) is not None or bool(_late_tasks(case, ending=True))


def now_running(case: Case, running: Collection[str] = ()) -> set[str]:
    """Tâches en cours du dossier : celles de ce serveur, et celle d'un autre programme."""
    other = case.elsewhere()
    return {*running, *([other.task or "collect"] if other else ())}


def stale(case: Case, running: Collection[str] = ()) -> dict | None:
    """{"task", "since_utc", "file", "reason"} quand des données récupérées ne sont pas dans la base, sinon None.
    running : tâches du dossier qui tournent dans ce serveur ; la base suit la leur, comme celle d'une autre fenêtre."""
    if REBUILDING & now_running(case, running):
        return None
    if state := read(case)["db"]["stale"]:
        return state
    late = _late_tasks(case)
    return {"task": late[0][1], "since_utc": late[0][0], "file": None, "reason": None} if late else None


# --- Fichiers sources ---------------------------------------------------------------------------------------------------------

_HASHED: dict[tuple, tuple[str, str] | None] = {}  # (chemin, date, taille, empreinte attendue) → résultat de _read_source


def _read_source(path: Path, expected: str) -> tuple[str, str] | None:
    """Contrôle des fichiers du dossier."""
    try:
        body = patiently(path.read_bytes)
    except OSError as exc:
        reason = unreadable_reason(exc)
        return ("absent" if reason == ABSENT else "blocked" if isinstance(exc, PermissionError) else "unreadable"), reason
    if hashlib.sha256(body).hexdigest() == expected:
        return None
    try:
        json.loads(body.decode("utf-8-sig"))
    except ValueError as exc:
        return "invalid", unreadable_reason(exc)
    return "modified", MODIFIED


def sources(case: Case, full: bool = False) -> dict[str, dict]:
    """{chemin: {"state", "reason"}} des fichiers sources absents, bloqués, invalides ou modifiés."""
    out = {}
    for f in case.read_manifest()["files"]:
        path = case.root / f["path"]
        if full:
            found = _read_source(path, f["sha256"])
        else:
            try:
                st = path.stat()
            except FileNotFoundError:
                found = ("absent", ABSENT)
            except OSError as exc:
                found = ("blocked", unreadable_reason(exc))
            else:
                if st.st_size == f["size"] and abs(st.st_mtime - parse_utc(f["written_utc"]).timestamp()) <= 5:
                    continue
                key = (str(path), st.st_mtime_ns, st.st_size, f["sha256"])
                if key not in _HASHED:
                    found = _read_source(path, f["sha256"])
                    if found and found[0] != "modified":  # relu la fois suivante : réparé, il peut garder sa date et sa taille
                        out[f["path"]] = {"state": found[0], "reason": found[1]}
                        continue
                    _HASHED[key] = found
                found = _HASHED[key]
        if found:
            out[f["path"]] = {"state": found[0], "reason": found[1]}
    return out


def _broken(found: dict[str, dict]) -> dict[str, str]:
    """Fichiers illisibles d'un contrôle, sans les modifiés : chemin → motif."""
    return {rel: s["reason"] for rel, s in found.items() if s["state"] != "modified"}


def _still_lost(case: Case, found: dict[str, dict]) -> dict[str, dict]:
    """Fichiers acceptés que found dit intacts ou modifiés, et qui ne se lisent pas. Une taille et une date inchangées ne
    suffisent pas à effacer un accord :  un fichier modifié est de même jugé d'après une
    lecture passée."""
    known = accepted(case).keys() - _broken(found).keys()
    if not known:
        return {}
    out = {}
    for f in case.read_manifest()["files"]:  # illisible, il efface les accords
        if f["path"] in known and (state := _read_source(case.root / f["path"], f["sha256"])) and state[0] != "modified":
            out[f["path"]] = {"state": state[0], "reason": state[1]}
    return out


def check(case: Case, full: bool = False) -> dict[str, dict]:
    """sources, et l'accord d'un fichier qui se lit de nouveau s'efface : la base est dite pas à jour jusqu'à ce
    qu'elle l'ait relu."""
    found = sources(case, full)
    found |= _still_lost(case, found)
    back = [rel for rel in accepted(case) if rel not in _broken(found)]
    if back and not case.is_locked():
        needed = db.needed_pages(case)
        reread = [rel for rel in back if rel in needed]
        if reread:
            mark_stale(case, "file", file=reread[0], reason=BACK)
        with _editing(case) as data:
            data["accepted"] = [a for a in data["accepted"] if a["path"] not in back]
    return found


def unaccepted(case: Case, found: dict[str, dict]) -> dict[str, str]:
    """Fichiers illisibles sans accord : chemin → motif."""
    known = accepted(case)
    return {rel: reason for rel, reason in _broken(found).items() if rel not in known}


# --- Refus d'une tâche ----------------------------------------------------------------------------------------------------------

def require_tool_files(case: Case, but: Collection[str] = ()) -> None:
    """Aucune tâche ne part avec un fichier de l'outil illisible."""
    for problem in case.tool_problems():
        if problem["file"] not in but:
            raise ToolFileError(problem["file"], problem["reason"], case.root)


def require_free_base(case: Case) -> None:
    """Rien n'est annoncé ni écrit d'après une base tenue par un autre programme
   . Abîmée ou absente, elle se reconstruit."""
    if case.tool_problem(DB_FILE) == BLOCKED:
        raise ToolFileError(DB_FILE, BLOCKED, case.root)


def require_no_stopped_collection(case: Case) -> None:
    """Un rattrapage ne connaît que les sources en échec : après une collecte arrêtée, c'est la reprise qui demande le reste
   . Verrou posé : la collecte tourne peut-être encore, et la prise du verrou le dira."""
    if case.collection_unfinished() and not case.is_locked():
        raise CaseError(RESUME)


def require_signins(case: Case) -> None:
    """L'activité et la géolocalisation partent des connexions affichées : il en faut une lecture finie, et une base qui
    peut être refaite."""
    if not case.collection_unfinished() or case.is_locked():
        return
    if case.stopped_by_an_old_version():
        raise CaseError(RESUME)
    if not case.signins_read():
        raise CaseError(SIGNINS_UNREAD)


# --- Copies de secours -------------------------------------------------------------------------------------------------------------

_SYNCED: dict[str, tuple] = {}  # chemin de l'original → dates et tailles de l'original et de sa copie, déjà comparés


def _stamp(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return st.st_mtime_ns, st.st_size


def ensure_backups(case: Case) -> None:
    """Refait les copies qui manquent, ne se lisent pas ou diffèrent, jamais depuis un fichier illisible.
    Une tâche en cours tient les siennes à jour."""
    if case.is_locked():
        return
    for rel in (*(r for r in TOOL_FILES if r != DB_FILE), FILE):
        path, copy = case.root / rel, case.backup_dir / rel
        stamps = (_stamp(path), _stamp(copy))
        if stamps[0] is None or _SYNCED.get(str(path)) == stamps:
            continue
        try:
            with file_lock(path):
                load_tool_json(path, rel)  # illisible : ToolFileError, la copie reste telle quelle
                body = path.read_bytes()
                if stamps[1] is None or copy.read_bytes() != body:
                    write_atomic(copy, body)
            _SYNCED[str(path)] = (_stamp(path), _stamp(copy))
        except (OSError, ToolFileError):
            continue
    copy = case.backup_dir / VERDICTS_FILE
    stamps = (_stamp(case.db_path), _stamp(copy))
    if stamps[0] is None or stamps[1] and _SYNCED.get(str(case.db_path)) == stamps:
        return
    if case.tool_problem(DB_FILE) is None and db.backup_verdicts(case):
        _SYNCED[str(case.db_path)] = (_stamp(case.db_path), _stamp(copy))


# --- Réparer ----------------------------------------------------------------------------------------------------------------------------

def _aside(path: Path, now: datetime | None = None) -> None:
    """Met un fichier abîmé de côté, sous un autre nom, jamais supprimé ni écrasé."""
    if not path.exists():
        return
    base = path.with_name(f"{path.name}.abime-{run_ts(now or utcnow())}")
    target, n = base, 2
    while target.exists():
        target, n = base.with_name(f"{base.name}-{n}"), n + 1
    try:
        with file_lock(path):
            os.replace(path, target)
    except OSError:
        raise CaseError(f"{path.name} est tenu par un autre programme : le fermer, puis réessayer.") from None


def tool_problem_in(root: Path, rel: str) -> str | None:
    """Motif d'un fichier de l'outil, y compris case.json, dont le dossier ne s'ouvre pas."""
    try:
        case = Case(root)
    except ToolFileError as exc:
        return exc.reason if exc.rel == rel else None
    return case.tool_problem(rel)


def has_backup(root: Path, rel: str) -> bool:
    try:
        return load_tool_json(root / BACKUP_DIR / rel, rel) is not None
    except ToolFileError:
        return False


def repairable(root: Path, rel: str) -> bool:
    """Vrai si « Réparer » peut remettre ce fichier en place ; sinon CaseError, avec la raison."""
    if rel not in TOOL_FILES or rel == DB_FILE or not tool_problem_in(root, rel):
        raise CaseError(f"rien à réparer : {rel}")
    if not has_backup(root, rel):
        raise CaseError(f"{rel} : {FROM_A_BACKUP}.")
    return True


def repair(root: Path, rel: str) -> None:
    """Remet la copie de secours d'un fichier de l'outil illisible à sa place, après confirmation."""
    repairable(root, rel)
    body = (root / BACKUP_DIR / rel).read_bytes()
    _aside(root / rel)
    write_atomic(root / rel, body)


# --- Mettre la base à jour, continuer sans un fichier ------------------------------------------------------------------------------------

class UnreadableSource(CaseError):
    """Mise à jour de la base arrêtée par un fichier source illisible."""

    def __init__(self, rel: str, reason: str, text: str):
        super().__init__(text)
        self.rel, self.reason = rel, reason


def _name_the_cause(case: Case, task: str, now: datetime | None, exc: ToolFileError) -> None:
    """Retient le fichier de l'outil qui a arrêté la tâche. Sans cette note (integrity.json tenu lui aussi), les rapports
    suffisent à dire que la base n'est pas à jour (_late_tasks)."""
    before, case.strict = case.strict, False
    try:
        if unsaved(case):
            mark_stale(case, task, now, exc.rel, exc.reason)
    except ToolFileError:
        pass
    finally:
        case.strict = before


@contextmanager
def unreadable_stops(case: Case, task: str, now: datetime | None = None, saved_in: str = "raw/", new_data: bool = True):
    """Une page de raw/ illisible arrête la mise à jour de la base, qui garde son contenu
    : message sans nom d'exception, dans la page et la CLI.
    saved_in : où la tâche a écrit ses nouvelles données ; new_data : elle en a écrit. Une base occupée arrête la tâche de
    la même façon ; « Mettre la base à jour », qui n'a rien enregistré, le dit tel quel. Tout autre fichier de l'outil
    arrête la tâche sur sa propre phrase, et la base est dite pas à jour si elle n'a pas toutes les données."""
    try:
        yield
    except ToolFileError as exc:
        if (exc.rel, exc.reason) != (DB_FILE, BLOCKED) or not new_data or task == "update":
            if new_data and task != "update":
                _name_the_cause(case, task, now, exc)
            raise
        mark_stale(case, task, now)
        raise CaseError(
            "La base du dossier n'a pas été mise à jour : elle est occupée par un autre programme. Rien n'a été effacé : "
            f"les nouvelles données sont enregistrées dans {saved_in}, mais elles ne sont pas encore affichées. Fermer "
            "l'autre programme, puis mettre la base à jour : voir 1 Collecte.") from None
    except UnreadableRawFile as exc:
        if new_data or stale(case):
            mark_stale(case, task, now, exc.rel, exc.reason)
        raise UnreadableSource(
            exc.rel, exc.reason,
            f"La base du dossier n'a pas été mise à jour : le fichier {exc.rel} ne se lit pas ({exc.reason}). "
            f"Rien n'a été effacé : les nouvelles données sont enregistrées dans {saved_in}, mais elles ne sont "
            "pas encore affichées. Remettre ce fichier en place, puis relancer la tâche. Pour mettre la base à jour "
            "sans relancer la tâche, ou continuer sans ce fichier : voir 1 Collecte.") from None


def build(case: Case, cfg: Config, task: str, now: datetime | None = None, saved_in: str = "raw/",
          new_data: bool = True) -> dict:
    """Refait case.duckdb ; tant qu'elle n'est pas écrite, elle est dite pas à jour. Un fichier de référence qui ne s'ouvre pas ne l'arrête pas
   ."""
    if new_data:
        mark_stale(case, task, now)
    with unreadable_stops(case, task, now, saved_in, new_data):
        unread: list[str] = []
        stats = db.build_db(case, cfg, unread)
    _STOPPED_BY.pop(str(case.db_path), None)
    mark_built(case, now, unread)
    return stats


def build_midway(case: Case, cfg: Config, now: datetime | None = None) -> tuple[dict | None, str | None]:
    """Mise à jour de la base pendant une collecte : (comptes, None) ; (None, cause)
    si elle a échoué, quelle qu'en soit la raison, car la collecte continue ; (None, None) si rien n'y manque. Une collecte
    qui en reprend une arrêtée par une version précédente de l'outil n'en fait pas : ses pages ne changent qu'à la fin."""
    try:
        if case.stopped_by_an_old_version() or not unsaved(case):
            return None, None
        return build(case, cfg, "collect", now), None
    except UnreadableSource as exc:
        return None, f"Fichier illisible : {exc.rel} ({exc.reason})."
    except ToolFileError as exc:
        return None, f"Fichier de l'outil illisible : {exc.rel} ({exc.reason})."
    except CaseError as exc:  # base tenue : unreadable_stops en a fait une phrase de fin de tâche
        return None, f"{DB_FILE} est occupée par un autre programme." if case.tool_problem(DB_FILE) == BLOCKED else str(exc)
    except OSError as exc:
        return None, f"Fichier illisible : {Path(exc.filename).name if exc.filename else DB_FILE} ({unreadable_reason(exc)})."
    except Exception as exc:
        return None, f"{type(exc).__name__} : {exc}."


def _state_held(case: Case) -> bool:
    """integrity.json tenu par un autre programme : aucune mise à jour de la base ne peut aboutir. Abîmé, il se récrit."""
    try:
        load_tool_json(case.root / FILE, FILE)
    except ToolFileError as exc:
        return exc.reason == BLOCKED
    return False


def update_refusal(case: Case, running: Collection[str] = ()) -> str | None:
    """Pourquoi la base ne peut pas être mise à jour maintenant, sinon None."""
    others = [p for p in case.tool_problems() if p["file"] != DB_FILE]
    if others:
        return f"Réparer d'abord {', '.join(p['file'] for p in others)} : sans lui, la base serait incomplète."
    if _state_held(case):
        return f"{FILE} est tenu par un autre programme : le fermer, puis recharger la page."
    if case.stopped_by_an_old_version() and "collect" not in now_running(case, running) and not case.tool_problem(DB_FILE):
        return RESUME
    return None


def update_base(case: Case, cfg: Config, now: datetime | None = None) -> str:
    """« Mettre la base à jour » : comptes dérivés et base refaits depuis les fichiers du dossier, sans requête.
    Une base illisible est reconstruite, avec ses verdicts s'ils ont une copie de secours."""
    if refusal := update_refusal(case):
        raise CaseError(refusal)
    require_free_base(case)
    lost = case.tool_problem(DB_FILE)
    verdicts_lost = bool(lost) and db.read_verdicts_backup(case) is None
    broken = unaccepted(case, check(case))
    with case.lock("files", "files"):
        with unreadable_stops(case, "update", now, new_data=False):
            for rel in sorted(set(broken) & db.needed_pages(case)):  # avant toute écriture
                raise UnreadableRawFile(rel, broken[rel])
            refresh_activity_derived(case)
        build(case, cfg, "update", now, new_data=bool(lost) or stale(case) is not None)
    return "La base est à jour." + (f" {VERDICTS_LOST[0].upper()}{VERDICTS_LOST[1:]}." if verdicts_lost else "")


# --- Mise à jour à l'ouverture du dossier -----------------------

@dataclass
class _Stop:
    """Ce qui a arrêté la mise à jour d'une base : un fichier source (source), un fichier hors du dossier (file, avec sa date
    et sa taille ; held : tenu par un autre programme), ou une erreur imprévue (base : date et taille de la base)."""
    source: str | None = None
    text: str | None = None
    file: Path | None = None
    stamp: tuple | None = None
    held: bool = False
    base: tuple | None = None

    def lasts(self, case: Case) -> bool:
        """Réessayer ne servirait à rien : le fichier n'a pas changé, et personne ne l'a libéré."""
        if self.file is None:
            return self.base == _stamp(case.db_path)
        return self.stamp == _file_stamp(self.file) and not (self.held and _opens(self.file))


_STOPPED_BY: dict[str, _Stop] = {}  # chemin de la base → ce qui a arrêté sa dernière mise à jour
OLD_VERSION, NEW_DATA, REFERENCES = "version", "data", "references"


def needs_update(case: Case, running: Collection[str] = (), cfg: Config | None = None) -> str | None:
    """OLD_VERSION : base écrite par une version précédente de l'outil ; NEW_DATA : des données récupérées n'y sont pas ; REFERENCES, avec
    cfg : des valeurs n'ont pas été lues dans un fichier de référence qui s'ouvre maintenant ; sinon None. Une base perdue, abîmée ou occupée ne se met pas à jour à l'ouverture."""
    if case.tool_problem(DB_FILE):
        return None
    if accepted(case) and not case.is_locked():
        check(case)  # fichier revenu : la base est dite pas à jour
    if why := OLD_VERSION if db.outdated(case) else NEW_DATA if stale(case, running) else None:
        return why
    return REFERENCES if cfg and not now_running(case, running) and (_readable_again(case, cfg) or lookups.missing(case, cfg)) else None


def _readable_again(case: Case, cfg: Config) -> bool:
    """La base a manqué d'un fichier de référence, qui s'ouvre maintenant."""
    return any(references.problem(cfg, name) is None for name in db.unread_references(case))


def upgrade_blocked(case: Case, cfg: Config | None = None) -> str | None:
    """Pourquoi la base ne peut pas être mise à jour à l'ouverture ; None si elle peut l'être, ou si elle est à jour. Ce
    qui l'a déjà arrêtée est regardé d'abord : elle n'est pas refaite pour rien à chaque lecture. cfg : regarde aussi les fichiers de
    référence."""
    if not needs_update(case, cfg=cfg):
        return None
    key = str(case.db_path)
    others = [p for p in case.tool_problems() if p["file"] != DB_FILE]
    if others:
        return f"fichier illisible : {others[0]['file']} ({others[0]['reason']})"
    if _state_held(case):
        return f"fichier illisible : {FILE} ({BLOCKED})"
    if case.is_locked():
        return "une tâche est en cours sur ce dossier"
    if case.stopped_by_an_old_version():
        return "la dernière collecte est arrêtée : la reprendre"
    broken = unaccepted(case, check(case))
    known = _STOPPED_BY.get(key)
    if known is None and (file := (read(case)["db"]["stale"] or {}).get("file")):
        known = _Stop(source=file)
    if known and known.source is None:
        if known.lasts(case):
            return known.text
    elif known and known.source not in accepted(case):
        expected = next((f["sha256"] for f in case.read_manifest()["files"] if f["path"] == known.source), None)
        found = _read_source(case.root / known.source, expected) if expected else None
        if found and found[0] != "modified":
            broken[known.source] = found[1]
    needed = db.needed_pages(case)
    for rel in sorted(set(broken) & needed):
        return f"fichier illisible : {rel} ({broken[rel]})"
    if not needed and db.query(case, "SELECT 1 FROM signins LIMIT 1"):  # refaite, elle serait vide
        return "le dossier n'a plus aucun fichier source"
    return None


def _known_cause(case: Case) -> str | None:
    """Ce qui a empêché la dernière mise à jour de la base, d'après ce que l'outil a déjà vu : aucun fichier source n'est contrôlé, et rien
    n'est essayé."""
    known = _STOPPED_BY.get(str(case.db_path))
    if known and known.source is None:
        return known.text if known.lasts(case) else None
    state = read(case)["db"]["stale"] or {}
    if state.get("file") and state.get("reason") and state["reason"] != BACK:
        return f"fichier illisible : {state['file']} ({state['reason']})"
    return None


def _file_stamp(path: Path) -> tuple[int, int, int] | None:
    """Date, taille et identité d'un fichier : remplacé par un autre, il change même s'il en garde la date."""
    try:
        st = path.stat()
    except OSError:
        return None
    return st.st_mtime_ns, st.st_size, st.st_ino


def _opens(path: Path) -> bool:
    try:
        with open(path, "rb"):
            return True
    except OSError:
        return False


def upgrade(case: Case, cfg: Config) -> None:
    """Refait à l'ouverture la base d'une version précédente de l'outil, ou qui n'a pas toutes les données récupérées, sans
    aucune requête ; rien si elle est à jour. Impossible, la base d'avant reste, et upgrade_blocked dit pourquoi. Une base
    perdue ou abîmée n'est jamais refaite ici : cela demande un clic."""
    if not (why := needs_update(case, cfg=cfg)) or upgrade_blocked(case, cfg):
        return
    key = str(case.db_path)
    _STOPPED_BY.pop(key, None)
    try:
        if why == REFERENCES and not _readable_again(case, cfg):  # seulement des IP que la base n'a pas : elle ne change pas
            with case.lock("files", "files"):
                lookups.learn_outside(case, cfg)
        else:
            update_base(case, cfg)
    except UnreadableSource as exc:
        _STOPPED_BY[key] = _Stop(source=exc.rel)
    except CaseError:  # tâche partie ou base prise entre-temps : l'ouverture suivante réessaie
        pass
    except OSError as exc:  # libéré, l'ouverture suivante réessaie
        path = Path(exc.filename) if exc.filename else None
        text = f"fichier illisible : {path.name} ({unreadable_reason(exc)})" if path else unreadable_reason(exc)
        _STOPPED_BY[key] = _Stop(text=text, file=path, stamp=path and _file_stamp(path), held=isinstance(exc, PermissionError),
                                 base=_stamp(case.db_path))
    except Exception as exc:
        _STOPPED_BY[key] = _Stop(text=f"{type(exc).__name__} : {exc}", base=_stamp(case.db_path))


def accept_item(case: Case, rel: str) -> str:
    """Texte de la confirmation de « Continuer sans ce fichier » : ce qui reste, ce qui est perdu."""
    require_free_base(case)  # ses lignes ne pourraient pas être comptées
    reason = _broken(sources(case, full=True)).get(rel)
    if reason is None:
        raise CaseError(f"ce fichier se lit, ou n'est pas un fichier source du dossier : {rel}")
    text = f"{rel} ne se lit pas ({reason}). Si ce fichier existe encore quelque part, le remettre en place d'abord. "
    if case.tool_problem(DB_FILE):
        return text + "La base est illisible elle aussi : les lignes de ce fichier sont perdues avec elle."
    n = db.count_rows(case, rel)
    kept = ("Aucune de ses lignes n'est dans la base" if not n else "1 de ses lignes est dans la base et y restera, "
            "avec son verdict" if n == 1 else f"{n} de ses lignes sont dans la base et y resteront, avec leurs verdicts")
    return text + f"{kept}. Ce qui n'est pas dans la base est perdu."


def accept(case: Case, cfg: Config, rel: str, now: datetime | None = None) -> str:
    """Retient l'accord pour ce fichier, puis met la base à jour avec tout le reste."""
    require_tool_files(case, but=(DB_FILE,))
    accept_item(case, rel)

    def agree(when: str | None) -> None:
        with _editing(case) as data:
            data["accepted"] = [a for a in data["accepted"] if a["path"] != rel]
            if when:
                data["accepted"].append({"path": rel, "accepted_utc": when})

    before = accepted(case).get(rel)
    agree(to_iso(now or utcnow()))
    said = f"Accord retenu : l'outil continue sans {rel}."
    if update_refusal(case):  # collecte arrêtée par une version précédente : la base garde les connexions d'avant
        return f"{said} {RESUME}"
    if rel not in db.needed_pages(case) and not stale(case) and not case.tool_problem(DB_FILE):
        return said
    try:
        return f"{said} {update_base(case, cfg, now)}"
    except CaseLockedError:
        raise
    except ToolFileError as exc:
        if (exc.rel, exc.reason) != (DB_FILE, BLOCKED):
            return f"{said} {exc}"
        agree(before)  # base prise en route : rien n'a changé, l'accord non plus
        raise
    except CaseError as exc:  # un autre fichier perdu demande son propre accord : celui-ci reste donné
        return f"{said} {exc}"


# --- Ce que disent les pages ----------------------------------------------------------------------------------------------------------------

def summary(case: Case, running: Collection[str] = ()) -> dict:
    """Ce que l'accueil et toutes les pages disent, sans regarder aucun fichier source."""
    busy = bool(now_running(case, running))  # la fin de la tâche dira ce qui reste
    out = {"tool": case.tool_problems(), "stale": not busy and stale(case, running) is not None}
    if not busy and not any(p["file"] == DB_FILE for p in out["tool"]):
        if out["stale"] and (cause := _known_cause(case)):
            out["cause"] = cause
    if any(p["file"] == DB_FILE and p["reason"] == BLOCKED for p in out["tool"]) and (
            said := ToolFileError(DB_FILE, BLOCKED, case.root)).task:
        out["busy"] = said.page_text  # base occupée par une tâche de l'outil
    return out


def problem_lines(case: Case) -> list[str]:
    """Bandeaux d'un dossier, pour la CLI : fichiers de l'outil illisibles, base pas à jour."""
    out = []
    for p in case.tool_problems():
        if p["file"] == DB_FILE:
            what = "est absente" if p["reason"] == ABSENT else f"ne se lit pas : {p['reason']}"
            out.append(f"La base du dossier ({DB_FILE}, {p['reason']}) {what}. Rien de ce qu'elle contient ne peut être "
                       f"affiché. {SEE}, dans le navigateur.")
        else:
            out.append(f"Fichier de l'outil illisible : {p['file']} ({p['reason']}). Ce qu'il contient manque ici. "
                       f"{SEE}, dans le navigateur.")
    if stale(case):
        out.append(f"{STALE_TEXT} {SEE}, dans le navigateur.")
    return out


def _source_problem(rel: str, found: dict, known: dict[str, str]) -> dict:
    when = known.get(rel)
    out = {"path": rel, "kind": "source", "state": found["state"], "reason": found["reason"], "source": rel.split("/")[1],
           "accepted_utc": when, "action": None, "advice": None}
    if found["state"] == "modified":
        out["advice"] = "Son contenu n'est peut-être plus celui de Microsoft. Il est lu, et signalé partout où il sert."
    elif when is None:
        out.update(action="accept", advice="Le remettre en place depuis une sauvegarde ; sinon, continuer sans lui.")
    return out


def _tool_problem(case: Case, p: dict) -> dict:
    out = {"path": p["file"], "kind": "tool", "state": "absent" if p["reason"] == ABSENT else "invalid",
           "reason": p["reason"], "source": None, "accepted_utc": None, "action": None, "advice": None}
    if p["file"] == DB_FILE:
        out.update(action="update", advice="La reconstruire depuis les fichiers sources, sans aucune requête."
                   + ("" if db.read_verdicts_backup(case) is not None else f" Attention : {VERDICTS_LOST}."))
    elif has_backup(case.root, p["file"]):
        out.update(action="repair", advice="Remettre sa copie de secours en place.")
    else:
        out["advice"] = f"{FROM_A_BACKUP[0].upper()}{FROM_A_BACKUP[1:]}. En attendant, aucune tâche ne part."
    return out


def view(case: Case, running: Collection[str] = (), cfg: Config | None = None) -> dict:
    """Bloc « Fichiers du dossier » de 1 Collecte : contrôle complet."""
    found, known = check(case, full=True), accepted(case)
    known = {rel: when for rel, when in known.items() if rel in found}
    problems = [_tool_problem(case, p) for p in case.tool_problems()]
    problems += [_source_problem(rel, found[rel], known) for rel in sorted(found)]
    problems += [{"path": rel, "kind": "geo", "state": "invalid", "reason": reason, "source": "géolocalisation",
                  "accepted_utc": None, "action": None, "advice": "Le remettre en place depuis une sauvegarde."}
                 for rel, reason in geo_online.unreadable_files(case)]
    busy = bool(now_running(case, running))
    state, refusal = None if busy else stale(case, running), update_refusal(case, running)
    lost = case.tool_problem(DB_FILE) is not None
    # Ce qui empêche la mise à jour à l'ouverture ; un fichier source illisible arrêterait aussi le bouton.
    cause = upgrade_blocked(case, cfg) if not lost and state is not None else None
    if refusal is None and not lost and set(unaccepted(case, found)) & db.needed_pages(case):
        refusal = "Remettre ce fichier en place, ou continuer sans lui."
    todo = state is not None or lost
    return {"n_sources": len(case.read_manifest()["files"]), "problems": problems,
            "update": {**({"cause": cause} if cause and todo else {}), "stale": state is not None,
                       "file": (state or {}).get("file"), "reason": (state or {}).get("reason"), "possible": todo and refusal is None,
                       "refusal": refusal if todo else None}}
