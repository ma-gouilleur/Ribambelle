"""Dossier d'enquête : 

Le dossier vit hors du dépôt. raw/ est en écriture unique : un fichier brut n'est
jamais réécrit, et raw/manifest.json garde son SHA-256, sa taille et l'URL appelée.

Fichiers de l'outil (TOOL_FILES) : lus par load_tool_json, qui distingue un fichier jamais
écrit, perdu (absent, mais quelque chose montre qu'il a existé) et abîmé ; écrits par
Case.write_tool, qui en garde une copie dans backup/."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import time
from collections.abc import Callable
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path

from . import processes
from . import sources as sources_mod
from .timeutil import parse_utc, since, to_iso, utcnow

# Première ligne du journal d'un lancement commun, que seul ce texte distingue d'une extraction d'activité.
WITH_ENTRY = "Extraction de l'activité et du point d'entrée, en un seul lancement."
ENTRY_SEARCH = " point d'entrée "  # dans le nom de ses recherches

STATUSES = (
    "collected",
    "empty",
    "partial_retention",
    "fallback_used",
    "unavailable_license",
    "denied_role",
    "error",
    "not_requested",  # période maximale : source volontairement non collectée
    # Source de boîte en échec quand le compte n'a aucun plan Exchange actif : un
    # résultat, pas une panne, jamais redemandé par un rattrapage.
    "no_mailbox",
    # Compte supprimé ou inconnu : ce que Microsoft ne donne plus de lui n'est pas demandé, et ce n'est pas un échec
    #. last_read : la dernière lecture, qui reste affichée.
    "no_account",
    # Source de boîte en échec quand la boîte du compte est sur un Exchange local : les
    # données existent ailleurs, l'outil ne lit qu'Exchange Online. Jamais redemandé
    # par un rattrapage : le résultat serait le même.
    "onprem_mailbox",
    # Recherche Purview dont Microsoft a coupé les résultats : ce qui est reçu compte comme lu, et n'est jamais redemandé, la
    # même demande serait coupée au même endroit.
    "incomplete",
)
# Lecture finie d'une source : tout ce qui était demandé a été reçu, même si c'est vide, ou s'il est établi que la donnée
# n'existe pas.
FINISHED = ("collected", "empty", "partial_retention", "fallback_used", "no_mailbox", "no_account", "onprem_mailbox", "incomplete")
CASE_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")


class CaseError(Exception):
    pass


class CaseLockedError(CaseError):
    pass


CASE_FILE, MANIFEST_FILE, DB_FILE = "case.json", "raw/manifest.json", "case.duckdb"
NETWORKS_FILE = "enrichment/networks.json"  # ce que le dossier a lu des fichiers de référence (lookups.py)
BACKUP_DIR = "backup"  # copie de secours, sous le même nom
VERDICTS_FILE = "verdicts.json"  # dans backup/ : copie des verdicts, qui ne sont que dans la base
# Fichiers de l'outil, avec la clé qu'un contenu valide porte et son type ; la base n'est pas du JSON.
TOOL_FILES: dict[str, tuple[str, type] | None] = {
    CASE_FILE: ("case_id", str), MANIFEST_FILE: ("files", list), "collection.json": ("sources", list),
    "activity.json": ("extractions", list), "entry.json": ("extractions", list), "shared.json": ("extractions", list),
    "applications.json": ("extractions", list), "identity.json": ("chosen_utc", str),
    "pseudonyms.json": ("tokens", dict), NETWORKS_FILE: ("ips", dict), DB_FILE: None,
}
ABSENT, BLOCKED, INVALID = "fichier absent", "fichier bloqué", "contenu invalide"
# Base tenue par un autre programme, telle que le navigateur le dit : rien n'est à réparer
#. La CLI garde le texte de ToolFileError.
BASE_BUSY = f"La base du dossier ({DB_FILE}) est occupée par un autre programme. Le fermer, puis recharger la page."


class ToolFileError(CaseError):
    """Fichier de l'outil qui ne se lit pas ; rel est son chemin dans le dossier, reason le motif. root : le dossier, pour dire
    qu'une base occupée l'est par une tâche de l'outil."""

    def __init__(self, rel: str, reason: str, root: Path | None = None):
        where = "depuis la liste des dossiers" if rel == CASE_FILE else "dans 1 Collecte"  # sans lui, rien ne s'ouvre
        self.task = busy_task(root) if root and (rel, reason) == (DB_FILE, BLOCKED) else None
        if reason == BLOCKED and (held := _HELD.get()) is not None:
            held.add(rel)
        super().__init__(f"{self.task} Relancer la commande quand elle sera finie." if self.task else
                         f"Fichier de l'outil illisible : {rel} ({reason}). Le réparer {where}, dans le navigateur.")
        self.rel, self.reason = rel, reason

    @property
    def page_text(self) -> str:
        """Phrase d'une page du navigateur ; occupée par une tâche de l'outil, elle s'affiche seule ensuite
       ."""
        if self.task:
            return f"{self.task} La page s'affichera quand elle sera libre."
        return self.refused_text

    @property
    def refused_text(self) -> str:
        """Phrase d'un export, d'une copie, d'un verdict ou d'une tâche que le navigateur a demandés."""
        if self.task:
            return f"{self.task} Réessayer quand elle sera finie."
        return BASE_BUSY if self.rel == DB_FILE and self.reason == BLOCKED else str(self)


# Un fichier tenu un instant par un autre programme (antivirus, second serveur, CLI) est attendu.
BUSY_WAIT = 5.0  # secondes
BUSY_STEP = 0.05
_LEFT: ContextVar[list[float] | None] = ContextVar("busy_wait_left", default=None)
_HELD: ContextVar[set[str] | None] = ContextVar("held_files", default=None)


@contextmanager
def one_wait():
    """Une page lit la base plusieurs fois : une seule attente pour tout le bloc, sans quoi elles s'additionnent. Donne les fichiers
    de l'outil que le bloc a trouvés tenus au-delà, même rendus depuis."""
    held: set[str] = set()
    left, found = _LEFT.set([BUSY_WAIT]), _HELD.set(held)
    try:
        yield held
    finally:
        _LEFT.reset(left)
        _HELD.reset(found)


@contextmanager
def noting_held():
    """Fichiers de l'outil que le bloc a trouvés tenus par un autre programme, donnés aussi au bloc qui l'entoure : ce qui en a été lu n'est pas à
    garder en mémoire."""
    outer, held = _HELD.get(), set()
    token = _HELD.set(held)
    try:
        yield held
    finally:
        _HELD.reset(token)
        if outer is not None:
            outer |= held


def patiently(action: Callable, busy: type[Exception] = PermissionError, wait: float | None = None):
    """Résultat d'action, réessayée tant qu'elle lève busy et qu'il reste de l'attente. Un verrou pris dans action est rendu
    entre deux essais."""
    left = _LEFT.get() if wait is None else None
    left = [BUSY_WAIT if wait is None else wait] if left is None else left
    while True:
        start = time.monotonic()
        try:
            return action()
        except busy:
            if left[0] <= 0:
                raise
            time.sleep(BUSY_STEP)
            left[0] -= time.monotonic() - start  # l'essai compte : DuckDB met un dixième de seconde à refuser


# Un remplacement pendant une lecture échoue sous Windows : dans un même processus, les deux s'attendent.
_FILE_LOCKS: dict[str, threading.RLock] = {}
_FILE_LOCKS_GUARD = threading.Lock()


def file_lock(path: Path) -> threading.RLock:
    with _FILE_LOCKS_GUARD:
        return _FILE_LOCKS.setdefault(os.path.normcase(os.path.abspath(path)), threading.RLock())


def _read_locked(path: Path, rel: str, size: int = -1) -> bytes | None:
    """Octets d'un fichier de l'outil, size au plus ; None s'il est absent."""
    def read() -> bytes:
        with file_lock(path), open(path, "rb") as fh:
            return fh.read(size)

    try:
        return patiently(read)
    except FileNotFoundError:
        return None
    except PermissionError:
        raise ToolFileError(rel, BLOCKED) from None
    except OSError:
        raise ToolFileError(rel, "lecture impossible") from None


def load_tool_json(path: Path, rel: str) -> dict | None:
    """Contenu d'un fichier de l'outil ; None s'il est absent, ToolFileError s'il est bloqué ou abîmé."""
    body = _read_locked(path, rel)
    if body is None:
        return None
    try:
        data = json.loads(body.decode("utf-8-sig"))
    except ValueError:
        raise ToolFileError(rel, INVALID) from None
    key, kind = TOOL_FILES.get(rel) or ("format", int)
    if not isinstance(data, dict) or not isinstance(data.get(key), kind):
        raise ToolFileError(rel, INVALID)
    return data


# --- Verrou ------------------------------------------------------------------------

LOCK_FILE = ".lock"
HELD, ABANDONED, DOUBTFUL = "held", "abandoned", "doubtful"
TASK_LABELS = {"collect": "collecte", "activity": "extraction de l'activité", "entry": "extraction du point d'entrée",
               "shared": "recherche des fichiers partagés", "applications": "recherche par application", "geo": "géolocalisation", "files": "mise à jour de la base"}


@dataclass
class Lock:
    """Verrou d'un dossier. kind : tenu par un programme qui tourne, abandonné par un programme qui ne tourne plus, ou
    douteux (autre poste, contenu illisible, vérification refusée par Windows)."""
    kind: str
    pid: int | None = None
    task: str | None = None
    since_utc: str | None = None
    host: str | None = None

    @property
    def elsewhere(self) -> bool:
        """Tâche qui tourne dans un autre programme."""
        return self.kind == HELD and self.pid != os.getpid()

    @property
    def where(self) -> str:
        return f"dans une autre fenêtre, {since(self.since_utc)}"

    @property
    def text(self) -> str:
        """« Collecte en cours, dans une autre fenêtre, depuis 14:02 UTC », ou ce que l'on sait d'un verrou douteux."""
        if self.kind == DOUBTFUL:
            when = f" {since(self.since_utc)}" if self.since_utc else ""
            by = f", par le poste {self.host}" if self.host else ""
            return f"Ce dossier est verrouillé{when}{by}. L'outil ne peut pas savoir si une tâche y tourne encore."
        label = TASK_LABELS.get(self.task, "tâche")
        return f"{label[0].upper()}{label[1:]} en cours" + (f", {self.where}" if self.elsewhere else "")


def _own_start() -> int | None:
    try:
        return processes.started(os.getpid())
    except processes.Unknown:  # l'heure du verrou servira
        return None


def read_lock(root: Path) -> Lock | None:
    """Verrou du dossier, ou None s'il est libre. Rien n'est levé ici."""
    path = root / LOCK_FILE
    try:
        body = patiently(path.read_bytes, wait=0.5)
    except FileNotFoundError:
        return None
    except OSError:
        return Lock(DOUBTFUL)
    try:
        data = json.loads(body)
        pid, taken = int(data["pid"]), parse_utc(data["since_utc"])
    except (ValueError, TypeError, KeyError):
        return Lock(DOUBTFUL)
    # Un verrou d'avant ce changement n'a ni tâche ni poste : il est tenu pour posé ici.
    lock = Lock(HELD, pid, data.get("task") or ("files" if data.get("owner") == "files" else None), to_iso(taken), data.get("host"))
    if lock.host and lock.host.casefold() != processes.host().casefold():
        lock.kind = DOUBTFUL
        return lock
    try:
        started = processes.started(pid)
    except processes.Unknown:
        lock.kind = DOUBTFUL
        return lock
    known = data.get("started")
    # Sans l'heure de démarrage de celui qui l'a posé : un programme démarré après le verrou en a repris le numéro.
    same = started is not None and (started == known if known else
                                    processes.as_datetime(started) < taken + timedelta(seconds=1))
    if not same:
        lock.kind = ABANDONED
    return lock


def busy_task(root: Path) -> str | None:
    """Phrase d'une base occupée par une tâche de l'outil lancée ailleurs, sinon None."""
    lock = read_lock(root)
    return f"La base du dossier est occupée par une tâche lancée {lock.where}." if lock and lock.elsewhere else None


@dataclass
class CaseInfo:
    case_id: str
    tenant: str
    upn: str
    from_utc: str | None  # None : période maximale, résolue à la collecte
    to_utc: str | None  # None : heure de chaque collecte
    created_utc: str


class Case:
    def __init__(self, root: Path):
        self.root = Path(root)
        self._raw_guard = threading.RLock()  # manifeste : lu, complété puis récrit par une lecture à la fois
        self.strict = False  # strict_reads ; posé pour toute une requête du navigateur qui lance une tâche
        data = load_tool_json(self.root / CASE_FILE, CASE_FILE)
        if data is None:
            if _was_a_case(self.root):
                raise ToolFileError(CASE_FILE, ABSENT)
            raise CaseError(f"dossier d'enquête introuvable : {self.root}")
        try:
            self.info = CaseInfo(**data)
        except TypeError:  # champ absent ou inconnu
            raise ToolFileError(CASE_FILE, INVALID) from None

    @property
    def raw_dir(self) -> Path:
        return self.root / "raw"

    @property
    def manifest_path(self) -> Path:
        return self.raw_dir / "manifest.json"

    @property
    def collection_path(self) -> Path:
        return self.root / "collection.json"

    @property
    def db_path(self) -> Path:
        return self.root / "case.duckdb"

    @property
    def activity_path(self) -> Path:
        return self.root / "activity.json"

    @property
    def entry_path(self) -> Path:
        return self.root / "entry.json"

    @property
    def shared_path(self) -> Path:
        return self.root / "shared.json"

    @property
    def applications_path(self) -> Path:
        return self.root / "applications.json"

    @property
    def backup_dir(self) -> Path:
        return self.root / BACKUP_DIR

    @property
    def enrichment_dir(self) -> Path:
        return self.root / "enrichment" / "ip"

    @property
    def pseudonyms_path(self) -> Path:
        return self.root / "pseudonyms.json"

    @property
    def lock_path(self) -> Path:
        return self.root / LOCK_FILE

    @property
    def logs_dir(self) -> Path:
        """Journaux des tâches longues : hors de raw/ et du manifeste, ce ne sont pas des réponses du tenant."""
        return self.root / "logs"

    # Journaux de tâche
    def new_log(self, task: str, run: str) -> Path:
        """Crée logs/<task>-<run>.jsonl, suffixé -2, -3… s'il existe : un journal n'est jamais écrasé."""
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        name, k = f"{task}-{run}", 2
        while True:
            path = self.logs_dir / f"{name}.jsonl"
            try:
                with open(path, "x", encoding="utf-8"):
                    return path
            except FileExistsError:
                name, k = f"{task}-{run}-{k}", k + 1

    def read_logs(self, task: str) -> list[dict]:
        """Journaux d'une tâche, du plus récent au plus ancien : {"file", "started_utc", "outcome", "lines"}."""
        if not self.logs_dir.exists():
            return []
        out = []
        for path in self.logs_dir.glob(f"{task}-*.jsonl"):
            lines = []
            for raw in path.read_text(encoding="utf-8").splitlines():
                try:
                    lines.append(json.loads(raw))
                except ValueError:  # ligne tronquée par un arrêt brutal
                    continue
            last = lines[-1] if lines else {}
            if last.get("type") == "end":
                outcome = last.get("state")
            else:
                outcome = "interrupted"  # processus arrêté avant la fin
            out.append({"file": path.name, "started_utc": lines[0].get("ts_utc") if lines else None,
                        "outcome": outcome, "lines": lines})
        out.sort(key=lambda log: _log_order(log["file"]), reverse=True)
        return out

    def read_log(self, file: str) -> dict | None:
        """Un journal d'après son nom, ou None."""
        return next((log for log in self.read_logs(file.partition("-")[0]) if log["file"] == file), None)

    # Verrou de collecte, partagé par la CLI et le web
    @contextmanager
    def lock(self, owner: str, task: str = "collect"):
        """Prend le dossier pour une tâche (TASK_LABELS) ; CaseLockedError si une autre le tient, ou si on ne peut pas
        savoir. Écrit à part puis renommé : un autre programme ne lit jamais un verrou vide."""
        body = json.dumps({"owner": owner, "task": task, "pid": os.getpid(), "started": _own_start(),
                           "host": processes.host(), "since_utc": to_iso(utcnow()), "token": secrets.token_hex(8)})
        with processes.exclusive(str(self.root)):
            state = self.lock_state()
            if state and state.kind == ABANDONED:
                self._unlock()
            elif state:
                raise CaseLockedError(self.lock_refusal(state))
            tmp = _temporary(self.lock_path)
            tmp.write_text(body, encoding="utf-8")
            try:
                os.rename(tmp, self.lock_path)  # sous Windows, refusé si le verrou existe
            except FileExistsError:
                tmp.unlink()
                raise CaseLockedError(self.lock_refusal(self.lock_state() or Lock(DOUBTFUL))) from None
        try:
            yield
        finally:
            with processes.exclusive(str(self.root)):
                try:  # débloqué entre-temps, puis repris : ce verrou n'est plus le nôtre
                    mine = patiently(lambda: self.lock_path.read_text(encoding="utf-8")) == body
                except OSError:
                    mine = False
                if mine:
                    self._unlock()

    def _unlock(self) -> None:
        patiently(lambda: self.lock_path.unlink(missing_ok=True))

    def lock_state(self) -> Lock | None:
        return read_lock(self.root)

    @staticmethod
    def lock_refusal(state: Lock) -> str:
        """Pourquoi une tâche ne part pas."""
        if state.kind == DOUBTFUL:
            return f"{state.text} Si aucune n'y tourne, le débloquer dans 1 Collecte, dans le navigateur."
        return f"{state.text} sur ce dossier : attendre sa fin."

    def is_locked(self) -> bool:
        """Une tâche tient le dossier, ou peut-être ; un verrou abandonné n'en est pas un."""
        state = self.lock_state()
        return state is not None and state.kind != ABANDONED

    def elsewhere(self) -> Lock | None:
        """Tâche de ce dossier qui tourne dans un autre programme, sinon None."""
        state = self.lock_state()
        return state if state and state.elsewhere else None

    def lift_abandoned_lock(self) -> None:
        """Lève le verrou d'un programme qui ne tourne plus. Relu une fois seul : un autre a pu le lever, puis le reprendre."""
        if (state := self.lock_state()) is None or state.kind != ABANDONED:
            return
        with processes.exclusive(str(self.root)):
            if (state := self.lock_state()) and state.kind == ABANDONED:
                self._unlock()

    def force_unlock(self) -> None:
        """« Débloquer », confirmé par l'analyste : seulement un verrou douteux."""
        with processes.exclusive(str(self.root)):
            state = self.lock_state()
            if state and state.kind == HELD:
                raise CaseLockedError(self.lock_refusal(state))
            self._unlock()

    # Fichiers bruts
    def write_raw(self, source_id: str, run: str, page_no: int, body: bytes, url: str, unfinished: bool = False) -> str:
        """Écrit une réponse brute telle que reçue et l'ajoute au manifeste.

        Retourne le chemin relatif au dossier (utilisé comme raw_ref). unfinished : page d'une lecture en cours ; tant
        que close_pages ne l'a pas dite finie, ses éléments ne sont montrés nulle part.
        """
        with self._raw_guard:
            return self._write_raw(source_id, run, page_no, body, url, unfinished)

    def _write_raw(self, source_id: str, run: str, page_no: int, body: bytes, url: str, unfinished: bool) -> str:
        manifest = self.require(MANIFEST_FILE) or self._no_manifest()  # illisible : jamais réécrit vide
        folder = self.raw_dir / source_id / run
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"page-{page_no:04d}.json"
        with open(path, "xb") as fh:  # « x » : échoue plutôt que d'écraser un fichier brut
            fh.write(body)
        rel = path.relative_to(self.root).as_posix()
        manifest["files"].append(
            {
                "path": rel,
                "sha256": hashlib.sha256(body).hexdigest(),
                "size": len(body),
                "url": url,
                "written_utc": to_iso(utcnow()),
                **({"unfinished": True} if unfinished else {}),
            }
        )
        try:
            self.write_tool(MANIFEST_FILE, manifest)
        except ToolFileError:  # une page hors du manifeste ferait croire à un manifeste perdu (_existed)
            path.unlink(missing_ok=True)
            raise
        return rel

    def close_pages(self, source_id: str, run: str) -> None:
        """La lecture de cette source est finie : ses pages comptent."""
        with self._raw_guard:
            manifest, prefix = self.require(MANIFEST_FILE) or self._no_manifest(), f"raw/{source_id}/{run}/"
            found = [f for f in manifest["files"] if f.get("unfinished") and f["path"].startswith(prefix)]
            for f in found:
                del f["unfinished"]
            if found:
                self.write_tool(MANIFEST_FILE, manifest)

    def pages(self, source_id: str) -> list[str]:
        """Pages des lectures finies d'une source, tous lancements confondus, dans l'ordre."""
        return sorted(f["path"] for f in self.read_manifest()["files"]
                      if f["path"].startswith(f"raw/{source_id}/") and not f.get("unfinished"))

    def read_manifest(self) -> dict:
        return self._read(MANIFEST_FILE) or self._no_manifest()

    def _no_manifest(self) -> dict:
        return {"case_id": self.info.case_id, "files": []}

    # Fichiers de l'outil
    def write_tool(self, rel: str, data: dict) -> None:
        """Écrit un fichier de l'outil, puis sa copie de secours."""
        write_with_backup(self.root, rel, json.dumps(data, ensure_ascii=False, indent=2))

    def _read(self, rel: str) -> dict | None:
        """Lecture des pages : un fichier illisible se lit comme absent. tool_problems le dit, et aucune
        tâche ne part avec lui (integrity.require_tool_files)."""
        try:
            return load_tool_json(self.root / rel, rel)
        except ToolFileError:
            if self.strict:
                raise
            return None

    @contextmanager
    def strict_reads(self):
        """Lectures d'une tâche : un fichier pris par un autre programme après le contrôle du départ l'arrête. Lu comme
        absent, un rapport repartirait de zéro et effacerait les extractions précédentes."""
        before, self.strict = self.strict, True
        try:
            yield
        finally:
            self.strict = before

    def require(self, rel: str) -> dict | None:
        """Lecture d'une tâche : ToolFileError si le fichier est illisible ou perdu ; None s'il n'a jamais été écrit."""
        data = load_tool_json(self.root / rel, rel)
        if data is None and self._existed(rel):
            raise ToolFileError(rel, ABSENT)
        return data

    def tool_problem(self, rel: str) -> str | None:
        """Motif quand le fichier est illisible ou perdu, sinon None. Un fichier déjà lu tel quel n'est pas relu, mais
        il est ouvert : un autre programme peut le tenir depuis."""
        path = self.root / rel
        try:
            st = path.stat()
        except FileNotFoundError:
            return ABSENT if self._existed(rel) else None
        except OSError:
            return BLOCKED
        key, stamp = str(path), (st.st_mtime_ns, st.st_size)
        known = _READABLE.get(key) == stamp
        if rel == DB_FILE:
            from . import db  # db importe ce module

            if known:
                return BLOCKED if db.held(self) else None
            reason = db.problem(self)
        elif known:
            try:
                _read_locked(path, rel, 1)
                return None
            except ToolFileError as exc:
                return exc.reason
        else:
            try:
                load_tool_json(path, rel)
                reason = None
            except ToolFileError as exc:
                reason = exc.reason
        if reason is None:
            _READABLE[key] = stamp
        return reason

    def tool_problems(self) -> list[dict]:
        """[{"file", "reason"}] des fichiers de l'outil illisibles ou perdus."""
        found = ((rel, self.tool_problem(rel)) for rel in TOOL_FILES)
        return [{"file": rel, "reason": reason} for rel, reason in found if reason]

    def report_lost(self, rel: str) -> str | None:
        """« fichier illisible : activity.json (motif) » : à dire à la place de « jamais extrait », sinon None."""
        reason = self.tool_problem(rel)
        return f"fichier illisible : {rel} ({reason})" if reason else None

    def _existed(self, rel: str) -> bool:
        """Un fichier absent a-t-il existé ? Sa copie de secours ou les fichiers sources le montrent."""
        if rel == DB_FILE:
            if (self.backup_dir / VERDICTS_FILE).exists():
                return True
            from . import integrity  # integrity importe ce module

            state = integrity.read(self)["db"]
            if state["built_utc"] or state["stale"]:  # première mise à jour arrêtée : jamais écrite
                return bool(state["built_utc"])
            if self.is_locked():  # la base suit de peu la fin de la collecte
                return False
            return bool((self._read("collection.json") or {}).get("finished_utc"))
        if (self.backup_dir / rel).exists():
            return True
        if rel == MANIFEST_FILE:
            return self.raw_dir.is_dir() and next(self.raw_dir.glob("*/*/page-*.json"), None) is not None
        sources = {f["path"].split("/")[1] for f in self.read_manifest()["files"]}
        if rel == "collection.json":  # les licences sont lues, puis inscrites, avant toute autre source
            return bool(sources - {"licenses", "activity_ual", "entry_ual", "entry_trace", "shared_ual", "application_ual"})
        if rel == "activity.json":
            return "activity_ual" in sources and self._reported("activity")
        if rel == "entry.json":
            return bool(sources & {"entry_ual", "entry_trace"}) and self._reported("entry")
        if rel == "applications.json":
            return "application_ual" in sources and self._reported("applications")
        return rel == "shared.json" and "shared_ual" in sources

    def _reported(self, task: str) -> bool:
        """Une extraction coupée avant son premier intervalle a écrit des pages, mais jamais son rapport. Un lancement commun a son journal avec
        ceux de l'activité : chacun des deux rapports n'y a que ses propres recherches."""
        def mine(line: dict) -> bool:
            if task == "activity" and (line.get("type") == "trace_done" or entry_search(line.get("entry"))):
                return False
            return line.get("type") in ("interval_done", "trace_done", "done")
        logs = [log["lines"] for log in self.read_logs(task)]
        if task == "entry":
            logs += [[line for line in log["lines"] if line.get("type") == "trace_done" or entry_search(line.get("entry"))]
                     for log in self.read_logs("activity") if with_entry(log)]
        return not logs or any(mine(line) for lines in logs for line in lines)

    # Rapport d'extraction
    def write_collection(self, report: dict) -> None:
        for entry in report["sources"]:
            if entry["status"] not in STATUSES:
                raise ValueError(f"statut inconnu : {entry['status']}")
        self.write_tool("collection.json", report)

    def forget_collection(self) -> None:
        """Première collecte retirée avant d'avoir rien lu du compte : le dossier redevient jamais collecté. La page
        des licences reste dans raw/, qui n'en dit rien."""
        for path in (self.collection_path, self.backup_dir / "collection.json"):
            path.unlink(missing_ok=True)

    def read_collection(self) -> dict | None:
        return self._read("collection.json")

    def shown_sources(self) -> dict[str, dict]:
        """Entrée à afficher de chaque source : sa dernière lecture finie ; sans aucune, sa dernière tentative
       ."""
        return {e["source_id"]: shown_entry(e) for e in (self.read_collection() or {}).get("sources") or []}

    def signins_read(self) -> bool:
        """Les connexions, avec leur partie de l'audit unifié, ont au moins une lecture finie."""
        return signins_finished({e["source_id"]: e for e in (self.read_collection() or {}).get("sources") or []})

    def collected_period(self) -> dict | None:
        """{from_utc, to_utc} des connexions affichées ; sans aucune lecture finie, de la dernière collecte ; None sans
        collecte, ou si elle ne l'a pas enregistrée."""
        period = None
        if self.signins_read():
            period = (self.shown_sources().get("signins") or {}).get("period")
        period = period or (self.read_collection() or {}).get("period")
        return {k: period[k] for k in ("from_utc", "to_utc")} if period else None

    # --- Prolongation ---
    def extendable(self) -> bool:
        """Les dates du dossier peuvent changer : connexions lues au moins une fois sur une période enregistrée, et aucune collecte arrêtée, qui se
        reprend d'abord."""
        return self.signins_read() and self.collected_period() is not None and not self.collection_unfinished()

    def set_bounds(self, bounds: dict | None) -> None:
        """Bornes du dossier après une prolongation, {from_utc, to_utc} ; None garde le sens qu'elle a à la création."""
        if bounds and any(getattr(self.info, k) != bounds[k] for k in ("from_utc", "to_utc")):
            self.info = replace(self.info, from_utc=bounds["from_utc"], to_utc=bounds["to_utc"])
            self.write_tool(CASE_FILE, asdict(self.info))

    def settle_period(self) -> None:
        """case.json est écrit après collection.json : un arrêt entre les deux, ou un fichier tenu, laisserait deux périodes. Le
        rapport, qui dit ce que les connexions ont lu, a raison."""
        bounds = (self.shown_sources().get("signins") or {}).get("case_bounds") if self.signins_read() else None
        if bounds and any(getattr(self.info, k) != bounds[k] for k in ("from_utc", "to_utc")) and not self.is_locked():
            try:
                self.set_bounds(bounds)
            except ToolFileError:  # tenu : l'ouverture suivante l'écrira
                pass

    def period_unfinished(self) -> bool:
        """La période n'est que celle demandée par une collecte arrêtée : aucune lecture des connexions n'est finie."""
        return self.collection_unfinished() and (self.stopped_by_an_old_version() or not self.signins_read())

    def collection_unfinished(self) -> bool:
        """La dernière collecte complète n'est pas allée au bout, et aucune reprise ne l'a finie : arrêtée, ou encore en
        cours, ce que dit le verrou. Un rattrapage d'une version précédente n'y change rien, terminé ou arrêté."""
        report = self.read_collection() or {}
        if runs := collection_runs(report):  # aucun « full » : dossier collecté avant la clé runs, puis rattrapé
            full = [r for r in runs if r.get("mode") != "failed_only"]
            return bool(full) and not full[-1].get("finished_utc")
        return "finished_utc" in report and not report["finished_utc"]

    def stopped_by_an_old_version(self) -> bool:
        """Collecte arrêtée avant que l'outil ne garde la lecture précédente de chaque source : la base montre celle d'avant,
        et n'est refaite qu'à la fin de la reprise."""
        if not self.collection_unfinished():
            return False
        report = self.read_collection() or {}
        full = [r for r in collection_runs(report) if r.get("mode") in ("full", "extend", "select")]
        return bool(report.get("stopped_by_an_old_version")) or not full or "format" not in full[-1]

    # Rapport de l'extraction d'activité
    def write_activity(self, report: dict) -> None:
        for extraction in report["extractions"]:
            for interval in extraction["intervals"]:
                if interval["status"] not in STATUSES:
                    raise ValueError(f"statut inconnu : {interval['status']}")
        self.write_tool("activity.json", report)

    def read_activity(self) -> dict | None:
        return self._read("activity.json")

    # Rapport de l'extraction du point d'entrée
    def write_entry(self, report: dict) -> None:
        for extraction in report["extractions"]:
            statuses = [i["status"] for i in extraction["intervals"]] + [extraction["trace"]["status"]]
            for status in statuses:
                if status not in STATUSES:
                    raise ValueError(f"statut inconnu : {status}")
        self.write_tool("entry.json", report)

    def read_entry(self) -> dict | None:
        return self._read("entry.json")

    # Rapport de la recherche des fichiers partagés
    def write_shared(self, report: dict) -> None:
        for extraction in report["extractions"]:
            if extraction["status"] not in STATUSES:
                raise ValueError(f"statut inconnu : {extraction['status']}")
        self.write_tool("shared.json", report)

    def read_shared(self) -> dict | None:
        return self._read("shared.json")

    # Rapport des recherches par application
    def write_applications(self, report: dict) -> None:
        for extraction in report["extractions"]:
            for interval in extraction["intervals"]:
                if interval["status"] not in STATUSES:
                    raise ValueError(f"statut inconnu : {interval['status']}")
        self.write_tool("applications.json", report)

    def read_applications(self) -> dict | None:
        return self._read("applications.json")

    # Compte choisi quand l'adresse du dossier n'est à personne
    def write_identity(self, choice: dict) -> None:
        self.write_tool("identity.json", choice)

    def read_identity(self) -> dict | None:
        return self._read("identity.json")


UNFINISHED = "collecte non terminée"


def shown_entry(entry: dict) -> dict:
    """last_read : dernière lecture finie d'une source dont la dernière tentative ne l'est pas."""
    return entry.get("last_read") or entry


def finished_entry(entry: dict | None) -> dict | None:
    """Dernière lecture finie que porte une entrée, ou None."""
    if entry is None:
        return None
    return entry.get("last_read") or (entry if entry["status"] in FINISHED else None)


def signins_finished(entries: dict[str, dict]) -> bool:
    """Les connexions Entra et la partie de l'audit unifié qui les complète sont une seule lecture."""
    signins, ual = entries.get("signins"), entries.get("ual")
    if signins is None:
        return False
    return bool(signins.get("last_read")) or signins["status"] in FINISHED and (
        ual is None or ual["status"] in (*FINISHED, "not_requested"))


def collection_chain(report: dict | None) -> list[dict]:
    """Dernière collecte complète et les reprises qui la continuent."""
    runs = [r for r in collection_runs(report) if r.get("mode") != "failed_only"]
    start = max((i for i, r in enumerate(runs) if r.get("mode") != "resume"), default=0)
    return runs[start:]


def collection_runs(report: dict | None) -> list[dict]:
    """Lancements de la collecte (clé runs de collection.json), du plus ancien au plus récent.

    Un collection.json écrit avant cette clé n'a aucun lancement : seuls comptent
    les dossiers collectés depuis (décision du 2026-11-02).
    """
    return list((report or {}).get("runs") or [])


def with_entry(log: dict | None) -> bool:
    """Ce journal est celui d'un lancement qui extrayait l'activité et le point d'entrée."""
    return any(line.get("text") == WITH_ENTRY for line in (log or {}).get("lines") or [])


def entry_search(interval: dict | None) -> bool:
    """Cet intervalle d'un rapport ou d'un journal est une recherche du point d'entrée."""
    return ENTRY_SEARCH in ((interval or {}).get("display_name") or "")


def _log_order(name: str) -> tuple[str, int]:
    """Ordre d'un journal : son run, puis son rang dans la même seconde (collect-<run>-2.jsonl après collect-<run>.jsonl)."""
    m = re.search(r"-(\d{8}T\d{6}Z)(?:-(\d+))?\.jsonl$", name)
    return (m.group(1), int(m.group(2) or 1)) if m else ("", 0)


# Fichiers de l'outil déjà lus sans erreur : chemin → (date, taille).
_READABLE: dict[str, tuple[int, int]] = {}


def _temporary(path: Path) -> Path:
    """Fichier écrit avant de prendre la place de path ; propre à ce fil : deux programmes n'écrivent jamais le même."""
    return path.with_name(f"{path.name}.{os.getpid()}-{threading.get_ident()}.tmp")


def write_atomic(path: Path, body: bytes, wait: float | None = None) -> None:
    """wait : attente, au lieu de celle de patiently, quand path est tenu par un autre programme."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = _temporary(path)
    tmp.write_bytes(body)

    def replace() -> None:
        with file_lock(path):
            os.replace(tmp, path)

    try:
        patiently(replace, wait=wait)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise


def _write_json_atomic(path: Path, data, wait: float | None = None) -> None:
    write_atomic(path, json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"), wait)


def write_with_backup(root: Path, rel: str, text: str) -> None:
    """Écrit root/rel, puis sa copie de secours ; une copie refusée est refaite à l'ouverture suivante."""
    body = text.encode("utf-8")
    try:
        write_atomic(root / rel, body)
    except PermissionError:
        raise ToolFileError(rel, BLOCKED) from None
    try:
        write_atomic(root / BACKUP_DIR / rel, body, wait=0.2)
    except OSError:
        pass


def _was_a_case(root: Path) -> bool:
    """Répertoire sans case.json, où un dossier d'enquête a existé."""
    return root.is_dir() and any((root / rel).exists() for rel in (f"{BACKUP_DIR}/{CASE_FILE}", *TOOL_FILES))


def create_case(
    cases_root: Path,
    tenant: str,
    upn: str,
    from_utc: str | None,
    to_utc: str | None,
    now: datetime | None = None,
) -> Case:
    """Crée cases/<case_id>/ et case.json.

    Refuse une période dont le début précède la plus longue rétention connue
    (UAL, lue dans sources.yaml) : aucune source ne pourrait la couvrir.
    Refuse aussi une fin postérieure à maintenant.
    Sans --from, la période maximale est résolue à chaque collecte ; sans --to,
    la fin est l'heure de la collecte.
    """
    now = now or utcnow()
    start = end = None
    if from_utc is not None:
        start = parse_utc(from_utc, assume_utc=False) if _has_tz(from_utc) else None
        if start is None:
            raise CaseError("--from et --to doivent porter un fuseau explicite (ex. 2026-01-01T00:00:00Z)")
    if to_utc is not None:
        end = parse_utc(to_utc, assume_utc=False) if _has_tz(to_utc) else None
        if end is None:
            raise CaseError("--from et --to doivent porter un fuseau explicite (ex. 2026-01-01T00:00:00Z)")
    if end is not None and end > now:
        # Le dossier affirmerait couvrir des heures que rien n'a lues.
        raise CaseError(f"la fin de période ({to_iso(end)}) est postérieure à maintenant ({to_iso(now)}) : "
                        "la laisser vide, ce sera l'heure de la collecte")
    if start is not None and end is not None and start >= end:
        raise CaseError("--from doit précéder --to")
    if start is not None:
        max_days = sources_mod.max_known_retention_days()
        oldest = now - timedelta(days=max_days)
        if start < oldest:
            raise CaseError(
                f"le début de période ({to_iso(start)}) est antérieur à la plus longue rétention "
                f"connue des sources ({max_days} jours, soit {to_iso(oldest)})"
            )
        if end is None and start > now:
            raise CaseError(f"--from ({to_iso(start)}) est postérieur à maintenant ({to_iso(now)})")
    elif end is not None:
        n = sources_mod.max_period_days()
        window_start = now - timedelta(days=n)
        if end < window_start:
            raise CaseError(
                f"--to ({to_iso(end)}) est antérieur au début de la période maximale "
                f"({n} jours, soit {to_iso(window_start)}) : la fenêtre serait vide"
            )
    if "@" not in upn:
        raise CaseError(f"UPN invalide : {upn!r}")

    case_id = f"case-{now.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"
    root = Path(cases_root) / case_id
    root.mkdir(parents=True, exist_ok=False)
    info = CaseInfo(
        case_id=case_id,
        tenant=tenant.strip().lower(),
        upn=upn.strip().lower(),
        from_utc=None if start is None else to_iso(start),
        to_utc=None if end is None else to_iso(end),
        created_utc=to_iso(now),
    )
    write_with_backup(root, CASE_FILE, json.dumps(asdict(info), ensure_ascii=False, indent=2))
    return Case(root)


def extended_period(case: Case, from_utc: str | None, to_utc: str | None, now: datetime) -> dict:
    """Nouvelles dates d'un dossier : {"period", "bounds"}. bounds : ce que case.json dira ; None y
    garde son sens, la période maximale ou l'heure de la collecte.

    from_utc None : début non modifié. to_utc None : maintenant. Une heure dans la minute de la borne actuelle vaut cette borne, la
    saisie n'ayant pas de secondes. CaseError, dans les mots du formulaire, pour une période qui se réduit.
    """
    if not case.extendable():
        raise CaseError("Les dates de ce dossier ne se changent pas : ses connexions n'ont pas encore été lues, ou leur période n'est pas connue.")
    current = {k: parse_utc(v) for k, v in case.collected_period().items()}
    try:
        start, end = (None if v is None else parse_utc(v, assume_utc=False) for v in (from_utc, to_utc))
    except ValueError:
        raise CaseError("Date ou heure incomplète.") from None

    def said(at: datetime) -> str:
        return f"{to_iso(at).replace('T', ' ').replace('Z', '')} UTC"

    def same(at: datetime | None, key: str) -> bool:
        return at is not None and at.replace(second=0, microsecond=0) == current[key].replace(second=0, microsecond=0)

    bounds = {"from_utc": case.info.from_utc, "to_utc": case.info.to_utc}
    if start is None or same(start, "from_utc"):
        start = current["from_utc"]
    else:
        if start > current["from_utc"]:
            raise CaseError(f"Le début ({said(start)}) est postérieur au début actuel ({said(current['from_utc'])}) : une période ne se réduit pas.")
        kept = sources_mod.max_known_retention_days()
        if start.date() < (now - timedelta(days=kept)).date():
            raise CaseError(f"Le début ({said(start)}) est trop ancien : aucune source ne garde plus de {kept} jours.")
        bounds["from_utc"] = to_iso(start)
    if same(end, "to_utc"):
        end = current["to_utc"]
    elif end is None:
        end, bounds["to_utc"] = max(now, current["to_utc"]), None
    else:
        if end < current["to_utc"]:
            raise CaseError(f"La fin ({said(end)}) est antérieure à la fin actuelle ({said(current['to_utc'])}) : une période ne se réduit pas.")
        if end > now:
            raise CaseError(f"La fin ({said(end)}) est postérieure à maintenant : la laisser vide, ce sera l'heure de la collecte.")
        bounds["to_utc"] = to_iso(end)
    return {"period": {"mode": "fixed", "from_utc": to_iso(start), "to_utc": to_iso(end)}, "bounds": bounds}


def _has_tz(value: str) -> bool:
    try:
        parse_utc(value, assume_utc=False)
        return True
    except ValueError:
        return False


def open_case(cases_root: Path, case_id: str) -> Case:
    if not CASE_ID_RE.match(case_id):
        raise CaseError(f"identifiant de dossier invalide : {case_id!r}")
    case = Case(Path(cases_root) / case_id)
    from . import integrity  # integrity importe ce module

    case.lift_abandoned_lock()
    case.settle_period()
    integrity.ensure_backups(case)
    return case


def list_cases(cases_root: Path) -> list[Case]:
    """Dossiers qui s'ouvrent, sans leur verrou s'il est abandonné ; unopenable_cases donne les autres."""
    found = [c for c in all_cases(cases_root) if isinstance(c, Case)]
    for case in found:
        case.lift_abandoned_lock()
        case.settle_period()
    return found


def unopenable_cases(cases_root: Path) -> list[dict]:
    """[{"case_id", "file", "reason"}] des dossiers dont case.json est illisible, sous le nom de leur répertoire."""
    return [c for c in all_cases(cases_root) if isinstance(c, dict)]


def all_cases(cases_root: Path) -> list[Case | dict]:
    root = Path(cases_root)
    if not root.exists():
        return []
    out: list[Case | dict] = []
    for child in sorted(p for p in root.iterdir() if p.is_dir()):
        try:
            out.append(Case(child))
        except ToolFileError as exc:
            out.append({"case_id": child.name, "file": exc.rel, "reason": exc.reason})
        except CaseError:  # répertoire qui n'est pas un dossier d'enquête
            continue
    return out
