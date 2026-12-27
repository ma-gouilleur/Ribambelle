"""Détail des appels d'un lancement.

Un fichier par lancement, logs/calls/<nom de son journal> : une ligne JSON par requête à Microsoft Graph ou commande Exchange,
écrite au fil de l'eau. Hors des journaux : /logs et le suivi des tâches les renverraient en entier. Les vérifications de l'état
d'une même recherche Purview récrivent une seule attente : chacune ajoute sa ligne, avec le même numéro, et la dernière compte ; un
arrêt brutal n'en perd donc aucune. Plusieurs lectures partent à la fois : une ligne s'écrit à la réponse, et porte le rang de son départ
(order), qui remet les appels dans l'ordre à la lecture.

Aucun jeton n'y entre : une requête n'y laisse que son adresse et ses filtres, une commande que ses paramètres.
"""

from __future__ import annotations

import errno
import json
import re
import threading
from collections.abc import Callable, Collection
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

import httpx

from .case import BLOCKED, INVALID, Case, patiently
from .timeutil import parse_utc, to_iso, utcnow

TASKS = ("collect", "activity", "entry", "shared", "applications")  # tâches faites chez Microsoft
FOLDER = "calls"
NAME_RE = re.compile(rf"(?:{'|'.join(TASKS)})-\d{{8}}T\d{{6}}Z(?:-\d+)?\.jsonl")
INCOMPLETE = "Détail des appels incomplet : écriture impossible"
GRAPH, PURVIEW, EXCHANGE = "Graph", "Purview", "Exchange"
_SEARCHES = "/security/auditLog/queries"
_OK, _FAILED = "réussi", "en échec"
_GUIDS = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)
COLUMNS = ["ts_utc", "end_utc", "service", "request", "filters", "response", "message", "duration_s", "event_count"]


def path_of(case: Case, log: str) -> Path:
    return case.logs_dir / FOLDER / log


def _filters(url: httpx.URL, body: dict | None) -> dict:
    """Filtres d'une requête, sans le code de reprise de Microsoft."""
    if body is not None:
        return {k: v for k, v in body.items() if not k.startswith("@")}
    return {k: v for k, v in url.params.multi_items() if k.lower() not in ("$skiptoken", "$skip")}


def _count(data) -> int | None:
    if not isinstance(data, dict):
        return None
    return len(data["value"]) if isinstance(data.get("value"), list) else 1


class CallLog:
    """Écrit le détail d'un lancement. Sans open(), rien n'est écrit (tests, tâche refusée). say : dit une fois dans le journal
    que le détail est incomplet ; la tâche continue."""

    def __init__(self):
        self.log: str | None = None  # nom du journal du même lancement
        self._path: Path | None = None
        self._say: Callable[[str], None] = lambda text: None
        self._broken = False
        self._guard = threading.RLock()
        self._discreet = threading.local()
        self._departures = 0
        self._waits: dict[str, dict] = {}  # une par recherche : deux recherches créées ensemble s'attendent l'une après l'autre
        self._command: dict | None = None  # commande Exchange dont la fin n'est pas arrivée

    def open(self, case: Case, log: str, say: Callable[[str], None]) -> None:
        self.log, self._path, self._say = log, path_of(case, log), say
        self._write(None)

    @contextmanager
    def discreet(self):
        """Le temps du bloc, les requêtes ne laissent ni identifiant, ni filtre, ni message de Microsoft : elles peuvent concerner d'autres personnes
        que le compte enquêté."""
        self._discreet.on = True
        try:
            yield
        finally:
            self._discreet.on = False

    def depart(self) -> int:
        """Rang d'un appel qui part."""
        with self._guard:
            self._departures += 1
            return self._departures

    def _write(self, line: dict | None) -> None:
        """line None : crée le fichier, vide."""
        if self._path is None:
            return
        with self._guard:
            self._append(line)

    def _append(self, line: dict | None) -> None:
        body = b"" if line is None else json.dumps(line, ensure_ascii=False, default=str).encode("utf-8") + b"\n"

        def append() -> None:
            with open(self._path, "ab") as fh:
                fh.write(body)
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            patiently(append, wait=0.0 if self._broken else 0.2)  # un antivirus ne le tient qu'un instant
        except OSError as exc:
            if not self._broken:
                self._broken = True
                reason = BLOCKED if isinstance(exc, PermissionError) else "disque plein" if exc.errno == errno.ENOSPC else "fichier refusé par Windows"
                self._say(f"{INCOMPLETE} ({reason}).")

    # --- Graph et Purview ---------------------------------------------------------------------------------------------------
    def waiting(self, name: str, query: str) -> None:
        """Les vérifications de cette recherche sont une même attente, quel que soit ce qui se lit entre elles."""
        with self._guard:
            if query not in self._waits:
                self._waits[query] = {"wait": len(self._waits) + 1, "service": PURVIEW, "search": name, "query": query, "ts_utc": None, "end_utc": None,
                                      "checks": 0, "states": [], "limit": None}

    def graph(self, method: str, url: str, body: dict | None, page: int, started: datetime, seconds: float,
              status: int | None = None, error: str | None = None, data=None, order: int | None = None) -> None:
        """Un essai d'une requête ; status None : sans réponse. page : rang dans un résultat, dont url est la première adresse ; order : depart()."""
        order = order or self.depart()
        at = httpx.URL(url)
        end = to_iso(started + timedelta(seconds=seconds))
        wait = self._waits.get(at.path.rpartition("/queries/")[2]) if _SEARCHES in at.path else None
        if wait and method == "GET" and status and status < 400:
            with self._guard:
                found = data if isinstance(data, dict) else {}
                state = found.get("status")
                wait.update(ts_utc=wait["ts_utc"] or to_iso(started), end_utc=end, checks=wait["checks"] + 1,
                            limit=found.get("isRecordCountLimitExceeded"), order=wait.get("order") or order)
                if wait["states"][-1:] != [state]:
                    wait["states"].append(state)
                self._write(wait)
            return
        quiet = getattr(self._discreet, "on", False)
        if quiet:
            error = error and error.partition(" : ")[0]
        self._write({"service": PURVIEW if _SEARCHES in at.path else GRAPH, "request": f"{method} {_GUIDS.sub('…', at.path) if quiet else at.path}",
                     "filters": {} if quiet else _filters(at, body),
                     "page": page, "ts_utc": to_iso(started), "end_utc": end, "seconds": round(seconds, 3), "response": status,
                     "message": error, "count": _count(data) if method == "GET" and status and status < 400 else None, "order": order})

    # --- Exchange -------------------------------------------------------------------------------------------------------------
    def exchange(self, msg: dict) -> bool:
        """Début ou fin d'une commande, annoncés par exo_session.ps1 (Invoke-Exo) ; faux pour tout autre message."""
        kind = msg.get("type")
        if kind == "command":
            self.unanswered()
            self._command = {"service": EXCHANGE, "request": msg.get("name"), "filters": msg.get("params") or {}, "page": msg.get("page") or 1,
                             "ts_utc": msg.get("at") or to_iso(utcnow()), "order": self.depart()}
        elif kind == "command_end" and self._command:
            line, self._command = self._command, None
            seconds = float(msg.get("seconds") or 0)
            self._write({**line, "end_utc": to_iso(parse_utc(line["ts_utc"]) + timedelta(seconds=seconds)), "seconds": seconds,
                         "response": _OK if msg.get("ok") else _FAILED, "message": msg.get("message"), "count": msg.get("count")})
        return kind in ("command", "command_end")

    def unanswered(self) -> None:
        """La session Exchange est finie : une commande commencée, coupée par « Arrêter », n'aura pas de réponse."""
        if line := self._command:
            self._command, now = None, utcnow()
            self._write({**line, "end_utc": to_iso(now), "seconds": max(0.0, round((now - parse_utc(line["ts_utc"])).total_seconds(), 3)),
                         "response": None, "message": None, "count": None})


# --- Lecture ------------------------------------------------------------------------------------------------------------------

def read(case: Case, log: dict) -> dict:
    """Détail d'un journal de Case.read_logs : {"recorded", "incomplete", "unreadable", "lines"}. recorded : faux pour un lancement
    d'avant ce changement ; une ligne coupée par un arrêt brutal, la dernière, ne compte pas."""
    incomplete = next((line["text"] for line in log["lines"] if str(line.get("text") or "").startswith(INCOMPLETE)), None)
    out = {"recorded": True, "incomplete": incomplete, "unreadable": None, "lines": []}
    try:
        body = patiently(path_of(case, log["file"]).read_bytes, wait=0.2)
    except FileNotFoundError:
        return {**out, "recorded": incomplete is not None}
    except PermissionError:
        return {**out, "unreadable": BLOCKED}
    except OSError:
        return {**out, "unreadable": "lecture impossible"}
    waits: dict[int, dict] = {}
    raw = body.decode("utf-8", errors="replace").split("\n")
    for n, text in enumerate(raw):
        if not text.strip():
            continue
        try:
            line = json.loads(text)
            line["ts_utc"], line["service"]
        except (ValueError, TypeError, KeyError):
            if n < len(raw) - 1:
                out["unreadable"] = INVALID
            continue
        if "wait" not in line:
            out["lines"].append(line)
        elif known := waits.get(line["wait"]):
            known.update(line)
        else:
            waits[line["wait"]] = line
            out["lines"].append(line)
    if all("order" in line for line in out["lines"]):  # un détail d'avant les lectures en parallèle garde l'ordre du fichier
        out["lines"].sort(key=lambda line: line["order"])
    return out


def ended_since(case: Case, tasks: Collection[str], command: str, since: datetime) -> list[datetime]:
    """Fin de chaque commande Exchange de ce nom, depuis since, dans les lancements de ces tâches ; une commande coupée par
    « Arrêter » compte."""
    found = []
    for task in tasks:
        for log in case.read_logs(task):  # du plus récent au plus ancien
            found += [parse_utc(line.get("end_utc") or line["ts_utc"]) for line in read(case, log)["lines"] if line.get("request") == command]
            if log["started_utc"] and parse_utc(log["started_utc"]) < since:
                break  # les précédents étaient finis avant lui
    return sorted(at for at in found if at >= since)


def _text(value) -> str:
    if isinstance(value, bool):
        return "oui" if value else "non"
    return ", ".join(_text(v) for v in value) if isinstance(value, (list, tuple)) else str(value)


def row(line: dict) -> dict:
    """Ligne du tableau « Détail des appels »."""
    base = {"ts_utc": line["ts_utc"], "end_utc": line.get("end_utc"), "service": line["service"]}
    if "wait" in line:
        n, limit = line["checks"], {True: "oui", False: "non"}.get(line.get("limit"), "non indiqué")
        states = ", ".join(str(s) for s in line["states"])
        return {**base, "request": f"attente de la recherche « {line['search']} » : {n} vérification{'s' if n > 1 else ''}, {states}",
                "filters": None, "response": f"limite de résultats dépassée : {limit}", "message": None,
                "duration_s": (parse_utc(line["end_utc"]) - parse_utc(line["ts_utc"])).total_seconds(), "event_count": None}
    response = line.get("response")
    return {**base, "request": line["request"] + (f", page {line['page']}" if (line.get("page") or 1) > 1 else ""),
            "filters": "\n".join(f"{k} : {_text(v)}" for k, v in (line.get("filters") or {}).items() if v is not None) or None,
            "response": "sans réponse" if response is None else str(response), "message": line.get("message"),
            "duration_s": line.get("seconds"), "event_count": line.get("count")}


def rows(found: dict) -> list[dict]:
    """Lignes d'un détail lu par read ; call : la ligne telle qu'enregistrée, pour sa copie masquée."""
    return [{**row(line), "item_key": f"call:{n}", "call": line} for n, line in enumerate(found["lines"])]


# --- Copie pour LLM ------------------------------------------------------------------------------------------------------
# Filtres qui nomment un compte, et ceux qui portent un identifiant : masqués d'après leur nom, comme les champs d'un JSON.
_ACCOUNTS = {"userprincipalnamefilters", "userids", "identity", "mailbox", "recipientaddress"}
_IDS = {"messageid"}


def masked(ps, line: dict) -> dict:
    """La même ligne, valeurs du client remplacées par leurs jetons (ps : anonymize.Pseudonymizer)."""
    def value(name: str, v):
        if isinstance(v, (list, tuple)):
            return [value(name, x) for x in v]
        if not isinstance(v, str):
            return v
        return ps.value("email", v) if name in _ACCOUNTS else ps.token("guid", v) if name in _IDS else ps.text(v, device_lines=False)

    out = dict(line)
    if "wait" in line:
        return {**out, "search": ps.text(line["search"])}
    found = re.sub(r"(?<=/queries/)[^/?\s]+", lambda m: ps.token("guid", m[0]), line["request"] or "")
    return {**out, "request": ps.text(found), "filters": {k: value(k.lower(), v) for k, v in (line.get("filters") or {}).items()},
            "message": ps.text(line["message"]) if line.get("message") else None}
