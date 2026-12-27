"""De quoi savoir, sans rien relire, qu'une tâche d'un dossier a commencé, fini, ou mis des données dans la base
.

Lu toutes les deux secondes par les pages ouvertes : ni état des étapes, ni mise à jour de la base, ni verrou levé. Le navigateur
compare des valeurs qui changent, et non « en cours » ou « libre » : une tâche plus courte que l'intervalle se voit aussi.
"""

from __future__ import annotations

import json
from collections.abc import Collection
from pathlib import Path

from . import integrity
from .case import TASK_LABELS, Case

# Tâches qui écrivent un journal, dont celle qui n'a pas de verrou (Have I Been Pwned) n'est pas.
TASKS = tuple(t for t in TASK_LABELS if t != "files")
_TAILS: dict[str, tuple[tuple[int, int], dict]] = {}  # journal → (date, taille), ce qu'il dit


def _told(path: Path) -> dict | None:
    """{"state", "refreshed", "what"} d'un journal : son issue (None sans fin écrite), et ses mises à jour de la base."""
    try:
        st = path.stat()
        key, stamp = str(path), (st.st_mtime_ns, st.st_size)
        if (known := _TAILS.get(key)) and known[0] == stamp:
            return known[1]
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:  # pris à l'instant : le passage suivant le lira
        return None
    out = {"state": None, "refreshed": 0, "what": None}
    for raw in lines:
        if '"refreshed"' not in raw and '"end"' not in raw:
            continue
        try:
            line = json.loads(raw)
        except ValueError:  # ligne tronquée par un arrêt brutal
            continue
        if line.get("type") == "refreshed":
            out["refreshed"], out["what"] = out["refreshed"] + 1, line.get("what")
        elif line.get("type") == "end":
            out["state"] = line.get("state")
    _TAILS[key] = (stamp, out)
    return out


def of(case: Case, running: Collection[str] = ()) -> dict:
    """{"task", "log", "refreshed", "what", "ended", "built"} : tâche en cours, son journal et le nombre de fois où elle a mis la
    base à jour ; dernière tâche finie {"log", "task", "state", "at"} ; repère de la base, pour une mise à jour sans journal."""
    now = integrity.now_running(case, running)
    try:
        taken = case.lock_path.stat().st_mtime_ns
    except OSError:
        taken = None
    task = next((t for t in TASK_LABELS if t in now), None)
    logs = []
    for path in case.logs_dir.glob("*.jsonl") if case.logs_dir.is_dir() else ():
        kind = path.name.split("-", 1)[0]
        if kind in TASKS and (told := _told(path)):
            logs.append((path.stat().st_mtime_ns, path.name, kind, told))
    logs.sort(reverse=True)
    out = {"task": task, "log": None, "refreshed": 0, "what": None, "ended": None, "built": _built(case)}
    for at, name, kind, told in logs:
        if kind == task and out["log"] is None and taken is not None and at >= taken:
            # Son journal, fin écrite ou non : le dossier n'est pas encore rendu.
            out |= {"log": name, "refreshed": told["refreshed"], "what": told["what"]}
        elif kind == task and taken is None:  # pas encore verrouillé, ou tout juste rendu : le regard suivant tranchera
            continue
        elif out["ended"] is None:
            out["ended"] = {"log": name, "task": kind, "state": told["state"] or "interrupted", "at": at / 1e6}
    return out


def _built(case: Case) -> int | None:
    """Repère de la dernière base écrite, None tant qu'elle attend une mise à jour. Pas la date du fichier de la base : une case
    cochée la change aussi."""
    try:
        stamp = (case.root / integrity.FILE).stat().st_mtime_ns
    except OSError:
        return None
    return None if integrity.read(case)["db"]["stale"] else stamp
