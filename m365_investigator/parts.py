"""Parties lues d'une source datée, et ce qui en manque.

Une source datée se lit en plusieurs fois : à la première collecte, puis à chaque prolongation ou recollecte. Dans collection.json, son
entrée porte « parts », ses lectures finies : lancement, API, statut, nombre, raison, période disponible (from_utc, to_utc) et
début demandé (asked_from_utc), plus ancien que from_utc quand Microsoft n'avait plus tout. L'entrée elle-même parle de l'ensemble.
Sans cette clé (dossier d'une version précédente), l'entrée est sa seule partie ; rien n'est réécrit pour l'y mettre.

Les connexions et leur partie de l'audit unifié sont une seule lecture : ce qui en manque se calcule sur « signins ».
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime, timedelta

from .case import collection_runs, finished_entry, shown_entry, signins_finished
from .timeutil import parse_utc, run_order, to_iso

# Un événement peut arriver chez Microsoft après la lecture de son heure : quand la fin avance, la lecture repart d'un peu avant.
OVERLAP = timedelta(hours=6)
PAIR = ("signins", "ual")
_KEPT = ("run", "api_used", "status", "event_count", "reason", "from_utc", "to_utc", "operations", "discarded", "unidentified", "other_accounts")
_DATA = ("empty", "collected", "partial_retention", "fallback_used", "incomplete")  # du plus sain au plus grave
_CLEAN = ("empty", "collected")
_ASKED = re.compile(r"période demandée depuis (\S+?Z)")  # collect._retention_status

Interval = tuple[datetime, datetime]


def part(entry: dict, asked_from_utc: str | None) -> dict:
    """Partie que donne l'entrée d'une lecture finie."""
    return {**{k: entry[k] for k in _KEPT if k in entry}, "asked_from_utc": asked_from_utc}


def _legacy(entry: dict, recorded: bool) -> dict:
    """Entrée d'une version précédente, tenue pour sa seule partie. recorded : la période de sa collecte est enregistrée."""
    asked = _ASKED.search(entry.get("reason") or "")
    start = (entry.get("period") or {}).get("from_utc") or (asked[1] if asked else entry.get("from_utc"))
    return part(entry, start if recorded else None)


def of(report: dict | None, sid: str) -> list[dict]:
    """Parties lues d'une source, de la plus ancienne lecture à la plus récente."""
    report = report or {}
    entries = {e["source_id"]: e for e in report.get("sources") or []}
    entry = entries.get(sid)
    if sid in PAIR:
        if not signins_finished(entries):
            return []
        entry = entry and shown_entry(entry)
        if entry is None or entry["status"] not in _DATA:
            return []
        if sid == "ual" and "parts" not in entry and not entry.get("operations") and shown_entry(entries["signins"]).get("api_used") != "fallback":
            return []  # audit unifié d'une version précédente, qui ne servait pas aux connexions
    else:
        entry = finished_entry(entry)
    if entry is None:
        return _launched(report, sid) if sid == "ual_persistence" else []
    if "parts" in entry:
        return sorted(entry["parts"], key=lambda p: run_order(p["run"]))
    return [_legacy(entry, sid != "signins" or bool(entry.get("period") or report.get("period")))]


def _launched(report: dict, sid: str) -> list[dict]:
    """Une collecte d'une version précédente, sans persistance, a remplacé l'entrée par « non demandé » : les lancements s'en
    souviennent."""
    found = [finished_entry(e) for r in collection_runs(report) for e in r.get("sources") or [] if e["source_id"] == sid]
    return [_legacy(e, True) for e in found if e]


def asked(p: dict) -> Interval | None:
    """Période demandée par une partie ; None quand elle n'a pas été enregistrée."""
    return (parse_utc(p["asked_from_utc"]), parse_utc(p["to_utc"])) if p.get("asked_from_utc") and p.get("to_utc") else None


def union(intervals: list[Interval]) -> list[Interval]:
    out: list[Interval] = []
    for a, b in sorted(intervals):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def outside(whole: Interval, known: list[Interval]) -> list[Interval]:
    """Ce que whole a et que known n'a pas."""
    out, cursor = [], whole[0]
    for a, b in union(known):
        if a > cursor and cursor < whole[1]:
            out.append((cursor, min(a, whole[1])))
        cursor = max(cursor, b)
    return out + ([(cursor, whole[1])] if cursor < whole[1] else [])


def _of_parts(found: list[dict]) -> list[Interval]:
    return union([i for p in found if (i := asked(p))])


def covered(report: dict | None, sid: str) -> list[Interval]:
    """Périodes que les lectures finies d'une source ont demandées."""
    return _of_parts(of(report, sid))


def _bounds(period: dict) -> Interval:
    return parse_utc(period["from_utc"]), parse_utc(period["to_utc"])


def _iso(intervals: list[Interval]) -> list[tuple[str, str]]:
    return [(to_iso(a), to_iso(b)) for a, b in intervals]


def missing(report: dict | None, sid: str, period: dict) -> list[tuple[str, str]]:
    """Ce que cette période contient et qu'aucune lecture n'a demandé ; à la suite d'une lecture, repris un peu avant sa fin."""
    return after(_bounds(period), covered(report, sid))


def after(whole: Interval, known: list[Interval]) -> list[tuple[str, str]]:
    """Ce que whole a et que known, réuni, n'a pas ; à la suite d'une lecture, repris un peu avant sa fin."""
    ends = {b for _, b in known}
    return _iso([(max(whole[0], a - OVERLAP) if a in ends else a, b) for a, b in outside(whole, known)])


def again(report: dict | None, sid: str, period: dict, oldest: datetime | None) -> list[tuple[str, str]]:
    """Ce que relire une source en entier demande : toute la période, sauf ce qui est plus ancien que oldest, que la source n'a plus, et déjà
    lu."""
    whole = _bounds(period)
    gone = [] if oldest is None else [(a, min(b, oldest)) for a, b in covered(report, sid) if a < oldest]
    return _iso(outside(whole, gone))


# --- Ce que dit l'ensemble -------------------------------------------------------------------------------------------------

def _available(p: dict) -> Interval:
    return parse_utc(p["from_utc"]), parse_utc(p["to_utc"])


def _healed(p: dict, others: list[dict]) -> dict:
    """La partie telle qu'elle compte encore : un défaut qu'une autre lecture a comblé n'en est plus un."""
    span = asked(p) or _available(p)
    clean = [asked(o) or _available(o) for o in others if o["status"] in _CLEAN]
    if p["status"] not in _CLEAN and not outside(span, clean):
        return {**p, "status": "collected", "reason": None}
    lost = (span[0], min(_available(p)))  # ce que Microsoft n'avait plus
    if p["status"] == "partial_retention" and lost[0] < lost[1] and not outside(lost, [_available(o) for o in others if o["status"] != "incomplete"]):
        return {**p, "status": "collected", "reason": None}
    return p


def merged(found: list[dict]) -> dict:
    """Statut, API, période et raison d'une source pour toutes ses parties."""
    shown = [_healed(p, [o for o in found if o is not p]) for p in found]
    reasons = [p.get("reason") for p in shown]
    if len(set(reasons)) == 1:
        reason = reasons[0]
    else:
        # Rien de disponible : la phrase donne la période demandée.
        said = [(p["from_utc"] if p["from_utc"] < p["to_utc"] else p["asked_from_utc"] or p["from_utc"], p) for p in shown if p.get("reason")]
        reason = " ".join(f"Du {start} au {p['to_utc']} : {p['reason']}" for start, p in sorted(said, key=lambda s: (s[0], s[1]["to_utc"])))
    apis = {p["api_used"] for p in shown}
    return {"status": max((p["status"] for p in shown), key=_DATA.index), "api_used": apis.pop() if len(apis) == 1 else "fallback",
            "from_utc": min(p["from_utc"] for p in found), "to_utc": max(p["to_utc"] for p in found), "reason": reason}


def discarded(found: list[dict]) -> dict[str, int]:
    """Commandes écartées par le tri d'une recherche du tenant, pour toutes ses parties. Une partie relue depuis en entier ne compte plus."""
    out, seen = {"discarded": 0, "unidentified": 0}, []
    for p in reversed(found):
        span = asked(p) or _available(p)
        if outside(span, seen) or not seen:
            for key in out:
                out[key] += p.get(key) or 0
        seen = union([*seen, span])
    return out


def together(found: list[dict], entry: dict, count: Callable[[], int]) -> dict:
    """Entrée d'une source après une lecture finie : entry, celle du lancement, parle de toutes les parties. count : nombre
    d'éléments distincts, compté seulement s'il y en a plusieurs."""
    out = {k: v for k, v in entry.items() if k != "last_read"} | {"parts": found}
    if len(found) < 2:
        return out
    return out | merged(found) | {"event_count": count()} | (discarded(found) if "discarded" in entry else {})
