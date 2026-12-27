"""« Lancements » de 1 Collecte : une entrée par tâche confirmée et partie.

Seule fonction qui les assemble : la page, les exports et les copies la lisent. Un lancement est dans un journal, dans un rapport
(collection.json, activity.json, entry.json, shared.json), ou dans les deux : le rapport donne alors le nom de son journal (log),
sinon le même lancement a le même numéro. Rien n'est déduit pour un lancement d'avant ce changement : ce qui n'a pas été gardé est
nommé dans missing.
"""

from __future__ import annotations

from collections.abc import Callable, Collection

from . import calls
from . import lines as lines_mod
from .case import Case, _log_order, collection_runs, entry_search, with_entry
from .geo_online import service_specs
from .stopping import TaskStopped
from .timeutil import run_iso

TASKS = ("collect", "activity", "entry", "shared", "applications", "geo", "hibp")
MODES = {"full": "Collecte complète", "failed_only": "Collecte, rattrapage des échecs", "resume": "Collecte, reprise",
         "extend": "Collecte, prolongation", "select": "Collecte, sélection"}
LABELS = {"collect": "Collecte", "activity": "Extraction de l'activité", "entry": "Extraction du point d'entrée",
          "shared": "Recherche des fichiers partagés", "applications": "Recherche par application", "geo": "Géolocalisation en ligne", "hibp": "Interrogation de Have I Been Pwned"}
OUTCOMES = {"done": "terminé", "stopped": "arrêté à votre demande", "killed": "arrêté en route", "error": "en erreur", "running": "en cours",
            "choice": "arrêté : compte à choisir"}
BOTH = "Extraction de l'activité et du point d'entrée"  # en un seul lancement
NOT_RECORDED = "non enregistré à ce lancement"
NOTHING_SENT = "base mise à jour, rien envoyé"
# Phrases du journal d'une tâche qui n'avait rien à demander (runner._base_only, runner.run_activity_extraction).
BASE_ONLY = "La base n'est pas à jour : construction de case.duckdb."
ALL_EXTRACTED = "Toutes les plages sont déjà extraites : aucune requête."
ALL_SEARCHED = "Toutes les plages sont déjà extraites et toutes les sessions déjà cherchées : aucune requête."
ALL_APPS_SEARCHED = "Déjà cherchées sur toute la période : aucune requête."
NO_CHANGES = "non vérifié pour une extraction ; ses recherches Purview sont listées"
HIBP_SENT = "adresse du compte envoyée à Have I Been Pwned"
COLUMNS = ["started_utc", "finished_utc", "task", "outcome", "reason", "account", "account_object_id", "application", "interactive_login_utc",
           "requested_scopes", "granted_scopes", "changes", "results", "searches", "sent"]
EXTRACTIONS = {"activity": Case.read_activity, "entry": Case.read_entry, "shared": Case.read_shared, "applications": Case.read_applications}


def auth_scopes(auth: dict | None) -> dict | None:
    """Permissions du jeton d'une connexion, marquées « déjà accordée » quand l'outil ne les a pas demandées."""
    if not auth:
        return None
    granted = auth.get("granted_scopes")
    requested = {s.lower() for s in auth.get("requested_scopes") or []}
    return {"granted_scopes": None if granted is None else [
        {"scope": s, "already_granted": s.lower() not in requested} for s in granted]}


def _entries(case: Case, task: str) -> dict[str, dict]:
    """{nom du journal: entrée du rapport} de cette tâche ; le nom est celui qu'il aurait, si le journal manque. L'extraction du point
    d'entrée d'un lancement commun porte le nom du journal de l'activité."""
    found = collection_runs(case.read_collection()) if task == "collect" else (
        (EXTRACTIONS[task](case) or {}).get("extractions") or [] if task in EXTRACTIONS else [])
    return {e.get("log") or f"{task}-{e['run']}.jsonl": e for e in found}


def _outcome(log: dict | None, entry: dict | None, live: bool) -> tuple[str, str | None]:
    """(issue, raison) ; live : le plus récent journal d'une tâche qui tourne."""
    last = log["lines"][-1] if log and log["lines"] else {}
    if last.get("type") == "end":
        state, text = last.get("state"), last.get("text")
        if state == "error" and str(text).startswith("KeyboardInterrupt"):  # Ctrl+C d'avant l'arrêt sur demande : coupée net
            return "killed", None
        return state, None if state == "choice" or state != "error" and text == str(TaskStopped()) else text
    if log is None and entry and entry.get("finished_utc"):
        return "done", None
    if log is None and entry and entry.get("stopped"):
        return "stopped", None
    return ("running" if live else "killed"), None


def _intervals(log: dict | None, entry: dict | None) -> list[dict]:
    """Intervalles demandés, avec leur issue ; status None : pas lu, la tâche s'est arrêtée avant. session : celle d'une recherche par
    session ; plusieurs recherches attendent alors à la fois, et ne finissent pas dans l'ordre où elles sont parties."""
    keys = ("n", "from_utc", "to_utc", "status", "api_used", "event_count", "reason", "display_name", "session", "app", "scope", "paths", "names", "refused_names", "other_accounts")
    of, named = ("session", "app", "from_utc", "to_utc"), ("scope", "names")
    if log is None:
        found = (entry or {}).get("intervals") or ([entry] if entry and "paths" in entry else [])
        return [{k: i.get(k) for k in keys} for i in found]
    out: list[dict] = []
    for line in log["lines"]:
        if line.get("type") == "interval_start":
            out.append({**dict.fromkeys(keys), **{k: line.get(k) for k in ("n", "display_name", *of, *named)}})
        elif line.get("type") == "interval_done" and out:
            entry = line["entry"]
            at = next((i for i, o in enumerate(out) if o["status"] is None and all(o[k] == entry.get(k) for k in of) and entry_search(o) == entry_search(entry)), -1)
            out[at] = {k: entry.get(k) for k in keys}
    return out


def _queries(case: Case, task: str, name: str, started: str, entry: dict | None, intervals: list[dict]) -> tuple[list[dict], bool]:
    """(recherches Purview créées par ce lancement, faux si le dossier ne dit pas lesquelles). Une recherche d'avant ce
    changement ne nomme pas son lancement : elle est à celui dont un intervalle porte son nom, s'il existait déjà."""
    known = (entry or {}).get("audit_queries") or [] if task == "collect" else (EXTRACTIONS[task](case) or {}).get("audit_queries") or []
    names = {i["display_name"] for i in intervals if i["display_name"]}
    mine = known if task == "collect" else [
        q for q in known if q.get("log") == name
        or not q.get("log") and q.get("displayName") in names and (q.get("created_utc") or started) >= started]
    unnamed = task != "collect" and any(i["status"] is None for i in intervals) and any(not q.get("log") for q in known)
    return [{"id": q.get("id"), "name": q.get("displayName"), "created_utc": q.get("created_utc"), "result": q.get("result")}
            for q in mine], not unnamed


def _sent(log: dict | None, task: str) -> str | None:
    """Ce qui est parti chez un service tiers ; None si le lancement ne l'a pas enregistré."""
    lines = log["lines"] if log else []
    if task == "hibp":
        said = [line for line in lines if line.get("type") == "hibp"]
        return None if not said else f"{HIBP_SENT} : {said[-1]['answer']}" if said[-1].get("answer") else f"{HIBP_SENT}, sans réponse"
    counts = next((line["sent"] for line in reversed(lines) if isinstance(line.get("sent"), dict)), None)
    if counts is None:
        return None
    specs, parts = service_specs(), []
    for service, n in counts.items():
        if n:
            unit = "" if parts else " IP envoyée" if n == 1 else " IP envoyées"
            parts.append(f"{n}{unit} à {specs.get(service, {}).get('label', service)}")
    return ", ".join(parts) or "aucune IP envoyée"


def _label(task: str, entry: dict) -> str:
    """Nom d'un lancement ; une sélection dit ses lignes."""
    mode = entry.get("mode")
    if mode == "failed_only" and "whole" in entry:  # un lancement d'avant l'étape de collecte garde son nom
        mode = "select"
    said = MODES.get(mode, LABELS[task])
    return f"{said} : {', '.join(lines_mod.names(entry))}" if mode == "select" else said


def _launch(case: Case, task: str, name: str, log: dict | None, entry: dict | None, live: bool, point: dict | None = None) -> dict:
    """point : l'extraction du point d'entrée du même lancement."""
    both, entry = bool(point) or task == "activity" and with_entry(log), entry or point
    lines = log["lines"] if log else []
    started = run_iso(name.removeprefix(f"{task}-"))
    outcome, reason = _outcome(log, entry, live)
    ended = lines[-1].get("ts_utc") if lines and lines[-1].get("type") == "end" else (entry or {}).get("finished_utc")
    out = {"task": task, "label": BOTH if both else _label(task, entry or {}), "mode": (entry or {}).get("mode"), "log": name if log else None,
           "started_utc": started, "finished_utc": ended, "outcome": outcome, "reason": reason, "nothing_sent": False, "missing": [],
           "auth": None, "auth_view": None, "period": None, "window": None, "intervals": [], "queries": [], "trace": None, "requested": None,
           "tenant_changes": None, "sources": None, "sent": None, "item_key": name}
    if outcome == "done" and any(str(line.get("text") or "").endswith((BASE_ONLY, ALL_EXTRACTED, ALL_SEARCHED, ALL_APPS_SEARCHED)) for line in lines):
        return {**out, "nothing_sent": True}
    if task not in calls.TASKS:
        out["sent"] = _sent(log, task)
        return {**out, "missing": [] if out["sent"] or outcome == "running" else ["sent"]}
    recorded = log is not None and calls.read(case, log)["recorded"]
    out["auth"] = (entry or {}).get("auth") or next((line["auth"] for line in lines if line.get("type") == "connection"), None)
    out["auth_view"] = auth_scopes(out["auth"])
    out["intervals"] = intervals = _intervals(log, entry) + (_intervals(None, point) if log is None and point is not entry else [])
    out["queries"], named = _queries(case, task, name, started, entry, intervals)
    if both:
        out["queries"] += _queries(case, "entry", name, started, point, [])[0]
        out["window"] = (point or {}).get("window")
        ranges = [i for i in intervals if not entry_search(i)]
    else:
        ranges = intervals
    if task == "entry" and (window := (entry or {}).get("window")):
        out["period"] = window
    elif ranges:
        out["period"] = {"from_utc": min(i["from_utc"] for i in ranges), "to_utc": max(i["to_utc"] for i in ranges)}
    if task == "entry" or both:
        out["trace"] = (point or entry or {}).get("trace") or next((line["trace"] for line in lines if line.get("type") == "trace_done"), None)
    if task == "collect":
        out.update({k: (entry or {}).get(k) for k in ("requested", "tenant_changes", "sources")})
    out["missing"] = [what for what, lost in (
        ("auth", task != "collect" and not recorded and out["auth"] is None), ("sources", task == "collect" and not recorded and out["sources"] is None),
        ("queries", not named), ("calls", not recorded)) if lost]
    return out


def _started(name: str) -> str | None:
    try:
        return run_iso(name.partition("-")[2])
    except ValueError:  # nom qui n'est pas une heure
        return None


def searched(case: Case, running: Collection[str] = ()) -> list[tuple[str, str, str | None, str | None, list[dict]]]:
    """[(tâche, issue, raison, début, intervalles)] des extractions, de la plus ancienne à la plus récente : le peu que les pages lisent à chaque affichage
    (periods). Un journal qui ne se lit pas laisse la place au rapport de son extraction."""
    other, out = case.elsewhere(), []
    points = _entries(case, "entry")
    for task in EXTRACTIONS:
        try:
            logs = {log["file"]: log for log in case.read_logs(task)}
        except (OSError, ValueError):  # tenu, ou coupé au milieu d'un caractère
            logs = {}
        entries = {k: v for k, v in points.items() if k.startswith("entry-")} if task == "entry" else _entries(case, task)
        live = task in running or bool(other and other.task in (task, None))
        latest = next(iter(logs), None)
        for name in {**logs, **entries}:
            log, entry = logs.get(name), entries.get(name)
            outcome, reason = _outcome(log, entry, live and name == latest)
            both = _intervals(None, points[name]) if log is None and task == "activity" and name in points else []
            out.append((_log_order(name), (task, outcome, reason, _started(name), _intervals(log, entry) + both)))
    return [found for _, found in sorted(out, key=lambda item: item[0])]


def of(case: Case, running: Collection[str] = ()) -> list[dict]:
    """Lancements du dossier, du plus récent au plus ancien. running : tâches de ce serveur, « hibp » comprise, qui n'a pas de verrou."""
    other, out = case.elsewhere(), []
    points = _entries(case, "entry")
    common = {name: e for name, e in points.items() if name.startswith("activity-")}
    for task in TASKS:
        logs, entries = {log["file"]: log for log in case.read_logs(task)}, {k: v for k, v in points.items() if k not in common} if task == "entry" else _entries(case, task)
        live = task in running or bool(other and other.task in (task, None))
        latest = next(iter(logs), None)
        for name in {**logs, **entries, **(common if task == "activity" else {})}:
            log = logs.get(name)
            first = (log["lines"][0].get("ts_utc") if log and log["lines"] else None) or ""
            stamp, rank = _log_order(name)
            out.append(((stamp, first, rank), _launch(case, task, name, log, entries.get(name), live and name == latest, common.get(name) if task == "activity" else None)))
    return [launch for _, launch in sorted(out, key=lambda item: item[0], reverse=True)]


# --- Tableau exporté et copié ----------------------------------------------------------------------------------------------

def _result(label: str, e: dict, status: Callable[[str], str]) -> str:
    parts = [status(e["status"]) if e.get("status") else "non lu"]
    if e.get("event_count") is not None:
        parts.append(f"{e['event_count']} enregistrement(s)")
    period = f" ({e['from_utc']} → {e['to_utc']})" if e.get("from_utc") else ""
    return f"{label}{period} : {' — '.join([*parts, *([e['reason']] if e.get('reason') else [])])}"


def trace_line(t: dict) -> str:
    """Suivi des messages d'un point d'entrée."""
    return (f"suivi des messages : {t.get('requests') or 0} recherche(s), {t.get('message_ids') or 0} message(s) demandé(s), "
            f"{t.get('found') or 0} trouvé(s)" + (f" — {t['reason']}" if t.get("reason") else ""))


def results(launch: dict, status: Callable[[str], str] = str) -> list[str]:
    """Une ligne par source ou par intervalle, puis le suivi des messages. status : libellé d'un statut."""
    out = [_result(s["source_id"], s, status) for s in launch["sources"] or []]
    out += [_result(i["display_name"] or f"intervalle {i['n']}", i, status) for i in launch["intervals"]]
    return out + ([trace_line(launch["trace"])] if launch["trace"] else [])


def _scopes(view: dict | None) -> str | None:
    if not view or view["granted_scopes"] is None:
        return None
    return ", ".join(s["scope"] + (" (déjà accordée dans le tenant)" if s["already_granted"] else "") for s in view["granted_scopes"])


def flat(launch: dict, status: Callable[[str], str] = str, ident: Callable[[str], str] = str) -> dict:
    """Ligne du tableau « Lancements ». ident : masque un identifiant (copie pour LLM)."""
    auth, missing = launch["auth"] or {}, set(launch["missing"])
    row = {"started_utc": launch["started_utc"], "finished_utc": launch["finished_utc"], "task": launch["label"],
           "outcome": NOTHING_SENT if launch["nothing_sent"] else OUTCOMES[launch["outcome"]], "reason": launch["reason"],
           "account": NOT_RECORDED if "auth" in missing else auth.get("account"), "account_object_id": auth.get("account_object_id"),
           "application": auth.get("client_id"), "interactive_login_utc": auth.get("interactive_login_utc"),
           "requested_scopes": ", ".join(auth.get("requested_scopes") or []) or None, "granted_scopes": _scopes(launch["auth_view"]),
           "changes": None, "results": NOT_RECORDED if "sources" in missing else "\n".join(results(launch, status)) or None,
           "searches": NOT_RECORDED if "queries" in missing else "\n".join(
               f"« {q['name']} »" + (f" ({ident(q['id'])})" if q["id"] else "") + (f", créée {q['created_utc']}" if q["created_utc"] else "")
               for q in launch["queries"]) or None,
           "sent": NOT_RECORDED if "sent" in missing else launch["sent"]}
    if launch["task"] in EXTRACTIONS and not launch["nothing_sent"]:
        row["changes"] = NO_CHANGES
    elif changes := launch["tenant_changes"]:
        items = [f"{i['activity']} {i.get('activity_utc') or ''}, cible {i.get('target') or 'non disponible'}" for i in changes.get("items") or []]
        row["changes"] = "\n".join([changes["status"] + (f" — {changes['reason']}" if changes.get("reason") else ""), *items])
    return row
