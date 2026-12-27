"""« Demander des données » : tout ce que l'outil peut demander, en trois groupes, et où en est chaque ligne.

Rien n'est demandé ici. Une ligne dit son état en un mot, une phrase courte (« En clair »), ce qui est lu, ce qui manque, ce que Microsoft a répondu à ce
qui a échoué, et pourquoi elle ne peut pas encore partir."""

from __future__ import annotations

from collections.abc import Collection, Iterable
from dataclasses import dataclass
from datetime import datetime

from . import activity, applications, db, entry, exfiltration, geo_online, leaks, lines, names, parts, periods, words
from .case import Case
from .config import Config
from .details import Dated, dated, dated_join, date_places, when
from .timeutil import parse_utc, run_iso, to_iso

READ, PARTLY, FAILED, NEVER, RUNNING = "lu", "en partie", "en échec", "jamais demandé", "en cours"
NOT_YET, NOTHING = "pas encore possible", "rien à chercher"  # il faut d'abord lire ou juger quelque chose ; ce qui dirait quoi chercher est lu, et il n'y a rien
ACCOUNT_GROUP, ATTACKER_GROUP, OUTSIDE_GROUP = "compte", "attaquant", "exterieur"
ACTIVITY, ENTRY, SESSIONS, SHARED, APPS, GEO, HIBP = "activity", "entry", "sessions", "shared", "applications", "geo", "hibp"
LABELS = {lines.SIGNINS: "Connexions", lines.AUDIT: "Audit Entra", lines.ACCOUNT: "État du compte", lines.MAILBOX: "Boîte aux lettres", lines.PERSISTENCE: "Historique de persistance",
          lines.TAMPERING: "Effacement des traces", ACTIVITY: "Activité pendant l'attaque", ENTRY: "Point d'entrée", SESSIONS: "Sessions malveillantes, par identifiant",
          SHARED: "Accès aux fichiers partagés", APPS: "Applications", GEO: "Pays des adresses IP", HIBP: "Fuites connues"}
ABOUT = {
    lines.SIGNINS: "Qui s'est connecté, quand et d'où. Donne aussi les licences et la fiche du compte.",
    lines.AUDIT: "Ce que le compte a fait dans Entra, et ce qu'on lui a fait.",
    lines.ACCOUNT: "Méthodes MFA, appareils, consentements, applications, rôles, domaines du client.",
    lines.MAILBOX: "Règles, transferts, permissions et réglages d'audit de la boîte.",
    lines.PERSISTENCE: "Règles, transferts, délégations et mots de passe sur toute la période.",
    lines.TAMPERING: "Coupures de l'audit et actions d'autres personnes sur le compte, cherchées dans tout le tenant et triées avant d'être écrites.",
    ACTIVITY: "Tout ce que le compte a fait pendant que l'attaquant était connecté : mails, fichiers, Teams.",
    ENTRY: "Mails lus et conversations Teams juste avant l'attaque, et le suivi des messages.",
    SESSIONS: "Ce que chaque session malveillante a fait sur toute la période du dossier, hors des plages aussi. Rien ne s'affiche en double. Crée une recherche de plus par session chez le client.",
    SHARED: "Qui d'autre a ouvert ce que le compte a partagé, invités et liens anonymes compris.",
    APPS: "Ce que chaque application a fait, dans toutes les boîtes ou dans ce compte seulement.",
    GEO: "Envoie les adresses IP sans pays connu à VirusTotal, IPinfo, IPGeolocation et AbuseIPDB.",
    HIBP: "Envoie l'adresse du compte à Have I Been Pwned.",
}
# Pourquoi une ligne ne peut pas encore partir.
NO_SESSION, NO_SIGNINS = "Jugez d'abord une session malveillante.", "Lisez d'abord les connexions."
NO_WINDOW = "Jugez d'abord une session malveillante, ou choisissez les dates à chercher en ouvrant cette ligne."
NO_IDENTIFIER = "Aucune session malveillante n'a d'identifiant : Microsoft ne permet pas de les chercher ainsi."
NO_SESSION_PICKED = "Aucune session n'est cochée : rien ne sera cherché par identifiant."
ACTIVITY_FIRST, NO_SHARE = "Lisez d'abord l'activité pendant l'attaque : elle dit quels fichiers ont été partagés.", "Aucun fichier partagé par ce compte pendant l'attaque."
NO_APP, NO_IP = "Aucune application sur ce compte.", "Aucune adresse IP à chercher."
APPS_FIRST = "Lisez d'abord {} : {} quelles applications chercher."
NO_KEY = {GEO: "Ajoutez d'abord la clé d'un de ces services dans « Réglages ».", HIBP: "Ajoutez d'abord la clé de Have I Been Pwned dans « Réglages »."}
WHOLE, STATE = "Toute la période", "L'état actuel"  # une ligne d'état ne dit rien du passé
SAID = {"read": READ, "never": NEVER, "not_requested": NEVER}


def _piece(text: str) -> dict:
    return {"text": text, "dates": date_places(text)}


def _pieces(found: Iterable[Dated | str]) -> list[dict]:
    return [_piece(t) for t in found if t]


def _spans(found: Iterable[periods.Interval]) -> list[Dated]:
    spans = list(found)
    return [periods.between(spans)] if spans else []


def _many(n: int, one: str, more: str) -> str:
    return f"{n} {more if n > 1 else one}"


def _cap(text: str) -> Dated:
    return Dated(text[:1].upper() + text[1:], getattr(text, "dates", ()))


# --- Ce qui a échoué -----------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Failure:
    """Une lecture refusée. what : son nom dans words.not_read ; reason : la raison enregistrée ; where : période ou nom, devant la réponse de Microsoft ;
    kept : ce qui avait été lu avant reste."""
    what: str
    reason: str
    where: Dated | str = ""
    kept: str | None = None


def _answer(f: Failure) -> dict:
    """La réponse exacte, sans le jargon de l'outil (words.plain)."""
    return periods.for_screen(words.plain(periods.filed(dated(*((_cap(f.where), " : ") if f.where else ()), f.reason), utc="")))


def refusals(found: list[tuple[str, str | None]]) -> list[dict]:
    """Les échecs d'un envoi, [(ce qui n'a pas été lu, raison enregistrée)], dits comme dans la liste."""
    return [one | {"why": f"{words.not_read(one['names'])} : {one['why'][:1].lower()}{one['why'][1:]}"} for one in _failures([Failure(what, reason or "raison non disponible", what) for what, reason in found])]


def _failures(found: list[Failure]) -> list[dict]:
    """Une entrée par cause : ce qu'elle veut dire, quoi faire, et chaque réponse reçue."""
    by_cause: dict[words.Cause, list[Failure]] = {}
    for f in found:
        by_cause.setdefault(words.cause(f.reason), []).append(f)
    return [{"why": f"{_cap(cause.why)}.", "todo": cause.todo, "names": list(dict.fromkeys(f.what for f in some)), "answers": [_answer(f) for f in some]} for cause, some in by_cause.items()]


def _failed_clear(found: list[Failure], partly: bool) -> list[Dated | str]:
    """« En clair » d'un échec : la cause seule quand rien n'est lu ; sinon ce qui a échoué, et ce qui reste d'une lecture d'avant."""
    by_cause: dict[words.Cause, list[Failure]] = {}
    for f in found:
        by_cause.setdefault(words.cause(f.reason), []).append(f)
    if not partly:
        return [f"{_cap(c.why)}." for c in by_cause]
    out: list[Dated | str] = []
    for cause, some in by_cause.items():
        kept, lost = [f for f in some if f.kept], [f for f in some if not f.kept]
        if lost:
            spans = [f.where for f in lost if getattr(f.where, "dates", ())]
            out.append(dated("Pas lu ", dated_join(" ni ", spans), f" : {cause.why}.") if spans and len({f.what for f in lost}) == 1 else f"{words.not_read([f.what for f in lost])} : {cause.why}.")
        if kept:
            out.append(dated("La dernière relecture a échoué : ", cause.why, ". La lecture du ", when(min(f.kept for f in kept)), " est gardée."))
    return out


def _state(status: str, clear: Iterable[Dated | str], read=(), missing=(), failures: list[Failure] = (), **more) -> dict:
    """Une ligne. failed : quelque chose y a échoué, « En partie » compris : c'est ce que compte le menu et ce que renvoie « Renvoyer ce qui a échoué »."""
    return {"status": status, "clear": _pieces([dated_join(" ", [t for t in clear if t])]), "read": _pieces(read), "missing": _pieces(missing), "failures": _failures(list(failures)),
            "failed": bool(failures) and status != RUNNING, "ticked": False, "can": True, "why": None, **more}


def _lack(missing: list[Dated | str]) -> Dated:
    return dated("Il manque : ", dated_join(" ; ", [Dated(t[:1].lower() + t[1:], getattr(t, "dates", ())) for t in missing]), ".")


def _status(known: Collection, left: Collection, held: list[periods.Search], running: bool) -> str:
    states = {s.state for s in held}
    if running or periods.RUNNING in states:
        return RUNNING
    if not known:
        return FAILED if periods.FAILED in states else PARTLY if states else NEVER
    return PARTLY if left or states else READ


def _refused(what: str, held: list[periods.Search], named: str = "") -> list[Failure]:
    return [Failure(what, s.reason, dated(*((named, ", ") if named else ()), periods.between([s.span]))) for s in held if s.state == periods.FAILED]


def _base(row: dict, p: periods.Periods) -> dict:
    """État d'une ligne de la collecte, d'après lines.view et periods.block."""
    line, of_state = row["line"], row["line"] in lines.STATE_LINES
    failures = []
    for sid in lines.LINES[line] if row["failed"] else ():
        e = p.entries.get(sid) or {}
        if e.get("status") not in periods.FAILED_SOURCES or not lines.asked_before(e):
            continue
        label, last = periods.SOURCE_LABELS.get(sid, sid), (e.get("last_read") or {}).get("run")
        span = periods.between([(parse_utc(e["from_utc"]), parse_utc(e["to_utc"]))]) if not of_state and e.get("from_utc") and e.get("to_utc") else ""
        alone = len(lines.LINES[line]) == 1
        failures.append(Failure(label, e.get("reason") or "raison non disponible", span if alone else dated(label, *((", ", span) if span else ())), run_iso(last) if last else None))
    # « Audit Entra » qui manque à « Audit Entra » ne dirait rien : sa période, alors.
    missing: list[Dated | str] = [f.what if f.what != LABELS[line] else STATE if of_state else WHOLE for f in failures if not f.kept] + (["la dernière relecture"] if any(f.kept for f in failures) else [])
    if row["never"] and row["state"] not in ("never", "not_requested"):
        missing += row["never"]
    spans = [(parse_utc(a), parse_utc(b)) for a, b in row["missing"]]
    if spans and not row["failed"]:
        missing += _spans(spans)
    if row["stopped"]:
        missing.append(dated("arrêté avant d'être lu", *((" ", *_spans([(parse_utc(a), parse_utc(b)) for a, b in row["stopped_spans"]])) if row["stopped_spans"] else ())))
    if of_state:
        read = [dated("le ", when(row["read_utc"] or row["kept_utc"]))] if row["read_utc"] or row["kept_utc"] else []
    else:
        read = [Dated(s["text"][4:], [(a - 4, b - 4) for a, b in s["dates"]]) for s in row["said"] if s["text"].startswith("lue du ")]
    if row["state"] in ("never", "not_requested"):
        status = NEVER
    else:
        status = FAILED if row["failed"] and not read else PARTLY if missing or row["stopped"] or row["failed"] else READ
    if row["running"]:
        status = RUNNING
    if status == NEVER:
        missing = [STATE if of_state else WHOLE]
    clear = (["Lecture en cours."] if status == RUNNING else ["Jamais lu."] if status == NEVER and of_state else [_lack(missing)] if status == NEVER else [] if status == READ
             else _failed_clear(failures, status == PARTLY))
    if status == READ:
        clear = [dated("Relevé ", read[0], ".")] if of_state and read else [] if of_state else _reach(line, p)
    elif status == PARTLY and (left := [m for m in missing if m not in {f.what for f in failures} and m != "la dernière relecture"]):
        clear += [dated(_cap(m), ".") if m.startswith("arrêté") else _lack([m]) for m in left]
    return _state(status, clear, read, missing, failures, ticked=bool(row["checked"]), why=row["why"] if row["locked"] else None, locked=row["locked"])


def _reach(line: str, p: periods.Periods) -> list[Dated | str]:
    """Jusqu'où va une lecture finie : ce qui n'y est pas, Microsoft ne l'avait plus."""
    sids = periods.SIGNINS_PAIR if line == lines.SIGNINS else (lines.LINES[line][-1],)
    _, known = p.available(sids)
    if not known:
        return ["Microsoft n'a plus rien sur cette période."]
    if not p.period or not parts.outside(p.period, known):
        return ["Toute la période du dossier."]
    before = known[0][0] > p.period[0]
    return [dated(_cap(periods.between(known)), "."), "Avant, Microsoft ne garantit plus rien." if before and line == lines.TAMPERING else "Microsoft n'a plus rien avant." if before else ""]


def _activity(p: periods.Periods, running: bool, ranges: list) -> dict:
    known, held = periods.parts.union(p.known(periods.ACTIVITY)), p.held(periods.ACTIVITY, p.found[periods.ACTIVITY])
    left = activity.plan(p.case, p.cfg)["intervals"] if p.has_base else []
    status, failures = _status(known, left, held, running), _refused("Activité", held)
    if not ranges and status in (NEVER, READ):
        return _state(NOT_YET, [NO_SESSION], _spans(known), can=False, why=NO_SESSION)
    missing = _spans(left)
    if status == READ:
        clear = ["La période où l'attaquant était connecté." if len(ranges) == 1 else f"Les {len(ranges)} périodes où l'attaquant était connecté."]
    else:
        clear = _progress(status, failures, missing, held)
    return _state(status, clear, _spans(known), missing, failures, ticked=bool(left), can=bool(ranges), why=None if ranges else NO_SESSION)


def _progress(status: str, failures: list[Failure], missing: list[Dated | str], held: list[periods.Search]) -> list[Dated | str]:
    """« En clair » d'une extraction qui n'est pas finie : ce qui a échoué, sinon ce qui manque."""
    if status == RUNNING:
        return ["Lecture en cours."]
    out = _failed_clear(failures, status == PARTLY)
    if any(s.state == periods.STOPPED for s in held):
        out.append("Arrêté avant la fin.")
    return out if failures or not missing else [*out, _lack(missing)]


def _entry(p: periods.Periods, running: bool) -> dict:
    window = p.window() if p.has_base else None
    known, held = periods.parts.union(p.known(periods.ENTRY)), p.held(periods.ENTRY, p.found[periods.ENTRY])
    todo = entry.pending(p.case, p.cfg, p.now) if window else None
    work = bool(todo and entry.has_work(todo))
    trace = (entry._last_trace(p.case.read_entry()) or {}) if p.case.read_entry() else {}
    failures = _refused("Point d'entrée", held)
    if work and trace.get("status") == "error" and (todo["ids"] or todo["recipient_intervals"]):
        failures.append(Failure("Suivi des messages", trace.get("reason") or "raison non disponible", "Suivi des messages"))
    status = _status(known, [1] if work else [], held, running)
    if not known and failures and status != RUNNING:
        status = FAILED
    missing = _spans(todo["intervals"]) if todo else []
    if work and not missing:
        missing = ["le suivi des messages"]
    if window is None:
        return _state(NOT_YET if status in (NEVER, READ) else status, [NO_WINDOW], _spans(known), failures=failures, can=False, why=NO_WINDOW)
    clear = [dated(_cap(periods.between([window])), ".")] if status == READ else _progress(status, failures, missing, held)
    return _state(status, clear, _spans(known), missing, failures, ticked=work and todo["anchor"] is not None)


SESSION_SAID = {READ: "lue", PARTLY: "lue en partie", FAILED: "en échec", NEVER: "jamais cherchée", RUNNING: "en cours"}


def _sessions(p: periods.Periods, running: bool, items: list[dict]) -> dict:
    """Toutes les sessions malveillantes, une par une, cherchées ou non ; left : les noms du compte sous lesquels il reste à chercher."""
    ticked = sorted((s for s in db.sessions(p.case) if s.get("malicious") is True), key=lambda s: (s["first_ts_utc"], s["session_key"])) if p.has_base else []
    said, found, listed = {i["name"].lower(): i for i in items}, p.by_session(), [n.key for n in p.who.listed()]
    out, failures, some = [], [], []
    for s in ticked:
        key = None if s["session_key"].startswith("nosession:") else s["session_key"]
        one = {"id": key, "first_utc": s["first_ts_utc"], "last_utc": s["last_ts_utc"], "countries": s["countries"], "ip": s["top_ip"], "status": None, "said": "", "detail": [], "names": None, "left": []}
        if key:
            low, known = key.lower(), p.known(periods.SESSIONS, key)
            held = p.held(periods.SESSIONS, found.get(low, []), key)
            status = _status(known, parts.outside(p.period, known) if p.period else [], held, False)
            failures += _refused("Sessions", held, f"session {key}")
            mine = said.get(low) or {}
            one |= {"status": status, "said": SESSION_SAID[status], "detail": mine.get("said") or [], "names": mine.get("names"),
                    "left": [n for n in listed if p.period and parts.outside(p.period, p.known(periods.SESSIONS, key, n))]}
            some.append(status)
        out.append(one)
    n, read = len(some), some.count(READ)
    if not n:
        why = NO_IDENTIFIER if ticked else NO_SESSION
        return _state(NOTHING if ticked else NOT_YET, [why], can=False, why=why, sessions=out)
    status = RUNNING if running and set(some) & {RUNNING} else READ if read == n else NEVER if set(some) == {NEVER} else FAILED if FAILED in some and not set(some) & {READ, PARTLY} else PARTLY
    left = n - read
    count, missing = f"{read} sur {n}", [_many(left, "session", "sessions")] if left else []
    clear = [f"{count}."] if status == READ else [_lack(missing)] if status == NEVER else _progress(status, failures, [], []) + ([f"{count}."] if status == PARTLY else [])
    return _state(status, clear, [count] if status not in (NEVER, FAILED) else [], missing, failures, sessions=out)


def _shared(p: periods.Periods, running: bool, whole: bool) -> dict:
    """whole : l'activité, qui dit ce que le compte a partagé, est lue en entier."""
    state = exfiltration.shared_search_state(p.case) if p.has_base else {"paths": [], "launches": []}
    known, held = periods.parts.union(p.known(periods.SHARED)), p.held(periods.SHARED, p.found[periods.SHARED])
    covered = {x for e in (p.case.read_shared() or {}).get("extractions") or [] if e.get("status") in lines.DATA_STATUSES for x in e.get("paths") or []}
    left, failures = [x for x in state["paths"] if x not in covered], _refused("Fichiers partagés", held)
    status = _status(known, left, held, running)
    if not state["paths"] and status in (NEVER, READ):
        nothing = whole and p.ticked()
        why = NO_SHARE if nothing else ACTIVITY_FIRST if p.has_base and p.ticked() else NO_SESSION
        return _state(NOTHING if nothing else NOT_YET, [why], _spans(known), can=False, why=why, after=ACTIVITY)
    missing = [_many(len(left), "fichier partagé", "fichiers partagés")] if left else []
    clear = [dated(_cap(periods.between(known)), ".")] if status == READ else _progress(status, failures, missing, held)
    if not whole:
        clear.append("La liste des fichiers peut être incomplète : l'activité pendant l'attaque n'a pas été lue en entier.")
    return _state(status, clear, _spans(known), missing, failures, ticked=bool(left), can=bool(state["paths"]), after=ACTIVITY)


_APP_SOURCES = {"Consentements": ("l'état du compte", "n'a", ""), "Audit Entra": ("l'audit Entra", "n'a", ""), "Connexions": ("les connexions", "n'ont", "es")}


def _applications(p: periods.Periods, running: bool, apps: list[dict]) -> dict:
    listed = [a for a in apps if a["app_id"]]
    searched, bad = [a for a in listed if a["search"]["state"] == "searched"], [a for a in listed if a["search"]["state"] == "failed"]
    left = [a for a in listed if a["search"]["state"] != "searched"]
    unread = [_APP_SOURCES[s] for s in applications.incomplete(p.case)] if p.report else []
    if not listed:
        why = (NO_SIGNINS if not p.report else NO_APP if not unread
               else APPS_FIRST.format(" et ".join(what for what, _, _ in unread), "ils disent" if len(unread) > 1 or unread[0][1] == "n'ont" else "il dit"))
        return _state(NOT_YET if not p.report or unread else NOTHING, [why], can=False, why=why)
    wanted, failures = any(a["checked"] for a in listed), []
    for a in bad:
        failures += _refused("Applications", p.held(periods.APPS, p.by_app().get(a["app_id"], []), a["app_id"]), a["name"])
    status = RUNNING if running else FAILED if bad and not searched else NEVER if not searched else PARTLY if bad or wanted else READ
    count, missing = f"{len(searched)} sur {len(listed)}", [_many(len(left), "application", "applications")] if left else []
    clear = [f"{count}."] if status == READ else [_lack(missing)] if status == NEVER else _progress(status, failures, [] if searched else missing, []) + ([f"{count}."] if status == PARTLY else [])
    if unread:
        clear.append("La liste peut être incomplète : " + ", ".join(f"{what} {verb} pas été lu{end}" for what, verb, end in unread) + ".")
    return _state(status, clear, [count] if searched else [], missing, failures, ticked=wanted)


def _geo(case: Case, keys: dict[str, str], running: bool, has_base: bool) -> dict:
    left = geo_online.candidate_ips(case) if has_base else []
    done = sum(geo_online.is_analyzed(e) for e in geo_online.load_cache(case).values()) if has_base else 0
    able = any(keys.get(s) for s in geo_online.service_specs())
    every = geo_online.candidate_ips(case, True) if has_base else []
    why = NO_SIGNINS if not has_base else None if every and able else NO_KEY[GEO] if every else NO_IP
    status = RUNNING if running else READ if done and not left else PARTLY if done else NEVER if why is None else NOTHING if why == NO_IP else NOT_YET
    read, missing = [_many(done, "adresse IP", "adresses IP")] if done else [], [_many(len(left), "adresse IP", "adresses IP")] if left else []
    clear = ["Lecture en cours."] if status == RUNNING else [f"{read[0]} : pays demandé."] if status == READ else [why] if why else [_lack(missing)] if missing else []
    return _state(status, clear, read, missing, can=why is None, why=why, again=bool(done))


def _hibp(case: Case, keys: dict[str, str], running: bool) -> dict:
    said = leaks.view(case)
    at, ok = said["queried_utc"], said["http_status"] in (200, 404)
    why = None if keys.get(leaks.SERVICE) else NO_KEY[HIBP]
    status = RUNNING if running else READ if at and ok else FAILED if at else NEVER if why is None else NOT_YET
    todo = {401: "Vérifiez sa clé dans « Réglages », puis renvoyez la demande.", 429: "Attendez quelques minutes, puis renvoyez la demande."}.get(said["http_status"], words.AGAIN)
    clear = (["Lecture en cours."] if status == RUNNING else [dated("Demandé le ", when(at), ".")] if status == READ else ["Have I Been Pwned a refusé."] if status == FAILED else [why or "L'adresse du compte n'a pas encore été cherchée."])
    out = _state(status, clear, [dated("le ", when(at))] if at and ok else [], [] if at else ["l'adresse du compte"], can=why is None, why=why)
    return out | ({"failed": True, "failures": [{"why": "Have I Been Pwned a refusé.", "todo": todo, "names": [], "answers": [_piece(said["notice"])]}]} if status == FAILED else {})


def view(case: Case, cfg: Config, now: datetime, running: Collection[str], block: list[dict], keys: dict[str, str]) -> list[dict]:
    """Les treize lignes, dans l'ordre de la page. running : tâches en cours ; block : periods.block ; keys : clés des services."""
    p = periods.Periods(case, cfg, now, running)
    said = {r["line"]: r for r in block}
    ranges = activity.plan(case, cfg)["ranges"] if p.has_base else []
    apps = applications.brief(case, now) if p.has_base else []
    found = {row["line"]: _base(row, p) for row in block if not row.get("extraction")}
    acting = _activity(p, "activity" in running, ranges)
    found |= {ACTIVITY: acting, ENTRY: _entry(p, "entry" in running), SESSIONS: _sessions(p, "activity" in running, (said.get(SESSIONS) or {}).get("items") or []),
              SHARED: _shared(p, "shared" in running, acting["status"] == READ), APPS: _applications(p, "applications" in running, apps), GEO: _geo(case, keys, "geo" in running, p.has_base),
              HIBP: _hibp(case, keys, "hibp" in running)}
    out = []
    for line, state in found.items():
        row = said.get(line) or {}
        group = ACCOUNT_GROUP if line in lines.LINES else OUTSIDE_GROUP if line in (GEO, HIBP) else ATTACKER_GROUP
        out.append({"line": line, "group": group, "label": LABELS[line], "about": ABOUT[line], "locked": False, **state,
                    "said": [s for s in row.get("said") or [] if s["text"] != "pas lancée" and "en échec" not in s["text"].split(" : ")[0]],
                    "items": row.get("items") or [], "note": row.get("note"), "covered": row.get("covered") or [], "asked": row.get("asked", False)})
    return out


def failed(rows: Iterable[dict]) -> int:
    return sum(r["failed"] for r in rows)


# --- Les noms du compte ----------------------------------------------------------------------------------------------------------------------

BY_NAME = {lines.SIGNINS: "Connexions", lines.PERSISTENCE: "Historique de persistance", ACTIVITY: "Activité", ENTRY: "Point d'entrée", SESSIONS: "Sessions", APPS: "Applications"}
NOT_ASKED, POINTLESS = "pas demandé", "sans objet"
CELLS = {periods.READ: "lu", "partly": "en partie", periods.FAILED: "échec", periods.NEVER: "jamais cherché"}


def _needed(p: periods.Periods, line: str, rows: dict[str, dict]) -> list[periods.Interval]:
    """Ce que la demande devrait encore lire sous le compte de base : lue sous tous les noms ne veut pas dire lue en entier."""
    if line == ACTIVITY:
        return activity.plan(p.case, p.cfg)["intervals"] if p.has_base else []
    if line == ENTRY:
        return entry.pending(p.case, p.cfg, p.now)["intervals"] if p.window() else []
    if line == lines.PERSISTENCE:
        return [(parse_utc(a), parse_utc(b)) for a, b in rows[line].get("missing_spans") or []]
    return [p.period] if line in (SESSIONS, APPS) and p.period else []


def names_table(p: periods.Periods, block: list[dict], found: list[dict]) -> dict:
    """{"columns": [{"line", "label", "before"}], "rows": [{"key", "label", "note", "checked", "locked", "cells": {ligne: {"state", "parts"}}}]} : chaque nom du
    compte, et ce que chaque demande a lu sous lui. before : la colonne « Connexions » ne porte que sur ce que l'audit unifié a donné, avant cette date."""
    rows, status = {r["line"]: {"missing_spans": r.get("missing")} for r in block}, {r["line"]: r["status"] for r in found}
    listed = names.listed(p.who)
    cells: dict[str, dict[str, dict]] = {n["key"]: {} for n in listed}
    before = None
    for line in BY_NAME:
        covered = p.by_name(line)
        if line == SESSIONS and p.period and p.has_base:  # celles qui n'ont jamais été cherchées aussi : « Lu » veut dire toutes
            covered = {k.lower(): {n["key"]: p.known(periods.SESSIONS, k, n["key"]) for n in listed} for k in activity.session_plan(p.case)["ids"]}
        never = status.get(line) in (NEVER, NOT_YET, NOTHING)
        if line == lines.SIGNINS and not covered and (p.entries.get("ual") or {}).get("status") in periods.FAILED_SOURCES:
            covered = {None: {n["key"]: [] for n in listed}}
        if line == lines.SIGNINS and covered and (read := parts.union([s for one in covered.values() for spans in one.values() for s in spans])):
            before = to_iso(read[-1][1]) if not p.period or read[-1][1] < p.period[1] else None  # tout vient de l'audit unifié : aucune date
        for n in listed:
            cells[n["key"]][line] = {"state": NOT_ASKED if never else POINTLESS, "parts": []}
        if never or not covered:
            continue
        for key, one in covered.items():
            tries = p.found[line] if line in (ACTIVITY, ENTRY) else p.by_session().get(key, []) if line == SESSIONS else p.by_app().get(key, []) if line == APPS else []
            for r in p.name_rows(line, one, tries, _needed(p, line, rows)):
                cells[r["key"]][line]["parts"].append({"of": key, "state": r["state"], "read": r["read"], "missing": r["missing"]})
        for n in listed:
            states = {x["state"] for x in cells[n["key"]][line]["parts"]}
            if states:
                cells[n["key"]][line]["state"] = CELLS[states.pop() if len(states) == 1 else periods.FAILED if states <= {periods.FAILED, periods.NEVER} else "partly"]
    return {"columns": [{"line": line, "label": label, "before": before if line == lines.SIGNINS else None} for line, label in BY_NAME.items()], "rows": [n | {"cells": cells[n["key"]]} for n in listed]}


def ranges_view(case: Case, cfg: Config) -> list[dict]:
    """Plages de l'attaque : leurs bornes, leurs sessions et leurs IP."""
    if not case.db_path.exists() or case.tool_problem(db.DB_FILE):
        return []
    return [{"range_id": r.range_id, "from_utc": to_iso(r.start), "to_utc": to_iso(r.end), "sessions": sorted(r.as_dict()["sessions"]), "ips": r.as_dict()["ips"]} for r in activity.plan(case, cfg)["ranges"]]
