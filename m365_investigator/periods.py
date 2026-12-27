"""Ce que le dossier a lu et ce qui lui manque, en un seul calcul.

Trois lecteurs : « Que récupérer ? », dans 1 Collecte, dit les périodes lues ligne par ligne (block) ; chaque page dit seulement si ses données ont
un manque, et ce que Microsoft n'avait plus (touched) ; le rapport les cite tous, avec leurs phrases complètes (gaps). Tout est calculé à la lecture,
sans requête ni écriture.

Ce que Microsoft n'avait plus n'est pas un manque : Gap.limits le dit.

L'activité hors des plages, une plage pas encore extraite et une extraction jamais lancée ne sont pas des manques : le bloc est seul à les dire.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from datetime import datetime

from . import activity, applications, db, entry, identity, integrity, launches, lines, names, parts, readings, tables
from . import sources as sources_mod
from .activity import subtract
from .case import Case, collection_runs, entry_search
from .collect import CUT_REASON, DATA_STATUSES, SIGNINS_PAIR, unread_sources
from .config import Config
from .details import Dated, date_places, dated, dated_join, when
from .parts import Interval
from .timeutil import parse_utc, to_iso, utcnow

ACTIVITY, ENTRY, SHARED, SESSIONS, APPS = "activity", "entry", "shared", "sessions", "applications"
LABELS = {ACTIVITY: "Activité", ENTRY: "Point d'entrée", SHARED: "Fichiers partagés", SESSIONS: "Sessions cherchées par identifiant", APPS: "Applications cherchées"}
# onprem_mailbox : les données existent, sur un Exchange que l'outil ne lit pas.
FAILED_SOURCES = ("error", "denied_role", "unavailable_license", "onprem_mailbox")
SOURCE_LABELS = {**readings.LABELS, "ual": "Connexions de l'audit unifié", "mailbox_recipient": "Type de la boîte"}  # celles qu'aucune page ne montre seules
NOT_READ = "pas lu : l'extraction a été arrêtée."
NOTHING_BEFORE = "Microsoft ne gardait rien avant le "
SHORT_SERVICES = "Microsoft ne gardait rien de Teams et des autres services avant le "
ONLY_PREMIUM = " : avant, seules restent les commandes faites par un compte sous Audit Premium"
GUARANTEED = "couverture garantie depuis le "
EVENTS_MISSING = " : des événements manquent"
NOT_FOUND_AGAIN = "n'a pas retrouvé tous les événements déjà connus"
_SINCE = re.compile(r"données disponibles depuis (\S+?Z)")
_SHORT_SINCE = re.compile(r"autres services que [^:]*: leurs données ne sont disponibles que depuis (\S+?Z)")
_GUARANTEED = re.compile(r"couverture garantie depuis (\S+?Z)")
_UNKNOWN = re.compile(r"licences inconnues|plans du compte non lus")  # collect.retention_days : l'outil a supposé la durée la plus courte
_AFTER_LIMIT = re.compile(rf"\s*(?:{re.escape(CUT_REASON)}|\d+ événements? déjà connus? de ).*", re.DOTALL)  # ce que la raison d'une recherche dit de plus
# Journaux de la mention d'une page, dans l'ordre où elle les nomme.
SIGNINS_LOG, AUDIT_LOG, UNIFIED_LOG, SHORT_LOG = LOGS = ("connexions", "audit Entra", "audit unifié", "Teams et autres services")
OLD_MESSAGES = "messages trop anciens pour Microsoft"
_GUESTS = re.compile(r"accès d'invités, anonymes et de comptes sans E5 : \d+ jours seulement")
READ, FAILED, STOPPED, RUNNING, NEVER = "read", "failed", "stopped", "running", "never"


# --- Phrases ----------------------------------------------------------------------------------------------------------------------------

class Said(str):
    """Phrase telle qu'un fichier l'écrit. dates : [(début, fin, date)] de celles que l'écran met à l'heure choisie."""
    dates: tuple[tuple[int, int, str], ...]

    def __new__(cls, text: str, dates=()) -> Said:
        self = super().__new__(cls, text)
        self.dates = tuple(dates)
        return self


def filed(text: str, utc: str = " UTC") -> Said:
    """Phrase de l'écran, ses heures écrites pour un fichier : « 03/11/2026 14:12 UTC »."""
    out, at, places = "", 0, []
    for a, b in getattr(text, "dates", ()):
        shown = f"{parse_utc(text[a:b]):%d/%m/%Y %H:%M}{utc}"
        out += text[at:a]
        places.append((len(out), len(out) + len(shown), text[a:b]))
        out, at = out + shown, b
    return Said(out + text[at:], places)


def for_screen(text: str) -> dict:
    """Phrase d'un fichier et la place de ses dates, comptée comme le navigateur (details.date_places)."""
    places = date_places(Dated(text, [(a, b) for a, b, _ in getattr(text, "dates", ())]))
    return {"text": text, "dates": [[*place, at] for place, (_, _, at) in zip(places, getattr(text, "dates", ()))]}


def between(spans: Iterable[Interval]) -> Dated:
    return dated_join(" et ", [dated("du ", when(to_iso(a)), " au ", when(to_iso(b))) for a, b in spans])


def _pieces(found: Iterable[Dated | str]) -> list[dict]:
    return [{"text": t, "dates": date_places(t)} for t in dict.fromkeys(found)]


# --- Recherches des extractions -------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Search:
    """Une recherche d'une extraction. raw : son intervalle ; why : ce qui a arrêté son lancement, quand ce n'est pas une demande de l'analyste ;
    started : début de ce lancement ; oldest, oldest_short : plus ancien événement que le dossier a de l'audit unifié, et de Teams et des autres
    services."""
    span: Interval
    state: str
    raw: dict
    why: str | None = None
    started: str | None = None
    oldest: datetime | None = None
    oldest_short: datetime | None = None

    @property
    def reason(self) -> str:
        return self.raw.get("reason") or "raison non disponible"

    def _date(self, pattern: re.Pattern, oldest: datetime | None = None) -> datetime | None:
        """oldest : événement reçu avant cette date, qui vient de la licence ; c'est alors son heure."""
        found = pattern.search(self.raw.get("reason") or "") if self.state == READ else None
        if not found or (at := parse_utc(found[1])) <= self.span[0]:
            return None
        return oldest if oldest and self.span[0] < oldest < at else at

    @property
    def since(self) -> datetime | None:
        """Date depuis laquelle Microsoft avait encore des données, quand il n'avait plus le début."""
        return self._date(_SINCE, self.oldest) or (self._date(_GUARANTEED) if self.raw.get("paths") else None)

    @property
    def short(self) -> datetime | None:
        """La même, pour Teams et les autres services, que Microsoft garde moins longtemps."""
        return self._date(_SHORT_SINCE, self.oldest_short)

    @property
    def unsure(self) -> bool:
        """Durée supposée, sans connaître les licences : les données existaient peut-être."""
        return bool(_UNKNOWN.search(self.raw.get("reason") or ""))

    @property
    def kept_reason(self) -> str:
        """Ce que la raison dit de la conservation seulement, à l'heure du plus ancien événement reçu."""
        text = _AFTER_LIMIT.sub("", self.reason)
        for pattern, at in ((_SINCE, self.since), (_SHORT_SINCE, self.short)):
            if at and (m := pattern.search(text)):
                text = text[:m.start(1)] + to_iso(at) + text[m.end(1):]
        return text


def _state(i: dict, live: bool) -> str:
    return READ if i["status"] in DATA_STATUSES else FAILED if i["status"] else RUNNING if live else STOPPED


def searches(case: Case, running: Collection[str] = (), who: identity.Identity | None = None) -> dict[str, list[Search]]:
    """{sorte: recherches, de la plus ancienne à la plus récente}. running : tâches qui tournent."""
    oldest, short = (parse_utc(at) if at else None for at in ((who.oldest, who.oldest_short) if who else (None, None)))
    out: dict[str, list[Search]] = {ACTIVITY: [], ENTRY: [], SHARED: [], SESSIONS: [], APPS: []}
    for task, outcome, reason, started, intervals in launches.searched(case, running):
        for i in intervals:
            kind = ENTRY if entry_search(i) else SESSIONS if i.get("session") else task
            why = reason if outcome == "error" and reason else None
            out[kind].append(Search((parse_utc(i["from_utc"]), parse_utc(i["to_utc"])), _state(i, outcome == "running"), i, why, started, oldest, short))
    return out


def _held(found: list[Search], known: Callable[[Search], list[Interval]], replaces: Callable[[Search, Search], bool] = lambda new, old: True) -> list[Search]:
    """Celles qui n'ont pas abouti et que rien n'a remplacées : ni une lecture, ni un essai plus récent, celui en cours compris. known : ce que des
    recherches finies ont lu de ce que celle-ci demandait ; replaces : l'essai plus récent demande au moins la même chose."""
    return [s for n, s in enumerate(found) if s.state != READ and parts.outside(s.span, [*known(s), *(o.span for o in found[n + 1:] if replaces(o, s))])]


def _available(found: list[Search], known: list[Interval]) -> list[Interval]:
    """Ce que ces lectures avaient encore à lire."""
    whole = [(max(s.span[0], s.since or s.span[0]), s.span[1]) for s in found if s.state == READ]
    lost = [(s.span[0], min(s.since, s.span[1])) for s in found if s.since]
    return subtract(parts.union(known), subtract(parts.union(lost), parts.union([(a, b) for a, b in whole if a < b])))


def _lost(s: Search, read: list[Interval]) -> bool:
    """Microsoft n'avait plus le début de cette recherche, et aucune autre ne l'a lu."""
    return bool(s.since and parts.outside((s.span[0], min(s.since, s.span[1])), read))


def _never(*_) -> str:
    return ""


Note = Callable[[list[Interval]], str]  # ce qui suit une phrase selon ses périodes : « , session décochée depuis », ou rien


def _read_said(found: list[Search], read: list[Interval], known: list[Interval], more: str = "", note: Note = _never, cuts: bool = True) -> list[Dated | str]:
    """Ce qui a été lu, puis ce qui le borne : conservation, coupure par Microsoft, événements connus pas retrouvés. cuts : dire les coupures."""
    out: list[Dated | str] = [dated("lue ", between(read), more)] if read else []
    lost = [s for s in found if _lost(s, read)]
    if read or not known or not lost:
        out = out or ([dated("lue ", between(known), more)] if known else [])
        for text, some in ((GUARANTEED, [s for s in lost if s.raw.get("paths")]), (NOTHING_BEFORE, [s for s in lost if not s.raw.get("paths")])):
            if some:
                out.append(dated(text, when(to_iso(min(s.since for s in some))), note([s.span for s in some])))
    else:
        out = [dated("rien à lire : ", NOTHING_BEFORE, when(to_iso(min(s.since for s in lost))), note([s.span for s in lost]))]
    if short := [s for s in found if s.short]:
        out.append(dated(SHORT_SERVICES, when(to_iso(min(s.short for s in short))), note([s.span for s in short])))
    out += [m[0] for s in found[-1:] if s.state == READ and (m := _GUESTS.search(s.raw.get("reason") or ""))]
    return out + (_cut_texts([s.raw for s in found if s.state == READ], note) if cuts else [])


def _cut_texts(raw: list[dict], note: Note = _never) -> list[Dated | str]:
    cut = readings.incomplete(raw)
    spans: dict[tuple[str, str], list[Interval]] = {}
    for i in cut:
        if CUT_REASON in (i.get("reason") or "") or not (i.get("session") or i.get("app")):
            span = parse_utc(i["from_utc"]), parse_utc(i["to_utc"])
            spans.setdefault((_scope(i), note([span])), []).append(span)
    lost = any((i.get("session") or i.get("app")) and "retrouvé" in (i.get("reason") or "") for i in cut)
    return [*(dated("coupée par Microsoft ", between(parts.union(found)), scope, EVENTS_MISSING, said) for (scope, said), found in spans.items()), *([NOT_FOUND_AGAIN] if lost else [])]


def _scope(raw: dict) -> str:
    """Portée d'une recherche d'application, à la suite de ses dates."""
    return f", {applications.SCOPE_LABELS[raw['scope']]}" if raw.get("app") and raw.get("scope") else ""


def _unfinished(held: list[Search], note: Note = _never) -> list[Dated | str]:
    out = [dated("en échec ", between([s.span]), _scope(s.raw), f" : {s.reason.rstrip('.')}", note([s.span])) for s in held if s.state == FAILED]
    stopped: dict[tuple[str, str], list[Interval]] = {}
    for s in held:
        if s.state == STOPPED:
            stopped.setdefault((_scope(s.raw), note([s.span])), []).append(s.span)
    out += [dated("arrêtée avant d'être lue ", between(parts.union(spans)), scope, said) for (scope, said), spans in stopped.items()]
    return out + (["en cours"] if any(s.state == RUNNING for s in held) else [])


# --- Le dossier -----------------------------------------------------------------------------------------------------------------------------

class Periods:
    """Ce que le dossier dit de ses lectures. running : tâches qui tournent."""

    def __init__(self, case: Case, cfg: Config, now: datetime, running: Collection[str] = ()):
        self.case, self.cfg, self.now = case, cfg, now
        self.report = case.read_collection()
        self.entries = {e["source_id"]: e for e in (self.report or {}).get("sources") or []}
        # Ce que la collecte en cours n'a pas encore lu ; une source qu'elle vient de manquer est en échec.
        self.reading: set[str] = set()
        if "collect" in running and case.collection_unfinished():
            current = collection_runs(self.report)[-1]["run"]
            self.reading = {sid for sid in unread_sources(case) if (self.entries.get(sid) or {}).get("run") != current}
        self.who, self.typed = identity.of(case), case.info.upn
        self.found = searches(case, running, self.who)
        for s in self.found[APPS]:  # journal d'avant cette clé
            s.raw["scope"] = s.raw.get("scope") or self._scopes().get(s.raw.get("display_name"), applications.ALL)
        self.tracing = bool({"entry", "activity"} & set(running))
        period = case.collected_period()
        self.period: Interval | None = (parse_utc(period["from_utc"]), parse_utc(period["to_utc"])) if period else None
        self.has_base = case.db_path.exists() and not case.tool_problem(db.DB_FILE)

    def _scopes(self) -> dict[str, str]:
        if not hasattr(self, "_scope_of"):
            self._scope_of = {i["display_name"]: i["scope"] for e in (self.case.read_applications() or {}).get("extractions") or [] for i in e["intervals"]}
        return self._scope_of

    # --- ce que le dossier regarde encore ---
    def _looked_at(self, kind: str) -> list[Interval]:
        """Plages des sessions encore cochées, ou fenêtre actuelle du point d'entrée."""
        if kind == ENTRY:
            return [window] if (window := self.window()) else []
        if not hasattr(self, "_ranges"):
            self._ranges = [(r.start, r.end) for r in activity.plan(self.case, self.cfg)["ranges"]]
        return self._ranges

    def counts(self, kind: str, span: Interval) -> bool:
        """Cette recherche touche une plage encore cochée, ou la fenêtre actuelle. Les autres sortes ne dépendent pas des cases ; sans base lisible,
        rien ne dit lesquelles le sont."""
        return kind not in (ACTIVITY, ENTRY) or not self.has_base or any(a < span[1] and b > span[0] for a, b in self._looked_at(kind))

    def note(self, kind: str) -> Note:
        """Ce que 1 Collecte ajoute à une recherche qui ne compte plus."""
        said = ", session décochée depuis" if kind == ACTIVITY else ", fenêtre changée depuis"
        return lambda spans: "" if any(self.counts(kind, s) for s in spans) else said

    # --- conservation des sources de la collecte ---
    def oldest(self, log: str) -> datetime | None:
        """Plus ancien événement que le dossier a de ce journal."""
        if not hasattr(self, "_oldest"):
            tables_ = {SIGNINS_LOG: "signins", AUDIT_LOG: "entra_audit"}
            self._oldest = {k: identity._rows(self.case, f"SELECT min(ts_utc) AS at FROM {t}") for k, t in tables_.items()} if self.has_base else {}
            self._oldest = {k: rows[0]["at"] if rows else None for k, rows in self._oldest.items()} | {UNIFIED_LOG: self.who.oldest, SHORT_LOG: self.who.oldest_short}
        return parse_utc(at) if (at := self._oldest.get(log)) else None

    def unsure(self, sids: Collection[str]) -> bool:
        """Licences du client pas connues à la lecture de ces sources : l'outil a supposé la durée la plus courte."""
        return any(_UNKNOWN.search(q.get("reason") or "") for sid in sids for q in parts.of(self.report, sid) if readings.short_retention(q))

    def available(self, sids: Collection[str]) -> tuple[list[Interval], list[Interval]]:
        """(périodes demandées, périodes que Microsoft avait encore) de ces sources ; le début suit le plus ancien événement reçu."""
        found = [q for sid in sids for q in parts.of(self.report, sid)]
        asked, (_, known) = parts.union([i for q in found if (i := parts.asked(q))]), readings.received(found)
        if known and asked and (first := self.oldest(_log_of(sids))) and asked[0][0] < first < known[0][0]:
            known = [(first, known[0][1]), *known[1:]]
        return asked, known

    # --- sessions et applications ---
    def ticked(self) -> set[str]:
        """Sessions encore cochées malveillantes, sans la casse."""
        if not hasattr(self, "_ticked"):
            self._ticked = {k.lower() for k in db.malicious_sessions(self.case)} if self.has_base else set()
        return self._ticked

    def by_session(self) -> dict[str, list[Search]]:
        out: dict[str, list[Search]] = {}
        for s in self.found[SESSIONS]:
            if (key := s.raw["session"].lower()) in self.ticked():
                out.setdefault(key, []).append(s)
        return out

    def by_app(self) -> dict[str, list[Search]]:
        out: dict[str, list[Search]] = {}
        for s in self.found[APPS]:
            out.setdefault(s.raw["app"], []).append(s)
        return out

    def known(self, kind: str, key: str | None = None, name: str | None = None) -> list[Interval]:
        """Périodes qu'une extraction a couvertes sous ce nom, le compte de base par défaut."""
        name = name or self.who.base
        if kind == SHARED:
            return [s.span for s in self.found[SHARED] if s.state == READ]
        if kind == APPS:
            return applications.covered(self.case, key, applications.ACCOUNT, name)
        if kind == ENTRY:
            return activity.covered_intervals(names.view(self.case.read_entry(), name, self.typed))
        report = names.view(self.case.read_activity(), name, self.typed)
        if kind == ACTIVITY:
            return activity.covered_intervals(report)
        searched = (report or {}).get("covered_sessions") or {}
        return [(parse_utc(c["from_utc"]), parse_utc(c["to_utc"])) for c in searched.get(activity.session_key_in(searched, key)) or []]

    def held(self, kind: str, found: list[Search], key: str | None = None) -> list[Search]:
        """Ce que le compte de base n'a pas eu : un alias resté en échec ne se voit que dans le tableau des noms."""
        if kind == SHARED:  # une recherche reprend tous les chemins : la dernière vaut pour toutes
            return [s for s in found[-1:] if s.state != READ]
        if kind == APPS:  # toutes les boîtes comprennent ce compte, et pas l'inverse
            read = {scope: applications.covered(self.case, key, scope) for scope in applications.SCOPES}
            return _held(found, lambda s: read[s.raw["scope"]], lambda new, old: new.raw["scope"] in (applications.ALL, old.raw["scope"]))
        known = self.known(kind, key)
        return _held(found, lambda s: known)

    # --- noms cherchés ---
    def by_name(self, line: str) -> dict[str | None, dict[str, list[Interval]]]:
        """{clé: {nom: périodes cherchées}} d'une ligne de l'audit unifié ; clé : session ou application, sinon None. Une recherche sur toutes les
        boîtes n'a pas de noms."""
        listed = [n.key for n in self.who.listed()]
        if line == lines.PERSISTENCE:
            return {None: {n: names.of_source(self.report, lines.LINES[line][0], n, self.typed) for n in listed}}
        if line == lines.SIGNINS:
            found = names.of_source(self.report, "ual", self.typed, self.typed) or any(names.of_source(self.report, "ual", n, self.typed) for n in listed)
            return {None: {n: names.of_source(self.report, "ual", n, self.typed) for n in listed}} if found else {}
        if line in (ACTIVITY, ENTRY):
            return {None: {n: self.known(line, None, n) for n in listed}}
        if line == SESSIONS:
            return {key: {n: self.known(SESSIONS, key, n) for n in listed} for key in self.by_session()}
        if line == APPS:
            alone = [app for app, found in self.by_app().items() if any(i["scope"] == applications.ACCOUNT for i in applications.intervals(self.case, app))]
            return {app: {n: self.known(APPS, app, n) for n in listed} for app in alone}
        return {}

    def _tries(self, line: str, found: list[Search]) -> list[Search]:
        """Recherches de cette ligne, avec leurs noms ; celles d'une ligne de la collecte sont dans ses lancements."""
        if line not in lines.LINES:
            return found
        sid, started = "ual" if line == lines.SIGNINS else lines.LINES[line][-1], {r["run"]: r.get("started_utc") for r in collection_runs(self.report)}
        tried = sorted((e for e in readings._attempts(self.case, sid) if e.get("from_utc") and e.get("to_utc") and e["status"] in (*DATA_STATUSES, *FAILED_SOURCES)), key=lambda e: e["run"])
        return [Search((parse_utc(e.get("asked_from_utc") or e["from_utc"]), parse_utc(e["to_utc"])), READ if e["status"] in DATA_STATUSES else FAILED, e, None, started.get(e["run"])) for e in tried]

    def names_said(self, line: str, key: str | None, found: list[Search]) -> dict | None:
        """{"short", "rows"} : « 1 nom sur 3 », et pour chaque nom du compte ce qui a été lu et ce qui ne l'a pas été. None pour une ligne jamais
        cherchée, ou un compte qui n'a qu'un nom."""
        covered = self.by_name(line).get(key) or {}
        rows = self.name_rows(line, covered, found) if len(covered) > 1 else []
        if not rows:
            return None
        done = sum(r["state"] == READ for r in rows)
        return {"short": f"{done} {'nom' if done < 2 else 'noms'} sur {len(covered)}", "rows": [{k: r[k] for k in ("name", "address", "kind", "read", "missing")} for r in rows]}

    def name_rows(self, line: str, covered: dict[str, list[Interval]], found: list[Search], needed: Iterable[Interval] = ()) -> list[dict]:
        """Pour chaque nom, ce qui a été lu, ce qui ne l'a pas été, et son état : « read », « partly », « failed » ou « never ». needed : ce que la demande
        devrait lire, en plus de ce qu'elle a lu sous un nom ou un autre. Rien pour une ligne jamais cherchée."""
        tried = self._tries(line, found)
        entry = self.entries.get(lines.LINES[line][-1] if line != lines.SIGNINS else "ual") or {} if line in lines.LINES else {}
        why = {n: r["reason"] for raw in (entry, *(s.raw for s in tried)) if (r := raw.get("refused_names")) for n in r["names"]}
        whole = parts.union([*needed, *(span for spans in covered.values() for span in spans), *(s.span for s in tried if s.state in (FAILED, STOPPED))])
        if not whole:
            return []
        kinds, rows = {n.key: n.kind for n in self.who.listed()}, []
        for name, spans in covered.items():
            mine = [s for s in tried if name in names.of(s.raw, self.typed)]
            lacking = [rest for span in whole for rest in parts.outside(span, spans)]
            missing: list[Dated | str] = []
            failed = False
            for n, s in enumerate(mine):
                if s.state in (FAILED, STOPPED):
                    left = parts.outside(s.span, [*spans, *(o.span for o in mine[n + 1:])])
                    at = f" le {parse_utc(s.started):%d/%m/%Y}" if s.started else ""
                    said = f", en échec{at} : {s.reason.rstrip('.')}" if s.state == FAILED else f", arrêtée{at} avant d'être lue"
                    missing += [dated(between(left), said)] if left else []
                    failed = failed or bool(left) and s.state == FAILED
                    lacking = [rest for span in lacking for rest in parts.outside(span, left)]
            if lacking:
                refused = f", refusé par Microsoft : {why[name].rstrip('.')}" if name in why else ""
                missing.append(dated(between(lacking), refused or ", pas cherché") if spans or missing or refused else "jamais cherché")
            failed = failed or bool(lacking) and name in why
            rows.append({"key": name, "state": READ if not missing else "partly" if spans else FAILED if failed else NEVER, "name": names.ID_LABEL if name == names.ID else name, "address": name != names.ID,
                         "kind": {names.ALIAS: "alias", identity.RETIRED: identity.RETIRED_NOTE}.get(kinds[name]),
                         "read": _pieces([between(spans) if spans else "rien"]), "missing": _pieces(missing or ["rien ne manque"])})
        return rows

    # --- fenêtre du point d'entrée ---
    def window(self) -> Interval | None:
        if not hasattr(self, "_window"):
            posed = db.posed_window(self.case) if self.has_base else None
            # Sans fenêtre posée ni session cochée, il n'y en a pas : inutile de relire toutes les connexions.
            self._window = entry.frame(self.case, self.cfg).window if posed or self.ticked() else None
        return self._window

    def _beyond(self) -> list[tuple[str, tuple, bool, bool]]:
        """[(source, manque de readings.beyond_window, jamais demandé, plus chez Microsoft)] : un même manque peut être les deux."""
        out, window = [], self.window()
        for section, missing in readings.beyond_window(self.case, window).items():
            sids = SIGNINS_PAIR if section == "failures" else ("entra_audit",)
            asked, _ = self.available(sids)
            for kind, *at in missing:
                if kind == "before":  # « rien n'a été lu » garde la date de la licence
                    first = self.oldest(_log_of(sids))
                    at = [min(at[0], first) if first and window[0] < first else at[0]]
                span = (window[0], at[0]) if kind == "before" else (at[0], window[1]) if kind == "after" else tuple(at) if kind == "hole" else window
                never = parts.outside(span, asked) if asked else []
                gone = kind != "after" and bool(asked) and never != [span] and not self.unsure(sids)
                out.append((_log_of(sids), (kind, *at), bool(never) or not gone, gone))
        return out

    def beyond_window(self, wanted: Callable[[bool, bool], bool] = lambda missing, gone: True) -> list[Dated]:
        """Ce que la fenêtre demande et que ni les connexions ni l'audit Entra n'ont : une phrase par manque, qui nomme les deux quand il est le même.
        wanted : choisit les manques, d'après ce que _beyond en dit."""
        out: dict[tuple, list[str]] = {}
        for log, what, missing, gone in self._beyond():
            if wanted(missing, gone):
                out.setdefault(what, []).append(log)

        def text(what: tuple, who: list[str]) -> Dated:
            kind, *at = what
            many = "connexions" in who
            name = " et ".join(who)
            read = f"{name} lu{'s' if len(who) > 1 else 'es' if many else ''}"
            if kind == "before":
                return dated(f"{read} depuis le ", when(to_iso(at[0])), " seulement : rien n'est connu avant")
            if kind == "after":
                return dated(f"{read} jusqu'au ", when(to_iso(at[0])), " seulement : rien n'est connu après")
            if kind == "nothing":
                return dated(f"{name} : rien n'a été lu, Microsoft ne garde ces données que depuis le ", when(to_iso(at[0])))
            return dated(f"{name} : rien n'a pu être lu ", between([(at[0], at[1])]))
        return [text(what, who) for what, who in out.items()]

    def trace(self) -> dict | None:
        """Dernier suivi des messages, s'il n'a pas tout donné : en échec, arrêté, ou messages trop anciens. « Aucun message à tracer » est un résultat."""
        found = entry._last_trace(self.case.read_entry()) or {}
        return found if found.get("status") in FAILED_SOURCES or (found.get("reason") or "").startswith(("Arrêtée", entry.OUT_OF_TRACE)) else None


# --- Les manques -----------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Limit:
    """Ce que Microsoft n'avait plus : le journal et sa date ; ou said, les mots de 1 Collecte après le nom de la ligne, sans date commune."""
    log: str = ""
    since: datetime | None = None
    said: Dated | str | None = None


@dataclass(frozen=True)
class Told:
    """Un manque en morceaux, pour réunir ceux qui ont la même raison. kind : « failed », « stopped » ou « unasked » ;
    line : la ligne de « Demander des données » à cocher."""
    kind: str
    what: str
    line: str = ""
    reason: str | None = None


@dataclass(frozen=True)
class Gap:
    """Un manque : sa phrase complète, et les pages dont il touche les données. filed : le rapport le cite. limits : ce n'est pas un manque, mais ce que
    Microsoft n'avait plus."""
    text: str
    pages: frozenset[str] = frozenset()
    filed: bool = True
    limits: tuple[Limit, ...] = ()
    told: Told | None = None


def _log_of(sids: Collection[str]) -> str:
    return SIGNINS_LOG if set(sids) & set(SIGNINS_PAIR) else AUDIT_LOG if "entra_audit" in sids else UNIFIED_LOG


def _pages(sids: Collection[str]) -> frozenset[str]:
    sids = {"signins" if sid == "ual" else sid for sid in sids}
    return frozenset(page for page, used in readings.PAGES.items() if sids & set(used))


def _source_gaps(p: Periods) -> list[Gap]:
    """Lignes de la collecte : en échec, pas lues, pas suivies d'un changement de dates, jamais demandées."""
    case, entries, out = p.case, p.entries, []
    # Réglages d'audit déjà demandés : leur échec se dit ici, leur date dans la ligne de chaque journal.
    asked = {readings.WITHOUT_DATE} if entries.get(readings.WITHOUT_DATE, {}).get("status") not in (None, "not_requested") else set()
    gone = SIGNINS_PAIR if lines.lapsed_signins(case, p.now) else ()
    shown = [sid for sid in readings.LABELS if sid not in asked and sid not in p.reading]
    older = readings.source_texts(case, shown, p.now)
    failed = [Gap(f"{SOURCE_LABELS.get(sid, sid)} : {tables.status_label(e['status'])}" + (f" — {e['reason']}" if e.get("reason") else ""), _pages([sid]), told=Told("failed", SOURCE_LABELS.get(sid, sid), lines.line_of(sid), e.get("reason")))
              for sid, e in entries.items() if e["status"] in FAILED_SOURCES and sid not in (*gone, *older) and sid not in p.reading]
    stop = " : pas encore collecté : "
    out += failed + [Gap(text, _pages([sid]), told=Told("stopped", SOURCE_LABELS.get(sid, sid), lines.line_of(sid), text.split(stop)[1].rstrip(".")) if stop in text else None) for sid, text in older.items()]
    out += [Gap(text, _pages(lines.LINES.get(key, (key,)))) for key, text in readings.lagging(case, readings.LABELS).items()]
    out += [Gap(text, _pages(sids), told=Told("unasked", text.split(" : ")[0], lines.line_of(sids[0]))) for sids, text, _ in readings.unasked(case, readings.LABELS)]
    return out + ([Gap(integrity.RESUME)] if case.stopped_by_an_old_version() else [])


def _retention_gaps(p: Periods) -> list[Gap]:
    """Sources de la collecte dont Microsoft n'avait plus tout. Les connexions et leur partie de l'audit unifié sont une seule lecture : rien n'est dit de
    ce que l'une a donné à la place de l'autre."""
    out, shown = [], p.case.shown_sources()
    for sid, e in shown.items():
        if not e.get("reason") or sid in p.reading or not readings.short_retention(e):
            continue
        sids = SIGNINS_PAIR if sid in SIGNINS_PAIR else (sid,)
        found = [q for s in sids for q in parts.of(p.report, s)]
        asked, known = p.available(sids)
        if sid in SIGNINS_PAIR:
            other = shown.get("ual") or {}
            if not found or sid == "signins" and other.get("reason") and readings.short_retention(other):  # en échec, ou dit par l'autre
                continue
        since = known[0][0] if known and asked and asked[0][0] < known[0][0] else None if known else readings.kept_since(p.report, sids)
        holes = [h for h in readings.holes(known) if parts.outside(h, asked) != [h]]
        if known and asked and since is None and not holes:
            continue
        text, m = e["reason"], _SINCE.search(e["reason"])
        if m and since and since < parse_utc(m[1]):
            text = text[:m.start(1)] + to_iso(since) + text[m.end(1):]
        since = since or (parse_utc(m[1]) if m and not asked else None)
        label = SOURCE_LABELS.get(sid, sid)
        if sid == lines.LINES[lines.TAMPERING][-1]:
            limits = (Limit(said=dated(f"{label} : ", GUARANTEED, when(to_iso(since)), ONLY_PREMIUM) if since else f"{label}{ONLY_PREMIUM}"),)
        else:
            limits = (*([Limit(_log_of(sids), since)] if since else []), *([Limit(said=dated(f"{label} : rien n'a pu être lu ", between(holes)))] if holes else []))
        out.append(Gap(f"{label} : {text}", _pages([sid]), limits=() if _UNKNOWN.search(e["reason"]) or p.unsure(sids) else limits))
    return out


def _label(kind: str, raw: dict) -> str:
    return f"Session {raw['session']}" if kind == SESSIONS else LABELS[kind]


def _limits_of(kind: str, s: Search, read: list[Interval]) -> tuple[Limit, ...]:
    """Ce que Microsoft n'avait plus de cette recherche, et qu'aucune autre n'a lu."""
    if s.state != READ:
        return ()
    if kind == SHARED:
        words = [dated(GUARANTEED, when(to_iso(s.since)))] if s.since else []
        words += [m[0] for m in [_GUESTS.search(s.raw.get("reason") or "")] if m]
        return tuple(Limit(said=dated(f"{LABELS[SHARED]} : ", w)) for w in words)
    return (*([Limit(UNIFIED_LOG, s.since)] if _lost(s, read) else []), *([Limit(SHORT_LOG, s.short)] if s.short else []))


def _search_gaps(p: Periods, page: str | None = None) -> list[Gap]:
    """Recherches en échec, coupées par un arrêt ou plus anciennes que la conservation, sauf ce qu'une autre a lu depuis, et ce que le dossier ne regarde
    plus. page : la seule qui compte."""
    out, seen = [], {}
    groups = [(ACTIVITY, None, p.found[ACTIVITY]), (ENTRY, None, p.found[ENTRY]), (SHARED, None, p.found[SHARED]),
              *((SESSIONS, key, found) for key, found in p.by_session().items()), *((APPS, app, found) for app, found in p.by_app().items())]
    malicious = applications.malicious(p.case) if p.found[APPS] else {}
    for kind, key, found in groups:
        pages = _app_pages(key in malicious) if kind == APPS else frozenset(readings.CUT_PAGES["Activité" if kind == SESSIONS else LABELS[kind]])
        if page and page not in pages:  # la fenêtre du point d'entrée se calcule sur toutes les connexions
            continue
        held, known = {id(s): s for s in p.held(kind, found, key) if s.state != RUNNING}, parts.union(p.known(kind, key))
        read = _available(found, known)
        for s in found[-1:] if kind == SHARED else found:
            limits = _limits_of(kind, s, read)
            if id(s) not in held and not limits or not p.counts(kind, s.span):
                continue
            if s.unsure:
                limits = ()
            if kind == APPS:  # le rapport en parle par applications.gap_lines ; les autres pages ne montrent que ce compte
                only_there = id(s) in held and not parts.outside(s.span, known)
                out.append(Gap("", frozenset({"applications"}) if only_there else pages, filed=False, limits=limits))
                continue
            head = filed(dated(f"{_label(kind, s.raw)} ", between([s.span]), " : "), utc="")
            cause = s.kept_reason if s.state == READ else (f"pas lu — {s.why}" if s.why else NOT_READ) if s.state == STOPPED else tables.status_label(s.raw["status"]) + (
                f" — {s.raw['reason']}" if s.raw.get("reason") else "")
            # Le dernier essai d'une même période l'emporte.
            told = Told("failed", LABELS[kind], kind, s.raw.get("reason")) if s.state == FAILED else None
            seen[(kind, key, s.span)] = Gap(Said(head + cause, head.dates), pages, limits=limits, told=told)
    return [*seen.values(), *out]


def _app_pages(malicious: bool) -> frozenset[str]:
    return frozenset(readings.CUT_PAGES["Application"] if malicious else ("applications",))


def _entry_gaps(p: Periods, page: str | None = None) -> list[Gap]:
    """Fenêtre et suivi des messages. La fenêtre se calcule sur toutes les connexions : une autre page n'en a pas besoin."""
    if page not in (None, "entry") or not (window := p.window()):
        return []
    here, out = frozenset({"entry"}), []
    if not p.tracing and (p.case.read_entry() or {}).get("extractions"):
        last, todo = p.trace(), entry.pending(p.case, p.cfg, p.now)
        if todo["ids"] or todo["recipient_intervals"]:  # sinon le suivi n'a plus rien à demander
            if not todo["traceable"]:
                out.append(Gap(f"Point d'entrée, suivi des messages : {OLD_MESSAGES}, {entry.OUT_OF_TRACE}.", here, limits=(Limit(said=f"{LABELS[ENTRY]} : {OLD_MESSAGES}"),)))
            elif last:
                out.append(Gap(f"Point d'entrée, suivi des messages : {last['reason']}", here))

    def add(said: list[Dated], limits: tuple[Limit, ...] = ()) -> None:
        if said:
            out.append(Gap(filed(dated("Point d'entrée, fenêtre ", between([window]), " : ", dated_join(" ; ", said), ".")), here, limits=limits))
    add(p.beyond_window(lambda missing, gone: missing))
    limits = tuple(Limit(log, what[1]) if what[0] != "hole" else Limit(said=dated(f"{log[0].upper()}{log[1:]} : rien n'a pu être lu ", between([what[1:]])))
                   for log, what, _, gone in p._beyond() if gone)
    add(p.beyond_window(lambda missing, gone: gone), limits)
    return out


def _cut_gaps(p: Periods) -> list[Gap]:
    """Recherches coupées par Microsoft, dans les mots des copies. Une session décochée n'y est pas, ni une plage qui ne l'est plus, ni ce que la fenêtre
    actuelle ne touche pas."""
    out: dict[str, tuple[set[str], bool]] = {}
    seen: dict = {}
    for page in readings.PAGES:  # le rapport n'a rien d'une application pas jugée malveillante
        for s, text in readings.cut_searches(p.case, page, p.cfg, seen):
            if s.get("session") and s["session"].lower() not in p.ticked():
                continue
            if text.startswith(f"{LABELS[ACTIVITY]} du ") and not p.counts(ACTIVITY, (parse_utc(s["from_utc"]), parse_utc(s["to_utc"]))):
                continue
            known, told = out.get(text, (set(), False))
            out[text] = (known | {page}, told or page != "applications")
    return [Gap(text, frozenset(pages), told) for text, (pages, told) in out.items()]


def name_gaps(p: Periods) -> list[Gap]:
    """Ancienne adresse pas cherchée avant le renommage, et adresse de messagerie pas cherchée pour les mails reçus."""
    if not p.who.former and not p.who.mail:
        return []
    out: list[Gap] = []
    malicious = applications.malicious(p.case) if p.found[APPS] else {}
    for line in (lines.SIGNINS, lines.PERSISTENCE, ACTIVITY, SESSIONS, ENTRY, APPS) if p.who.former else ():
        for key, covered in p.by_name(line).items():
            whole = parts.union([span for spans in covered.values() for span in spans])
            pages = (_app_pages(key in malicious) if line == APPS else _pages(["signins"]) if line == lines.SIGNINS else
                     frozenset(readings.CUT_PAGES["Historique de persistance"]) if line == lines.PERSISTENCE else
                     frozenset(readings.CUT_PAGES["Activité" if line == SESSIONS else LABELS[line]]))
            for old, rename in p.who.former.items():
                until = parse_utc(rename.until)
                before = [(a, min(b, until)) for a, b in whole if a < until]
                if lacking := parts.union([rest for span in before for rest in parts.outside(span, covered.get(old) or [])]):
                    out.append(Gap(filed(dated(f"Pas cherché sous l'ancienne adresse `{old}`, ", between(lacking), ".")), pages, line != APPS or key in malicious,
                                   told=Told("named", "Connexions de l'audit unifié" if line == lines.SIGNINS else LABELS.get(line) or lines.LABELS[line], line)))
    if (mail := p.who.mail) and (report := p.case.read_entry()):
        traced = [names.spans(names.view(report, n, p.typed).get("recipient_traced")) for n in (p.who.base, mail)]
        if lacking := parts.union([rest for span in traced[0] for rest in parts.outside(span, traced[1])]):
            out.append(Gap(filed(dated(f"Mails reçus pas cherchés sous l'adresse principale de messagerie `{mail}`, ", between(lacking), ".")), frozenset({"entry"})))
    return out


def name_lines(case: Case, cfg: Config, page: str | None) -> list[str]:
    """Les mêmes, en tête d'une copie de cette page."""
    who = identity.of(case)
    if not who.former and not who.mail:
        return []
    return list(dict.fromkeys(g.text for g in name_gaps(Periods(case, cfg, utcnow())) if page in g.pages))


def gaps(p: Periods, page: str | None = None) -> list[Gap]:
    """Tout ce qui manque, puis ce que Microsoft n'avait plus, dans l'ordre du rapport. Rien dans un dossier jamais collecté. page : la seule qui compte."""
    if p.report is None:
        return []
    return [*_source_gaps(p), *_search_gaps(p, page), *_entry_gaps(p, page), *_cut_gaps(p), *_retention_gaps(p), *name_gaps(p)]


def mention(p: Periods, found: Iterable[Gap]) -> Dated | None:
    """Ligne neutre d'une page : « Microsoft ne gardait rien avant le 24/11/2026 14:05 : audit Entra. » Plusieurs lectures d'un journal : la date la plus
    ancienne, ou l'heure d'un événement plus ancien, que la page peut montrer."""
    limits = [limit for g in found for limit in g.limits]
    since: dict[str, datetime] = {}
    for limit in limits:
        if limit.since:
            since[limit.log] = min(limit.since, since.get(limit.log, limit.since))
    by_date: dict[str, list[str]] = {}
    for log in (log for log in LOGS if log in since):
        at = min(since[log], p.oldest(log) or since[log])
        by_date.setdefault(to_iso(at)[:16], [to_iso(at)]).append(log)
    said: list[Dated | str] = []
    if by_date:
        said.append(dated(NOTHING_BEFORE.removesuffix("avant le "), dated_join(" ; ", [dated("avant le ", when(at), f" : {', '.join(who)}") for at, *who in by_date.values()]), "."))
    said += [dated(text, ".") for text in dict.fromkeys(limit.said for limit in limits if limit.said)]
    return dated_join(" ", said) if said else None


def touched(case: Case, cfg: Config, page: str, now: datetime, running: Collection[str] = ()) -> dict:
    """{"gaps": les données de cette page ont un manque, "kept": [ce que Microsoft n'en avait plus]}."""
    p = Periods(case, cfg, now, running)
    found = [g for g in gaps(p, page) if page in g.pages]
    said = mention(p, found)
    return {"gaps": any(not g.limits for g in found), "kept": _pieces([said]) if said else []}


# --- « Que récupérer ? » ----------------------------------------------------------------------------------------------------------------

def _not_given(p: Periods, line: str) -> list[Dated | str]:
    """Compte supprimé, et ce que Microsoft n'en donne plus."""
    user = p.entries.get(sources_mod.USER_SOURCE) or {}
    out: list[Dated | str] = []
    if line == lines.SIGNINS and (user.get("gone") or user.get("status") == "no_account"):
        out.append(dated("compte supprimé le ", when(user["deleted_utc"])) if user.get("deleted_utc") else user["reason"] if user["status"] == "no_account" else "compte introuvable")
    why: dict[str, list[str]] = {}
    for sid in lines.LINES[line]:
        if sid != sources_mod.USER_SOURCE and (p.entries.get(sid) or {}).get("status") == "no_account":
            why.setdefault(p.entries[sid]["reason"], []).append(SOURCE_LABELS.get(sid, sid))
    whole = len(lines.LINES[line])
    return out + [text if len(names) == whole else f"{', '.join(names)} : {text}" for text, names in why.items()]


def _source_said(p: Periods, line: str, row: dict) -> list[Dated | str]:
    """Ce que la période lue ajoute à l'état d'une ligne de la collecte."""
    out: list[Dated | str] = []
    if line in lines.DATED_LINES:
        sids = SIGNINS_PAIR if line == lines.SIGNINS else (lines.LINES[line][-1],)
        found = [q for sid in sids for q in parts.of(p.report, sid)]
        spans, _ = readings.received(found)
        _, known = p.available(sids)
        if known:
            out.append(dated("lue ", between(known)))
        asked = parts.union([i for q in found if (i := parts.asked(q))])
        if line == lines.AUDIT:
            out += readings.entra_audit_reach(p.case, p.oldest(AUDIT_LOG))
        elif line == lines.TAMPERING:
            if asked and known and asked[0][0] < known[0][0]:
                out.append(dated(GUARANTEED, when(to_iso(known[0][0])), ONLY_PREMIUM))
            elif spans and not known and (dates := [parse_utc(m[1]) for q in found if (m := _GUARANTEED.search(q.get("reason") or ""))]):
                out.append(dated("rien à lire : ", NOTHING_BEFORE, when(to_iso(min(dates)))))
        elif spans and not known and (since := readings.kept_since(p.report, sids)):
            out.append(dated(NOTHING_BEFORE, when(to_iso(since))))
        elif asked and known and asked[0][0] < known[0][0]:
            out.append(dated(NOTHING_BEFORE, when(to_iso(known[0][0]))))
        if line != lines.AUDIT and (holes := readings.holes(known)):
            out.append(dated("rien n'a pu être lu ", between(holes)))
        shorter = [at for q in found if (m := _SHORT_SINCE.search(q.get("reason") or "")) and (at := parse_utc(m[1]))]
        if shorter:
            out.append(dated(SHORT_SERVICES, when(to_iso(min(shorter)))))
        out += _cut_texts(readings.attempts_of(p.case, line)) + _discarded(found)
    out += _not_given(p, line)
    for sid in lines.LINES[line]:
        e = p.entries.get(sid) or {}
        if row["failed"] and e.get("status") in FAILED_SOURCES and lines.asked_before(e):
            where = dated(" ", between([(parse_utc(e["from_utc"]), parse_utc(e["to_utc"]))])) if line in lines.DATED_LINES and e.get("from_utc") and e.get("to_utc") else ""
            label = SOURCE_LABELS.get(sid, sid)
            # Une ligne datée ne nomme que sa source ; les autres se nomment devant leur échec.
            first = f"{label} : " if line in lines.DATED_LINES and sid not in (*SIGNINS_PAIR, lines.LINES[line][-1]) else ""
            name = f", {label}" if line not in lines.DATED_LINES or sid == "ual" else ""
            out.append(dated(first, "en échec", where, name, f" : {(e.get('reason') or 'raison non disponible').rstrip('.')}"))
    return out


def _activity_said(p: Periods) -> list[Dated | str]:
    found, known = p.found[ACTIVITY], parts.union(p.known(ACTIVITY))
    held, note = p.held(ACTIVITY, found), p.note(ACTIVITY)
    elsewhere = p.period and parts.outside(p.period, known)
    out = _read_said(found, _available(found, known), known, ", sur les plages malveillantes ; pas cherchée ailleurs" if elsewhere else "", note) + _unfinished(held, note)
    left = subtract(activity.plan(p.case, p.cfg)["intervals"], parts.union([s.span for s in held])) if p.has_base and (found or known) else []
    return out + ([dated("reste à extraire ", between(left))] if left else [])


def _entry_said(p: Periods) -> list[Dated | str]:
    found = p.found[ENTRY]
    out: list[Dated | str] = []
    if window := p.window():
        beyond = p.beyond_window()
        out.append(dated("Fenêtre ", between([window])))
        out += beyond
    known, note = parts.union(p.known(ENTRY)), p.note(ENTRY)
    out += _read_said(found, _available(found, known), known, note=note) + _unfinished(p.held(ENTRY, found), note)
    report = p.case.read_entry()
    if not (report or {}).get("extractions"):
        return out if found else [*out, "pas lancée"]
    last = entry._last_trace(report) or {}
    todo = entry.pending(p.case, p.cfg, p.now) if window else {"ids": [], "recipient_intervals": [], "traceable": True}
    n, waiting = len(todo["ids"]), bool(todo["ids"] or todo["recipient_intervals"])
    left = f"{n} {'message reste' if n == 1 else 'messages restent'} à demander" if n else "des messages restent à demander"
    if p.tracing:
        out.append("suivi des messages en cours")
    elif waiting and not todo["traceable"]:
        out.append(f"suivi des messages : {OLD_MESSAGES}")
    elif waiting and last.get("status") == "error":
        out.append(f"suivi des messages en échec : {(last.get('reason') or 'raison non disponible').rstrip('.')} ; {left}")
    elif waiting:
        out.append(f"suivi des messages : {left}")
    elif window:
        out.append("suivi des messages fini")
    return out


def _shared_said(p: Periods) -> list[Dated | str]:
    found, known = p.found[SHARED], parts.union(p.known(SHARED))
    last = [s for s in found if s.state == READ][-1:]
    return _read_said(last, _available(last, known), known) + _unfinished(p.held(SHARED, found))


def _discarded(raw: Iterable[dict]) -> list[str]:
    """Événements d'un autre compte que l'outil n'a pas écrits."""
    n = sum(i.get("other_accounts") or 0 for i in raw)
    return [names.discarded_text(n)] if n else []


def _one_session(p: Periods, key: str, found: list[Search]) -> dict:
    known, held = parts.union(p.known(SESSIONS, key)), p.held(SESSIONS, found, key)
    return _one(found[-1].raw["session"], _read_said(found, _available(found, known), known), known, held, p.period)


def _one(name: str, said: list[Dated | str], known: list[Interval], held: list[Search], period: Interval | None) -> dict:
    said = said + _unfinished(held)
    never = parts.outside(period, [*known, *(s.span for s in held)]) if period else []
    if never:
        said.append(dated("pas cherchée ", between(never)))
    states = {s.state for s in held}
    return {"name": name, "said": said, "state": next((s for s in (RUNNING, FAILED, STOPPED) if s in states), READ)}


def _one_app(p: Periods, app: str, name: str, found: list[Search]) -> dict:
    """La phrase d'une application, la même dans 1 Collecte et dans 3 Extraction : dates, portée, échec et sa portée. Une recherche sur toutes les
    boîtes vaut aussi pour ce compte, et pas l'inverse."""
    mine, every = p.known(APPS, app), parts.union(applications.covered(p.case, app, applications.ALL))
    said: list[Dated | str] = []
    for scope, known in ((applications.ALL, every), (applications.ACCOUNT, subtract(parts.union(mine), every))):
        some = [s for s in found if s.raw["scope"] == scope]
        more = f", {applications.SCOPE_LABELS[scope]}"
        # Une coupure se juge parmi toutes les recherches : une autre a pu lire la même période.
        said += _read_said(some, _available(some, known), known, more, cuts=False) if known else []
    said += _cut_texts([s.raw for s in found if s.state == READ])
    return _one(name, said, parts.union(mine), p.held(APPS, found, app), p.period)


def apps_said(case: Case, now: datetime, running: Collection[str] = ()) -> dict[str, Dated]:
    """{application: sa phrase} de celles qui ont été cherchées, pour la carte « Applications » de 3 Extraction."""
    p = Periods(case, None, now, running)
    return {app: dated_join(" ; ", _one_app(p, app, app, found)["said"]) for app, found in p.by_app().items()}


def _counted(items: list[dict], unsearched: int = 0) -> list[str]:
    """« 11 sur 12, 1 en échec »."""
    def n(state: str) -> int:
        return sum(i["state"] == state for i in items)
    more = [f"{n(state)} {what}" for state, what in ((FAILED, "en échec"), (STOPPED, "arrêtées" if n(STOPPED) > 1 else "arrêtée"), (RUNNING, "en cours")) if n(state)]
    more += [f"{unsearched} {'cochée pas cherchée' if unsearched == 1 else 'cochées pas cherchées'}"] if unsearched else []
    return [", ".join([f"{n(READ)} sur {len(items)}", *more])]


def block(p: Periods, rows: list[dict]) -> list[dict]:
    """Les onze lignes : celles de la collecte (lines.view), complétées, puis les cinq extractions, sans case."""
    out = []
    for row in rows:
        line = row["line"]
        running = bool(p.reading & set(lines.LINES[line]))
        out.append({**row, "said": _pieces(_source_said(p, line, row) if row["asked"] else []), "running": running, "items": [],
                    "names": p.names_said(line, None, [])})
    def shown(one: dict) -> dict:
        return {**one, "said": _pieces(one["said"])}
    sessions = [shown(_one_session(p, key, found)) | {"names": p.names_said(SESSIONS, key, found)} for key, found in p.by_session().items()]
    titles = {a.app_id: a.name for a in applications.known(p.case).apps} if p.found[APPS] else {}
    apps = [shown(_one_app(p, app, titles.get(app) or app, found)) | {"names": p.names_said(APPS, app, found)} for app, found in p.by_app().items()]
    unsearched = sum(not k.startswith("nosession:") for k in p.ticked() - set(p.by_session())) if sessions else 0
    for kind, said, items in ((ACTIVITY, _activity_said(p), []), (ENTRY, _entry_said(p), []), (SHARED, _shared_said(p), []),
                              (SESSIONS, _counted(sessions, unsearched) if sessions else [], sessions), (APPS, _counted(apps) if apps else [], apps)):
        out.append({"line": kind, "label": LABELS[kind], "extraction": True, "checked": False, "state": None, "said": _pieces([*(said or ["pas lancée"]), *_discarded(s.raw for s in p.found[kind])]), "items": items,
                    "names": p.names_said(kind, None, p.found[kind]) if kind in (ACTIVITY, ENTRY) else None})
    return out

