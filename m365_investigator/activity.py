"""Plages d'activité des sessions malveillantes, et attribution de chaque événement.

Une session est malveillante si l'analyste l'a cochée (session_verdicts), et
légitime si elle ne l'est pas et compte au moins une connexion réussie. Une
session faite seulement d'échecs n'est ni l'une ni l'autre et n'intervient nulle
part.

Fenêtre active d'une session : [première connexion − marge avant, dernière +
marge après]. Les sessions malveillantes, triées par première connexion, forment
des suites : une session rejoint la suite en cours sauf si une connexion réussie
d'une session légitime tombe strictement entre la dernière connexion de la suite
et sa propre première connexion. Une plage couvre une suite, marges comprises.

Rien ici n'est stocké : plages et attributions sont recalculées à chaque
lecture, à partir des verdicts du moment. Cocher ou décocher une session ne
déclenche donc aucune requête.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta

import duckdb

from . import app_events, correlation, db, identity, ipinfo, names, parts
from . import sources as sources_mod
from .activity_parsers import FOLDER_REFERRAL, detail, with_folder_note
from .case import Case
from .config import Config
from .raw_records import RawRecords
from .timeutil import parse_utc, to_iso

SAME_SESSION = "hors plage, même session"  # à la place du numéro de la plage
SAME_NUMBER = "hors plage, même numéro de corrélation"  # Microsoft n'a pas donné la session
BY_APPLICATION = "hors plage, par {}"  # événement d'une application jugée malveillante
ATTRIBUTIONS = ("time", "session", "ip", "legitimate", "unattributed")  # toujours comptées dans une plage ; LINKED et APP, seulement s'il y en a
LINKED, APP = "linked", "app"  # session cochée trouvée par le numéro de corrélation ; application malveillante
Interval = tuple[datetime, datetime]


@dataclass
class SessionInfo:
    key: str
    first: datetime
    last: datetime
    malicious: bool
    any_success: bool
    ips: set[str] = field(default_factory=set)
    success_times: list[datetime] = field(default_factory=list)

    @property
    def pseudo(self) -> bool:
        """Sans identifiant dans la source : une IP sur un jour."""
        return self.key.startswith("nosession:")

    @property
    def legitimate(self) -> bool:
        return not self.malicious and self.any_success


@dataclass
class Range:
    range_id: int
    start: datetime
    end: datetime
    sessions: list[str]
    ips: set[str]

    def as_dict(self) -> dict:
        return {"range_id": self.range_id, "from_utc": to_iso(self.start), "to_utc": to_iso(self.end),
                "sessions": self.sessions, "ips": sorted(self.ips)}


def margins(cfg: Config) -> tuple[timedelta, timedelta]:
    return (timedelta(minutes=cfg.activity_margin_before_minutes),
            timedelta(minutes=cfg.activity_margin_after_minutes))


def load_sessions(case: Case) -> list[SessionInfo]:
    by_key: dict[str, SessionInfo] = {}
    for r in db.sessions(case):
        by_key[r["session_key"]] = SessionInfo(
            key=r["session_key"], first=parse_utc(r["first_ts_utc"]), last=parse_utc(r["last_ts_utc"]),
            malicious=bool(r["malicious"]), any_success=bool(r["any_success"]))
    for s in db.signins_of(case):
        info = by_key.get(s["session_key"])
        if info is None:
            continue
        if s["ip"]:
            info.ips.add(s["ip"])
        if s["success"]:
            info.success_times.append(parse_utc(s["ts_utc"]))
    return list(by_key.values())


def build_ranges(sessions: list[SessionInfo], before: timedelta, after: timedelta) -> list[Range]:
    malicious = sorted((s for s in sessions if s.malicious), key=lambda s: (s.first, s.key))
    legit_success = sorted(t for s in sessions if s.legitimate for t in s.success_times)
    suites: list[list[SessionInfo]] = []
    for s in malicious:
        if suites:
            last = max(x.last for x in suites[-1])
            if not any(last < t < s.first for t in legit_success):
                suites[-1].append(s)
                continue
        suites.append([s])
    return [Range(range_id=n, start=min(x.first for x in suite) - before, end=max(x.last for x in suite) + after,
                  sessions=[x.key for x in suite], ips=set().union(*(x.ips for x in suite)))
            for n, suite in enumerate(suites, start=1)]


# --- Intervalles -------------------------------------------------------------

def merge(intervals: list[Interval]) -> list[Interval]:
    """Fusionne les intervalles qui se recouvrent ou se touchent."""
    out: list[list[datetime]] = []
    for start, end in sorted(intervals):
        if out and start <= out[-1][1]:
            out[-1][1] = max(out[-1][1], end)
        else:
            out.append([start, end])
    return [(a, b) for a, b in out]


def subtract(intervals: list[Interval], covered: list[Interval]) -> list[Interval]:
    """Parties des intervalles que covered ne couvre pas."""
    out = []
    for start, end in merge(intervals):
        pieces = [(start, end)]
        for c_start, c_end in merge(covered):
            next_pieces = []
            for a, b in pieces:
                if c_end <= a or c_start >= b:
                    next_pieces.append((a, b))
                    continue
                if a < c_start:
                    next_pieces.append((a, c_start))
                if c_end < b:
                    next_pieces.append((c_end, b))
            pieces = next_pieces
        out += pieces
    return out


def covered_intervals(report: dict | None) -> list[Interval]:
    return [(parse_utc(c["from_utc"]), parse_utc(c["to_utc"])) for c in (report or {}).get("covered", [])]


def plan(case: Case, cfg: Config, asked: list[str] | None = None) -> dict:
    """Plages du moment et intervalles qui restent à extraire : ceux où le compte de base n'a pas été cherché. asked : noms d'un lancement (names.chosen),
    dont searches dit les recherches, [(début, fin, noms)]."""
    sessions, report, typed = load_sessions(case), case.read_activity(), case.info.upn
    ranges = build_ranges(sessions, *margins(cfg))
    wanted = merge([(r.start, r.end) for r in ranges])
    base = identity.of(case).base
    left = {n: subtract(wanted, covered_intervals(names.view(report, n, typed))) for n in dict.fromkeys([base, *(asked or ())])}
    return {"ranges": ranges, "intervals": left[base], "searches": names.split({n: left[n] for n in asked or [base]})}


def session_key_in(known: dict, session: str) -> str | None:
    """Clé de known qui désigne cette session : un identifiant de session se compare sans la casse."""
    return next((k for k in known if k.lower() == session.lower()), None)


def session_plan(case: Case, asked: list[str] | None = None, only: Collection[str] | None = None) -> dict:
    """{"ids", "pseudo", "todo"} : sessions cochées qui ont un identifiant, nombre de celles qui n'en ont pas, et recherches qui restent à
    faire, [(identifiant, début, fin, noms)], sur toute la période du dossier. asked : noms du lancement, le compte
    de base seul par défaut. only : identifiants choisis un par un, toutes par défaut."""
    ticked = sorted((s for s in load_sessions(case) if s.malicious), key=lambda s: (s.first, s.key))
    picked = None if only is None else {k.lower() for k in only}
    pseudo = sum(s.pseudo for s in ticked)
    ids, period = [s.key for s in ticked if not s.pseudo and (picked is None or s.key.lower() in picked)], case.collected_period()
    report, typed, todo = case.read_activity(), case.info.upn, []
    asked = asked or [identity.of(case).base]
    for session in ids if period else ():
        left = {}
        for n in asked:
            searched = names.view(report, n, typed).get("covered_sessions") or {}
            known = names.spans(searched.get(session_key_in(searched, session)))
            left[n] = [(parse_utc(a), parse_utc(b)) for a, b in parts.after((parse_utc(period["from_utc"]), parse_utc(period["to_utc"])), known)]
        todo += [(session, to_iso(a), to_iso(b), who) for a, b, who in names.split(left)]
    return {"ids": ids, "pseudo": pseudo, "todo": todo}


# --- Attribution --------------------------------------------------------------

@dataclass(frozen=True)
class Named:
    """Ce qu'un événement nomme comme sien, sans la casse. linked : Microsoft n'a pas donné ses sessions, son numéro de corrélation les a trouvées."""
    sessions: frozenset[str] = frozenset()
    apps: frozenset[str] = frozenset()
    linked: bool = False


NOTHING = Named()


@dataclass
class Attribution:
    """Ce dont attribute a besoin, calculé une fois par lecture : la même règle pour
    les vues Activité, Compte, Exfiltration et Timeline."""
    ranges: list[Range]
    legit_windows: list[tuple[datetime, datetime, SessionInfo]]
    legit_keys: set[str]
    # IP d'une session malveillante, qui n'est pas aussi celle d'une session légitime.
    attacker_ips: set[str] = field(default_factory=set)
    malicious_ids: frozenset[str] = frozenset()  # sessions cochées, sans la casse ; une pseudo-session n'a pas d'identifiant
    apps: dict[str, str] = field(default_factory=dict)  # {identifiant: nom} des applications jugées malveillantes
    links: correlation.Links = field(default_factory=correlation.Links)

    def inside(self, t: datetime) -> list[Range]:
        return [rg for rg in self.ranges if rg.start <= t <= rg.end]

    def named(self, ts_utc: str | None, entra: dict | None = None, audit: dict | None = None) -> Named:
        """entra, audit : enregistrements de l'événement dans l'audit Entra et dans l'audit unifié, l'un ou les deux."""
        sessions, linked = self.links.of(ts_utc, entra, audit)
        return Named(sessions, frozenset(app_events.authors(audit)) if audit else frozenset(), linked)

    def place(self, ts_utc: str | None, named: Named = NOTHING) -> int | str | None:
        """Numéro de la plage ; hors de toute plage, SAME_SESSION ou SAME_NUMBER pour un événement d'une session cochée, puis BY_APPLICATION pour
        celui d'une application malveillante ; None pour un autre, ou sans heure."""
        if not ts_utc:
            return None
        if inside := self.inside(parse_utc(ts_utc)):
            return inside[0].range_id
        if named.sessions & self.malicious_ids:
            return SAME_NUMBER if named.linked else SAME_SESSION
        return next((BY_APPLICATION.format(name) for app, name in self.apps.items() if app in named.apps), None)

    def may_be_placed(self, audit_data: str | None) -> bool:
        """Faux pour un enregistrement, gardé en texte, que rien ne peut placer hors des plages : inutile de le décoder."""
        text = (audit_data or "").lower()
        return any(i in text for i in (*self.malicious_ids, *self.apps)) or bool(self.links) and '"intersystemsid"' in text

    def of(self, ts_utc: str | None, ip: str | None = None, named: Named = NOTHING) -> str | None:
        """None sans heure ou hors de toute plage, sauf pour un événement d'une session cochée ou d'une application malveillante. Dans une plage,
        toute session cochée du dossier compte, puis les sessions normales, puis l'IP, sous sa forme canonique. Sans session normale active, les mêmes
        règles valent avec celles de tout le dossier, et l'heure ne répond que là où elles ne disent rien. Une application malveillante ne
        passe pour légitime que depuis l'IP de l'employé."""
        if not ts_utc:
            return None
        t = parse_utc(ts_utc)
        inside, by_app = self.inside(t), bool(named.apps & self.apps.keys())
        ticked = LINKED if named.linked else "session"
        if not inside:
            return ticked if named.sessions & self.malicious_ids else APP if by_app else None
        active = [s for start, end, s in self.legit_windows if start <= t <= end]
        alone, employee_sessions = not active, active or [s for _, _, s in self.legit_windows]
        if named.sessions & self.malicious_ids:
            return ticked
        ip = (ipinfo.normalize_ip(ip) or ip) if ip else None
        attacker, employee = (ip in set().union(*(x.ips for x in found)) for found in (inside, employee_sessions))
        if employee and not attacker or named.sessions & self.legit_keys and not by_app:
            return "legitimate"
        if attacker and not employee and not named.sessions & self.legit_keys:
            return "ip"
        return APP if by_app else "time" if alone else "unattributed"


def attribution_from(sessions: list[SessionInfo], before: timedelta, after: timedelta) -> Attribution:
    legit = [s for s in sessions if s.legitimate]
    return Attribution(ranges=build_ranges(sessions, before, after),
                       legit_windows=[(s.first - before, s.last + after, s) for s in legit],
                       legit_keys={s.key.lower() for s in legit},
                       attacker_ips=attacker_ips(sessions),
                       malicious_ids=frozenset(s.key.lower() for s in sessions if s.malicious and not s.pseudo))


def attacker_ips(sessions: list[SessionInfo]) -> set[str]:
    return set().union(*(s.ips for s in sessions if s.malicious)) - set().union(*(s.ips for s in sessions if s.legitimate))


def attribution_context(case: Case, cfg: Config) -> Attribution:
    from . import applications  # applications importe ce module

    out = attribution_from(load_sessions(case), *margins(cfg))
    out.apps = applications.malicious(case)
    out.links = correlation.Links(db.signins_of(case), identity.of(case))
    return out


def unified_rows(case: Case) -> list[dict]:
    """Événements de l'audit unifié que montrent les pages d'analyse, dans l'ordre : l'activité extraite, et ce que seule la recherche d'une
    application malveillante a trouvé, avec la clé added."""
    from . import applications

    rows = _query(case, "SELECT * FROM activity_ual ORDER BY ts_utc, id")
    if more := applications.added(case, applications.malicious(case)):
        rows = sorted([*rows, *({**r, "added": True} for r in more)], key=lambda r: (r["ts_utc"] or "", r["id"] or ""))
    return rows


def folder_referral(text: str | None, operation: str | None, audit: dict | None) -> str | None:
    """Détail d'un partage de dossier, avec le renvoi à l'onglet Exfiltration (vues Activité, Compte, Timeline)."""
    ops = sources_mod.load_sources()["exfiltration"]["shared_search"]["sharing_operations"]
    return with_folder_note(text, operation, audit, ops, FOLDER_REFERRAL)


def _query(case: Case, sql: str) -> list[dict]:
    try:
        return db.query(case, sql)
    except duckdb.Error:  # base antérieure à cette version : table absente ; une base occupée, elle, se dit (ToolFileError)
        return []


def timeline(case: Case, cfg: Config, seen=None) -> dict:
    """Plages, puis événements UAL et audit Entra qui tombent dans une plage, attribués ; et hors des plages, ceux des sessions cochées et des
    applications malveillantes, qui ne changent ni les plages ni leurs décomptes.

    notice : phrase sur les recherches quand un résultat vide ne prouve rien (journals.notice), sinon
    None ; à l'écran et dans la CLI seulement, jamais dans les exports. seen : account.context_of, quand l'appelant l'a déjà.
    """
    from . import account, journals  # ils importent ce module

    seen = seen or account.context_of(case, cfg)
    ctx = seen.attribution
    ranges, records, who = ctx.ranges, RawRecords(case), identity.of(case)
    events = [("ual", r, r["client_ip"]) for r in unified_rows(case)]
    events += [("entra_audit", r, r.get("ip")) for r in _query(case, "SELECT * FROM entra_audit")]  # base d'avant cette colonne : aucune IP
    rows = []
    counts = {r.range_id: {a: 0 for a in ATTRIBUTIONS} for r in ranges}
    for source, r, ip in events:
        # Hors des plages, un événement de l'audit Entra n'est pas ici, ni celui que rien n'y rattache (session décochée depuis).
        if not r["ts_utc"] or not ctx.inside(parse_utc(r["ts_utc"])) and (source != "ual" or not ctx.may_be_placed(r["audit_data"])):
            continue
        audit = json.loads(r["audit_data"] or "{}") if source == "ual" else None
        place, attribution = seen.judged({"kind": source, "item_key": f"event:{r['id'] or r['raw_ref']}", "ts_utc": r["ts_utc"], "ip": ip,
                                          "record": records.get(r["raw_ref"]) or {} if audit is None else audit})
        if place is None:
            continue
        if place in counts and not r.get("added"):  # trouvé par la seule recherche d'une application : montré, pas compté
            counts[place][attribution] = counts[place].get(attribution, 0) + 1
        if source == "ual":
            row = {"event_id": r["id"], "ts_utc": r["ts_utc"], "source": "ual", "operation": r["operation"],
                   "detail": identity.mentioned(folder_referral(detail(r["operation"], who.readable(audit)), r["operation"], audit), who.mention(audit, r["upn"])), "ip": ip,
                   "upn": r["upn"],
                   "session_id": r["session_id"], "raw_ref": r["raw_ref"]}
        else:
            row = {"event_id": r["id"], "ts_utc": r["ts_utc"], "source": "entra_audit", "operation": r["activity"],
                   "detail": identity.mentioned(detail(r["activity"], None, entra=r), who.entra_mention(records.get(r["raw_ref"]) or {}) if who.previous else None),
                   "ip": ip, "upn": r["initiated_by"],
                   "session_id": None, "raw_ref": r["raw_ref"]}
        row.update({"attribution": attribution, "range_id": place})
        rows.append(row)
    rows.sort(key=lambda x: (x["ts_utc"], x["source"], x["event_id"] or ""))
    return {"ranges": [dict(rg.as_dict(), counts=counts[rg.range_id]) for rg in ranges], "rows": rows,
            "notice": journals.notice(case, "searches", "activity", cfg)}
