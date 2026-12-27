"""Suivi d'une session entre les journaux : où elle a servi, jusqu'à quand, et si elle a survécu à la réaction du client.

Tout est calculé à la lecture, sans requête ni écriture. Un événement est d'une session quand l'un des champs où Microsoft en écrit
l'identifiant le porte (normalize.ual_session_ids, normalize.entra_session_ids). Dans le doute sur l'auteur d'une action, ou sur l'âge d'une
session, une phrase dit le fait et aucune étiquette n'est posée.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import cached_property

from . import account, activity, app_events, correlation, db, detections, identity, ipinfo, journals, lookups, mail_reads, networks, parts, readings, security, words
from . import sources as sources_mod
from .case import Case
from .collect import DATA_STATUSES, ON_DEMAND, SIGNINS_PAIR
from .config import Config
from .details import Dated, dated, dated_join, when
from .normalize import entra_session_ids, ual_record, ual_session_ids
from .raw_records import tolerant_records
from .timeutil import parse_utc, to_iso

# Recherches qui ne lisent que certaines opérations, ou certains fichiers : leurs événements comptent, leur silence ne prouve rien.
_MAIL_READS = (mail_reads.READ, mail_reads.MESSAGE_BIND)
PARTIAL = (*ON_DEMAND, "entry_ual", "shared_ual", "application_ual")


@dataclass(frozen=True)
class Event:
    """Événement de l'audit unifié, fait par le compte."""
    id: str
    ts: str
    operation: str | None
    workload: str
    sessions: frozenset[str]
    ip: str | None
    token: str | None
    extracted: bool = False  # lu dans l'activité de la base
    by: str | None = None  # adresse, ou identifiant, sous lequel Microsoft l'a écrit
    apps: tuple[str, ...] = ()  # applications que Microsoft nomme comme auteur
    audit: dict | None = field(default=None, compare=False, repr=False)  # enregistrement d'une lecture de mails, pour son décompte

    @property
    def at(self) -> datetime:
        return parse_utc(self.ts)


def _event(key: str, ts: str, operation: str | None, audit: dict, ip: str | None, extracted: bool = False, by: str | None = None) -> Event:
    context = audit.get("AppAccessContext")
    token = context.get("UniqueTokenId") if isinstance(context, dict) else None
    return Event(key, ts, operation, str(audit.get("Workload") or "").lower(), ual_session_ids(audit), ipinfo.normalize_ip(ip), str(token) if token else None,
                 extracted, by, app_events.authors(audit), audit if operation in _MAIL_READS else None)


def events_of(records: Iterable[dict], who: identity.Identity) -> list[Event]:
    """records : [{"record", "raw_ref"}]. Ce qu'une autre personne a fait n'en est pas."""
    out = []
    for r in records:
        u = ual_record(r["record"])
        if u["ts_utc"] and who.did(u["audit"], u["upn"]):
            out.append(_event(u["id"] or r["raw_ref"], u["ts_utc"], u["operation"], u["audit"], u["client_ip"] or u["audit"].get("ClientIPAddress"),
                              by=who.clean(u["upn"])))
    return out


def _pages(case: Case, sources: Iterable[str]) -> Iterator[dict]:
    for source in sources:
        for rel in case.pages(source):
            for i, record in tolerant_records(case, rel):
                yield {"record": record, "raw_ref": f"{rel}#{i}"}


def account_events(case: Case, base: bool = False) -> list[Event]:
    """Événements de l'audit unifié que le dossier a du compte, une fois chacun, quelle que soit la recherche qui les a trouvés. base : ceux des
    plages et des connexions sont lus dans la base, qui garde aussi les lignes d'une page perdue ; sinon dans leurs pages."""
    found: dict[str, Event] = {}
    if base:
        for table in ("activity_ual", "ual_records"):
            for r in activity._query(case, f"SELECT id, ts_utc, operation, audit_data, client_ip, raw_ref FROM {table}"):
                if r["ts_utc"]:
                    key = r["id"] or r["raw_ref"]
                    found.setdefault(key, _event(key, r["ts_utc"], r["operation"], json.loads(r["audit_data"] or "{}"), r["client_ip"], table == "activity_ual"))
    for e in events_of(_pages(case, PARTIAL if base else ("activity_ual", "ual", *PARTIAL)), identity.of(case)):
        found.setdefault(e.id, e)
    return list(found.values())


def logins() -> set[str]:
    """Opérations d'une connexion dans l'audit unifié."""
    return set(sources_mod.source("signins")["fallback"]["operations"])


# --- Bloc « Suivi de la session » ----------------------------------------------------------------------------------------------------

CONNECTIONS, EXCHANGE, SHAREPOINT, TEAMS, OTHER = JOURNAL_LINES = ("Connexions", "Exchange", "SharePoint et OneDrive", "Teams", "Autres")
UNIFIED = JOURNAL_LINES[1:]  # lignes de l'audit unifié
# Dernière ligne, à part : Microsoft ne donne pas la session de tous les événements de ce journal, donc son silence ne prouve rien.
ENTRA = "Audit Entra"
UNATTACHED = "aucun événement rattaché à cette session."
_WORKLOADS = {"exchange": EXCHANGE, "sharepoint": SHAREPOINT, "onedrive": SHAREPOINT, "microsoftteams": TEAMS}
# Journaux de 1 Collecte dont chaque ligne reprend les phrases.
_JOURNALS = {EXCHANGE: (journals.READ, journals.SENT, journals.DELETED, journals.BOX_SEARCH), SHAREPOINT: (journals.SP_SEARCH, journals.FILES),
             TEAMS: (journals.FILES,), OTHER: (journals.UAL,)}
SHORT_KEPT = (TEAMS, OTHER)  # Microsoft y garde moins longtemps, même avec Audit Premium
NOT_READ = "non lu."
PSEUDO = "Suivi"
NO_ID = "Pas d'identifiant de session : impossible à suivre dans les autres journaux."
NETWORK = "Session utilisée depuis un réseau inconnu"

# --- Quelques mots par journal -----------------------------------------------------------------------------
_HEADS = {CONNECTIONS: "Connexions", EXCHANGE: "Mails", SHAREPOINT: "Fichiers", TEAMS: "Teams", OTHER: "Autres services"}
_AFTER_REACTION = "Après la réaction du client"
# (un, plusieurs, opérations), dans l'ordre où ils se disent ; ce qui n'y est pas compte comme « autres actions ».
_COUNTED = {
    EXCHANGE: (("envoyé", "envoyés", ("Send", "SendAs", "SendOnBehalf")), ("pièce jointe ouverte", "pièces jointes ouvertes", ("AttachmentAccess",)),
               ("supprimé", "supprimés", ("HardDelete", "SoftDelete", "MoveToDeletedItems")), ("déplacé", "déplacés", ("Move",)),
               ("règle", "règles", ("New-InboxRule", "Set-InboxRule", "Enable-InboxRule", "UpdateInboxRules")),
               ("recherche", "recherches", ("SearchQueryInitiatedExchange",))),
    SHAREPOINT: (("téléchargé", "téléchargés", ("FileDownloaded", "FileSyncDownloadedFull", "FileSyncDownloadedPartial")),
                 ("ouvert", "ouverts", ("FileAccessed", "FileAccessedExtended", "FilePreviewed")), ("copié", "copiés", ("FileCopied", "FolderCopied")),
                 ("partage", "partages", ("SharingSet", "SharingInvitationCreated", "AnonymousLinkCreated", "SecureLinkCreated", "CompanyLinkCreated", "AddedToSecureLink")),
                 ("déposé", "déposés", ("FileUploaded",)), ("modifié", "modifiés", ("FileModified",)), ("supprimé", "supprimés", ("FileDeleted",)),
                 ("recherche", "recherches", ("SearchQueryInitiatedSharePoint", "SearchQueryInitiatedSharepoint", "SearchQueryPerformed"))),
    TEAMS: (("événement", "événements", ()),), OTHER: (("événement", "événements", ()),)}


def _event_counts(line: str, events: list[Event]) -> list[str]:
    left, out = list(events), []
    if reads := [e for e in events if e.operation in _MAIL_READS]:
        mails, folders = mail_reads.total([(e.id, e.audit or {}) for e in reads])
        out += [_count(mails, "lu", "lus")] if mails else []
        out += [_count(folders, "dossier synchronisé", "dossiers synchronisés")] if folders else []
        left = [e for e in left if e not in reads]
    for one, many, operations in _COUNTED[line]:
        if n := sum(not operations or e.operation in operations for e in left):
            out.append(_count(n, one, many))
        left = [e for e in left if operations and e.operation not in operations]
    return out + ([_count(len(left), "autre action", "autres actions")] if left else [])


def _signin_counts(signins: list[dict], events: list[Event]) -> list[str]:
    said = [s["success"] for s in signins] + [sources_mod.login_succeeded(e.operation) for e in events]
    ok, ko = sum(s is True for s in said), sum(s is False for s in said)
    return [t for n, t in ((ok, _count(ok, "réussie", "réussies")), (ko, f"{ko} en échec"), (len(said) - ok - ko, f"{len(said) - ok - ko} sans résultat")) if n]
# Phrases de collect.py : ce que Microsoft avait encore quand une recherche a été faite.
_KEPT = re.compile(r"données disponibles depuis (\S+?Z)")
_SHORT = re.compile(r"ne sont disponibles que depuis (\S+?Z)")


@dataclass
class Line:
    """Une ligne du bloc, en morceaux : la copie et le rapport n'en gardent pas tous. said : None quand rien n'a été lu ni trouvé ; unread : ce qui
    n'a pas été lu ; cuts : périodes où un journal n'enregistrait pas ; unproven : « un résultat vide ne prouve rien » ; loose : événements
    sans identifiant."""
    head: str
    said: Dated | str | None
    unread: Dated | str | None = None
    cuts: tuple[str, ...] = ()
    unproven: tuple[str, ...] = ()
    loose: str | None = None
    brief: tuple[str, str] | None = None  # (tête, quelques mots) à l'écran, sans date
    table: dict | None = None  # la même ligne en colonnes : décompte, nombre, premier, dernier, ce qui n'a pas été lu, à savoir, et ses événements


def text(line: Line, whole: bool = True, unproven: bool = True) -> Dated:
    """Phrases d'une ligne. whole : faux, sans ce qui n'a pas été lu, les coupures ni les événements sans identifiant."""
    pieces = [line.said, *([line.unread, *line.cuts] if whole else []), *(line.unproven if unproven and whole else ()), line.loose if whole else None]
    return dated_join(" ", [p for p in pieces if p])


def shown(line: Line, whole: bool = True, unproven: bool = True) -> str:
    """Le même texte pour un fichier : « UTC » après chaque heure."""
    return journals.minutes(text(line, whole, unproven))


def _span(first: str, last: str) -> Dated:
    return dated("le ", when(first)) if first[:16] == last[:16] else dated("du ", when(first), " au ", when(last))


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _loose(n: int) -> str | None:
    return f"{_count(n, 'événement du compte sans identifiant, non rattaché', 'événements du compte sans identifiant, non rattachés')}." if n else None


def _between(spans: list[parts.Interval]) -> Dated:
    return dated_join(" et ", [dated("du ", when(to_iso(a)), " au ", when(to_iso(b))) for a, b in spans])


def _unread(period: parts.Interval, read: list[parts.Interval], seen: bool) -> Dated | str | None:
    """Ce que la période du dossier a et que rien n'a lu. seen : la ligne a des événements, et ne dit donc pas les périodes lues."""
    if not read:
        return "Non lu pour le reste de la période." if seen else NOT_READ
    pieces = []
    for a, b in parts.outside(period, read):
        before, after = a == period[0], b == period[1]
        if before or after:
            word, at = ("avant", b) if before else ("après", a)
            pieces.append(dated(f"{word} le ", when(to_iso(at))) if seen else word)
        else:
            pieces.append(dated("du ", when(to_iso(a)), " au ", when(to_iso(b))))
    if not pieces:
        return None
    head = dated_join(", ", pieces[:-1])
    return dated("Non lu ", *((head, " ni ") if len(pieces) > 1 else ()), pieces[-1], ".")


def _clip(spans: Iterable[parts.Interval], period: parts.Interval) -> list[parts.Interval]:
    return parts.union([(max(a, period[0]), min(b, period[1])) for a, b in spans if max(a, period[0]) < min(b, period[1])])


@dataclass(frozen=True)
class _Use:
    """Une utilisation de la session : connexion réussie, ou événement de l'audit unifié ou de l'audit Entra."""
    at: datetime
    ts: str
    line: str


class Trails:
    """Suivi des sessions d'un dossier, lu une fois pour toutes. cfg : pour les réseaux seulement."""

    def __init__(self, case: Case, cfg: Config | None = None):
        self.case, self.cfg = case, cfg
        self.sessions = {s["session_key"]: s for s in db.sessions(case)}
        self.ticked = [k for k, s in self.sessions.items() if s["malicious"] is True]
        self._entra_ids: list[tuple[str, str, frozenset[str]]] = []  # événements de _entra_events, pour les montrer
        self.logins = logins()

    # --- Ce que le dossier contient ---
    @cached_property
    def signins(self) -> dict[str, list[dict]]:
        out: dict[str, list[dict]] = {}
        for s in db.signins_of(self.case):
            if s["ts_utc"]:
                out.setdefault(s["session_key"], []).append(s)
        return out

    @cached_property
    def events(self) -> list[Event]:
        return account_events(self.case, base=True)

    @cached_property
    def _by_session(self) -> dict[str, list[Event]]:
        """Événements de l'audit unifié de chaque session, sans la casse."""
        out: dict[str, list[Event]] = {}
        for e in self.events:
            for session in e.sessions:
                out.setdefault(session, []).append(e)
        return out

    @cached_property
    def _entra_history(self) -> list[dict]:
        return account._entra_history(self.case)

    @cached_property
    def links(self) -> correlation.Links:
        return correlation.Links((s for rows in self.signins.values() for s in rows), identity.of(self.case))

    @cached_property
    def _entra_events(self) -> list[tuple[str, frozenset[str], bool]]:
        """(heure, sessions, vrai si son numéro de corrélation les a trouvées) de ce que le compte a fait, d'après l'audit Entra, et de ce qu'un
        service a écrit sous le numéro d'une de ses connexions ; ce qu'un administrateur a fait est de sa session à lui."""
        who, out = identity.of(self.case), []
        for e in (e for e in self._entra_history if e["ts_utc"]):
            sessions, linked = self.links.of(e["ts_utc"], entra=e["record"])
            if linked and (twin := account.evidence_of(self.case).twins.get(e["item_key"])) and ual_session_ids(twin["record"]):
                sessions, linked = frozenset(), False  # Microsoft donne la session dans l'audit unifié : c'est elle qui vaut
            if linked or who.initiated(e["record"]):
                out.append((e["ts_utc"], sessions, linked))
                self._entra_ids.append((e["item_key"].removeprefix("event:"), e["ts_utc"], sessions))
        return sorted(out, key=lambda e: e[0])

    def _entra_of(self, session_key: str) -> list[tuple[str, bool]]:
        """(heure, relié par le numéro de corrélation)."""
        return [(ts, linked) for ts, sessions, linked in self._entra_events if session_key.lower() in sessions]

    @cached_property
    def period(self) -> parts.Interval | None:
        found = self.case.collected_period()
        return (parse_utc(found["from_utc"]), parse_utc(found["to_utc"])) if found else None

    def _line_of(self, e: Event) -> str:
        """Une connexion lue dans l'audit unifié n'est comptée que dans Connexions, et une fois : celles du dossier l'ont déjà, là où elles ont
        été lues."""
        if e.operation in self.logins:
            return CONNECTIONS
        return _WORKLOADS.get(e.workload, OTHER)

    def _again(self, e: Event) -> bool:
        return e.operation in self.logins and any(a <= e.at <= b for a, b in self.signins_read)

    # --- Ce qui a été lu ---
    def _collected(self, *sources: str) -> list[parts.Interval]:
        """Ce que les lectures entières de ces sources de 1 Collecte ont couvert."""
        if self.period is None:
            return []
        report = self.case.read_collection()
        found = [p for sid in sources for p in parts.of(report, sid) if p["status"] in DATA_STATUSES and p["status"] != "incomplete"]
        return _clip([(parse_utc(p["from_utc"]), parse_utc(p["to_utc"])) for p in found], self.period)

    @cached_property
    def signins_read(self) -> list[parts.Interval]:
        return self._collected(*SIGNINS_PAIR)

    @cached_property
    def _searches(self) -> list[dict]:
        """Recherches finies et entières dont la base a les pages."""
        return [i for i in readings._activity_searches(self.case) if i["status"] in DATA_STATUSES and i["status"] != "incomplete"]

    def _read(self, line: str, session: str | None, times: list[str]) -> list[parts.Interval]:
        """Périodes lues de ce journal, par les plages, et par la recherche de cette session s'il y en a une. times : heures de la session ;
        si elle ne croise aucune plage, ce qu'elles ont lu ne dit rien d'elle."""
        if line == CONNECTIONS:
            return self.signins_read
        if self.period is None:
            return []
        mine = [i for i in self._searches if i.get("session") and session is not None and i["session"].lower() == session.lower()]
        ranges = [i for i in self._searches if not i.get("session")]
        if not any(times and i["from_utc"] <= times[-1] and i["to_utc"] >= times[0] for i in ranges):
            ranges = []
        out = []
        for i in (*mine, *ranges):
            since = [parse_utc(m[1]) for found in (_KEPT, *([_SHORT] if line in SHORT_KEPT else [])) if (m := found.search(i.get("reason") or ""))]
            out.append((max([parse_utc(i["from_utc"]), *since]), parse_utc(i["to_utc"])))
        return _clip(out, self.period)

    @cached_property
    def _notes(self) -> dict[str, tuple[list[Dated], list[str]]]:
        return journals.trail_notes(self.case, _JOURNALS)

    # --- Lignes ---
    def of(self, session_key: str) -> list[Line]:
        """Bloc d'une session : une ligne par journal, ses réseaux inconnus, et, si elle est cochée, une ligne par réaction."""
        if session_key.startswith("nosession:"):
            return [Line(PSEUDO, None, NO_ID)]
        mine = self._by_session.get(session_key.lower(), [])
        signins = self.signins.get(session_key, [])
        lone = [e for e in mine if self._line_of(e) != CONNECTIONS or not self._again(e)]
        times = sorted([s["ts_utc"] for s in signins] + [e.ts for e in lone])
        out = [self._journal(line, session_key, signins, lone, times) for line in JOURNAL_LINES] + [self._entra(session_key, times)] if self.period else []
        out += self._networks(signins, mine)
        if session_key in self.ticked:
            out += self._reactions(session_key, times)
        return out + self._related_lines(session_key)

    def _journal(self, line: str, session: str, signins: list[dict], events: list[Event], times: list[str]) -> Line:
        found = sorted([e.ts for e in events if self._line_of(e) == line] + ([s["ts_utc"] for s in signins] if line == CONNECTIONS else []))
        read = self._read(line, session, times)
        if found:
            said = dated(f"{_count(len(found), 'événement', 'événements')}, ", _span(found[0], found[-1]), ".")
        else:
            said = dated("pas vu ", _between(read), ".") if read else None
        cuts, unproven = self._notes.get(line, ([], [])) if read else ([], [])
        mine = [e for e in events if self._line_of(e) == line]
        brief, unread, loose = self._brief(line, signins, mine, read, times), _unread(self.period, read, bool(found)), self._without_id(line, times)
        return Line(line, said, unread, tuple(cuts), tuple(unproven), _loose(loose), brief,
                    self._table(brief[1], found, read, [*cuts, *unproven], loose, [] if line == CONNECTIONS else [e.id for e in mine]))

    def _table(self, counted: str, found: list[str], read: list[parts.Interval], notes: list, loose: int, ids: list[str]) -> dict:
        """Colonnes d'un journal. left : ce qui n'a pas été lu de la période du dossier ; None, tout est lu."""
        alone = "1 autre événement du compte n'a pas de numéro de session : impossible de dire s'il vient d'elle."
        many = f"{loose} autres événements du compte n'ont pas de numéro de session : impossible de dire s'ils viennent d'elle."
        said = [*notes, *([alone if loose == 1 else many] if loose else [])]
        left = parts.outside(self.period, read) if read else [self.period]
        pieces = [dated("avant le ", when(to_iso(b))) if a == self.period[0] else dated("après le ", when(to_iso(a))) if b == self.period[1] else dated("du ", when(to_iso(a)), " au ", when(to_iso(b)))
                  for a, b in left] if read else ["rien n'a été lu"]
        return {"found": counted, "n": len(found), "first": found[0] if found else None, "last": found[-1] if found else None, "left": dated_join(", ", pieces) if pieces else None, "notes": said, "ids": ids}

    def _brief(self, line: str, signins: list[dict], events: list[Event], read: list[parts.Interval], times: list[str]) -> tuple[str, str]:
        """Décompte d'un journal. « rien trouvé » seul ne se dit que si toute la période de la session a été lue."""
        whole = bool(times and read) and not parts.outside((parse_utc(times[0]), max(parse_utc(times[-1]), parse_utc(times[0]) + timedelta(seconds=1))), read)
        counts = _signin_counts(signins, events) if line == CONNECTIONS else _event_counts(line, events)
        if counts:
            return _HEADS[line], ", ".join(counts) + ("" if whole or not read else ", lu en partie")
        if read:
            return _HEADS[line], "rien trouvé" if whole else "rien trouvé, lu en partie"
        return _HEADS[line], "pas encore demandé" if line == CONNECTIONS or not self._tried(times) else "pas lu, demande en échec"

    def _tried(self, times: list[str]) -> bool:
        """Une recherche en échec couvrait la session."""
        return any(times and i["from_utc"] <= times[-1] and i["to_utc"] >= times[0] for i in readings._activity_searches(self.case) if i["status"] not in DATA_STATUSES)

    def _entra(self, session: str, times: list[str]) -> Line:
        """Ligne « Audit Entra » : jamais « pas vu ». times : heures de la session dans les autres journaux."""
        mine, read = self._entra_of(session), self._collected("entra_audit")
        found, linked = [ts for ts, _ in mine], sum(by_number for _, by_number in mine)
        if not found and not read:
            return Line(ENTRA, None, NOT_READ, brief=(ENTRA, "pas encore demandé"), table=self._table("pas encore demandé", [], [], [], 0, []))
        during = sorted([*times, *found])
        n = sum(not sessions and during[0] <= ts <= during[-1] and any(a <= parse_utc(ts) <= b for a, b in read) for ts, sessions, _ in self._entra_events) if during else 0
        said = dated(f"{_count(len(found), 'événement', 'événements')}, ", _span(found[0], found[-1]),
                     f", dont {_count(linked, 'relié', 'reliés')} par le numéro de corrélation" if linked else "", ".") if found else UNATTACHED
        brief = _count(len(found), "action", "actions") if found else "aucune action rattachée"
        notes = [f"{_count(linked, 'relié', 'reliés')} par le numéro de corrélation : cela ne montre pas qui l'utilisait."] if linked else []
        notes += [] if found else ["Microsoft ne donne pas la session de tous les événements de ce journal : son silence ne prouve rien."]
        return Line(ENTRA, said, _unread(self.period, read, True), loose=_loose(n), brief=(ENTRA, brief),
                    table=self._table(brief, sorted(found), read, notes, n, [ident for ident, ts, sessions in self._entra_ids if session.lower() in sessions]))

    def _without_id(self, line: str, times: list[str]) -> int:
        """Événements du compte sans identifiant, dans les parties lues, pendant la session. Une recherche par session n'en rend aucun : seules les
        plages comptent."""
        if not times:
            return 0
        spans = self._read(line, None, times)
        inside = lambda ts: times[0] <= ts <= times[-1] and any(a <= parse_utc(ts) <= b for a, b in spans)  # noqa: E731
        if line == CONNECTIONS:
            return sum(inside(s["ts_utc"]) for key, rows in self.signins.items() if key.startswith("nosession:") for s in rows)
        return sum(not e.sessions and self._line_of(e) == line and inside(e.ts) for e in self.events)

    # --- Sessions liées ---
    @cached_property
    def related(self) -> dict[str, dict[str, timedelta]]:
        """{session pas cochée: {session cochée: plus court écart}}."""
        return correlation.related([s for rows in self.signins.values() for s in rows], self.ticked) if self.ticked else {}

    def _related_lines(self, session_key: str) -> list[Line]:
        found = sorted(self.related.get(session_key, {}).items(), key=lambda x: (x[1], x[0]))
        return [Line(words.label(LINKED_FLAG), f"Même numéro de corrélation que la session {self._short(key)}, à {_gap(gap)} d'écart : "
                     "sans doute le même appareil. Ne dit pas qui l'utilisait.") for key, gap in found]

    def _short(self, session_key: str) -> str:
        """Début d'un identifiant, entier quand une autre session du dossier commence de même."""
        head = session_key[:SHORT]
        return session_key if sum(k.startswith(head) for k in self.sessions) > 1 else f"{head}…"

    # --- Réseaux inconnus ---
    @cached_property
    def _seen(self) -> networks.Networks:
        rule = next(r for r in detections.load_rules() if r["type"] == networks.RULE)
        return networks.Networks(lookups.kept(self.case), rule.get("ignored_operators") or ())

    def _unknown(self, signins: list[dict], mine: list[Event]) -> dict[networks.Network, list[Event]]:
        """Ce que la règle unknown_network a vu : les événements de l'activité extraite."""
        used = [(e.ip, e) for e in mine if e.extracted and e.operation not in self.logins]
        return self._seen.unknown(signins, used, [e.ip for e in mine if e.operation in self.logins]) if used else {}

    def _networks(self, signins: list[dict], mine: list[Event]) -> list[Line]:
        """Une ligne par réseau inconnu, avec la connexion où le jeton de ses événements a été obtenu."""
        if self.cfg is None or not (found := self._unknown(signins, mine)):
            return []
        tokens = {s["token_id"]: s for rows in self.signins.values() for s in rows if s.get("token_id")}
        out = []
        for network, events in sorted(found.items(), key=lambda n: min(e.ts for e in n[1])):
            times = sorted(e.ts for e in events)
            origins = sorted({s["raw_ref"]: s for e in events if (s := tokens.get(e.token))}.values(), key=lambda s: s["ts_utc"])
            obtained = []
            for s in origins:
                known = self._seen.of_signin(s)
                obtained.append(dated("le ", when(s["ts_utc"]), f" depuis {networks.said(known[0])}" if known else ""))
            out.append(Line(NETWORK, dated(f"{networks.said(network)} : {_count(len(events), 'événement', 'événements')}, ", _span(times[0], times[-1]),
                                           *((" ; jeton obtenu ", dated_join(" et ", obtained)) if obtained else ()), ".")))
        return out

    # --- Qui a fait une action du compte ---
    @cached_property
    def _normal(self) -> list[str]:
        return [k for k, s in self.sessions.items() if s["malicious"] is not True and s["any_success"]]

    @cached_property
    def _ips(self) -> tuple[set[str], set[str], set[str]]:
        """IP des connexions, réussies ou non, des sessions cochées ; des connexions réussies des sessions normales ; de toutes les connexions."""
        def of(keys: Iterable[str], tried: bool) -> set[str]:
            return {s["ip"] for k in keys for s in self.signins.get(k, []) if s["ip"] and (tried or s["success"])}
        return of(self.ticked, True), of(self._normal, False), of(self.signins, True)

    @cached_property
    def _attacker_networks(self) -> set[networks.Network]:
        return {n for k in self.ticked if not k.startswith("nosession:") for n in self._unknown(self.signins.get(k, []), self._by_session.get(k.lower(), []))}

    def author(self, ip: str | None, sessions: Collection[str]) -> tuple[str, str | None]:
        """(ATTACKER, CLIENT ou UNSURE, raison d'un doute) d'une action que le compte a faite lui-même. sessions : sessions_of ; elles passent avant
        l'IP, qu'un jeton volé ne fait pas reconnaître."""
        if any(k.lower() in sessions for k in self.ticked):
            return ATTACKER, None
        if any(k.lower() in sessions for k in self._normal):
            return CLIENT, None
        if not ip:
            return UNSURE, NO_IP
        ip = ipinfo.normalize_ip(ip) or ip
        attacker, client, seen = (ip in known for known in self._ips)
        if attacker or self._seen.of_ip(ip) in self._attacker_networks:
            return (UNSURE, "depuis une IP vue aussi dans une session malveillante") if client else (ATTACKER, None)
        if client:
            return CLIENT, None
        return UNSURE, "depuis une IP qui n'a que des connexions échouées" if seen else "depuis une IP jamais vue"

    def sessions_of(self, events: Iterable[tuple[str, frozenset[str], str | None]]) -> frozenset[str]:
        """Sessions d'une action, sans la casse. events : (heure, sessions que Microsoft lui donne, numéro de corrélation) de ce que le compte y a
        fait, dans l'un ou l'autre journal ; le numéro ne sert que si aucun n'en donne."""
        events = list(events)
        given = frozenset().union(*(sessions for _, sessions, _ in events))
        return given or frozenset(k.lower() for ts, _, number in events for k in self.links.near(number, parse_utc(ts)))

    def _sessions_of(self, action: security.Action) -> frozenset[str]:
        mine = [e for e in action.events if e.by(action.who)]
        return self.sessions_of((e.item["ts_utc"], entra_session_ids(e.record) if e.entra else ual_session_ids(e.record), e.corr) for e in mine)

    # --- Après la réaction du client ---
    @cached_property
    def reactions(self) -> list[Reaction]:
        """Ce qui a coupé, ou dû couper, les sessions du compte, sans ce que l'attaquant a fait."""
        attackers, out = activity.attacker_ips(activity.load_sessions(self.case)), []
        for a in account.security_actions(self.case, self._entra_history):
            if a.category not in _AFTER or a.principal.failed or a.of_another:
                continue
            if a.by_the_account:
                who, why = self.author(a.ip, self._sessions_of(a))
            else:
                who, why = ATTACKER if (ipinfo.normalize_ip(a.ip) or a.ip) in attackers else CLIENT, None
            if who != ATTACKER:
                out.append(Reaction(a.category, a.principal.item["ts_utc"], why))
        return out

    def _uses(self, session_key: str) -> list[_Use]:
        """Ce qui montre que la session a servi, dans l'ordre. Un même événement reçu des deux journaux est nommé d'après l'audit Entra."""
        uses = [_Use(parse_utc(s["ts_utc"]), s["ts_utc"], CONNECTIONS) for s in self.signins.get(session_key, []) if s["success"]]
        uses += [_Use(e.at, e.ts, self._line_of(e)) for e in self._by_session.get(session_key.lower(), []) if sources_mod.login_succeeded(e.operation) is not False]
        uses += [_Use(parse_utc(ts), ts, ENTRA) for ts, _ in self._entra_of(session_key)]
        return sorted(uses, key=lambda u: (u.at, u.line != CONNECTIONS, u.line == ENTRA))

    def maybe_older(self, since: datetime, first: str) -> Dated | str | None:
        """Ce qu'une première utilisation ne prouve pas quand les connexions n'ont pas été lues sans trou depuis since."""
        at = parse_utc(first)
        if since >= at or not parts.outside((since, at), self.signins_read):
            return None
        start = next((a for a, b in self.signins_read if a <= at <= b), None)
        return dated("Elle a pu commencer avant : connexions lues depuis le ", when(to_iso(start)), " seulement.") if start else "Elle a pu commencer avant : connexions pas lues."

    def _reactions(self, session_key: str, times: list[str]) -> list[Line]:
        """Une ligne pour toutes les réactions antérieures à la première utilisation, puis une par autre réaction ou action sans auteur connu."""
        uses = self._uses(session_key)
        first, last = (uses[0], uses[-1]) if uses else (None, None)
        read = {line: self._read(line, session_key, times) for line in JOURNAL_LINES}
        older = [r for r in self.reactions if first and r.why is None and r.at <= first.at]
        out = [Line(REACTION, dated_join(" ", filter(None, (after_all("Session utilisée pour la première fois", first.ts, older), self.maybe_older(older[0].at, first.ts)))),
                    brief=(_AFTER_REACTION, "session ouverte ensuite"))] if older else []
        for r in (r for r in self.reactions if r not in older):
            if r.why and first and r.at <= first.at:
                out.append(Line(*unsure(r, dated_join(" ", filter(None, (dated("Session utilisée pour la première fois ensuite, le ", when(first.ts), "."),
                                                                         self.maybe_older(r.at, first.ts)))))))
                continue
            seen = [line for line, spans in read.items() if any(b > r.at for _, b in spans)]
            out.append(said_after(r, last and last.ts, seen, "Session", f"{_WHERE[last.line]} " if last else ""))
        return out

    def late(self) -> set[str]:
        """Sessions cochées encore utilisées plus de deux heures après une réaction du client, faite après leur première utilisation."""
        ids = [k for k in self.ticked if not k.startswith("nosession:")]
        sure = [r.at for r in self.reactions if r.why is None] if ids else []
        out = set()
        for key in ids if sure else ():
            uses = self._uses(key)
            if uses and (after := [at for at in sure if at > uses[0].at]) and uses[-1].at - min(after) > TOKEN_LIFE:
                out.add(key)
        return out


LATE_FLAG, LINKED_FLAG = "used_after_reaction", "linked_session"
SHORT = 13  # deux premiers groupes d'un identifiant de session : Microsoft en donne souvent qui commencent par les mêmes 8 caractères
LATE, REACTION, UNPROVEN = "Encore utilisée après la réaction du client", "Réaction du client", "Action du compte, IP inconnue"
AUTHOR_UNKNOWN = "Action du compte, auteur inconnu"
ATTACKER, CLIENT, UNSURE = "attacker", "client", "unsure"
NO_IP = "IP inconnue"
TOKEN_LIFE = timedelta(hours=2)
# Catégories de security.py qui sont une réaction : ce qu'une phrase en dit après « après », et quand le compte l'a fait lui-même.
_AFTER = {"sessions_revoked": ("la révocation des sessions", "Sessions révoquées"), "password_changed": ("le changement du mot de passe", "Mot de passe changé"),
          "password_reset": ("la réinitialisation du mot de passe", "Mot de passe réinitialisé"),
          "password_self_service": ("la réinitialisation du mot de passe en libre-service", "Mot de passe réinitialisé en libre-service"),
          "password_local": ("le changement du mot de passe dans l'AD local", "Mot de passe changé dans l'AD local"),
          "disabled": ("la désactivation du compte", "Compte désactivé"),
          # Réactions sur une application ; account.security_actions n'en rend jamais.
          "app_disabled": ("la désactivation de l'application", "Application désactivée"), "app_removed": ("le retrait de l'autorisation", "Autorisation retirée"),
          "app_deleted": ("la suppression de l'application", "Application supprimée")}
_WHERE = {CONNECTIONS: "pour une connexion", EXCHANGE: "dans Exchange", SHAREPOINT: "dans SharePoint et OneDrive", TEAMS: "dans Teams", OTHER: "dans un autre service", ENTRA: "dans Entra"}
# Journaux du suivi dans une phrase : « Pas vue dans les connexions », « Teams, autres services : pas lus. »
_IN = {CONNECTIONS: "dans les connexions", EXCHANGE: "dans Exchange", SHAREPOINT: "dans SharePoint et OneDrive", TEAMS: "dans Teams", OTHER: "dans les autres services"}
_LEFT = {**{line: line for line in JOURNAL_LINES}, CONNECTIONS: "connexions", OTHER: "autres services"}


@dataclass(frozen=True)
class Reaction:
    category: str
    ts: str
    why: str | None = None  # faite par le compte lui-même, sans qu'on sache qui l'utilisait : ce qui en fait douter

    @property
    def at(self) -> datetime:
        return parse_utc(self.ts)


def _lasted(gap: timedelta) -> str:
    """« 40 minutes », « 2 h 01 », « 16 h », « 3 jours »."""
    minutes = int(gap.total_seconds() // 60)
    if minutes < 60:
        return "moins d'une minute" if minutes < 1 else _count(minutes, "minute", "minutes")
    if minutes < 180:
        return f"{minutes // 60} h" + (f" {minutes % 60:02d}" if minutes % 60 else "")
    return f"{minutes // 60} h" if minutes < 48 * 60 else f"{minutes // 1440} jours"


def _gap(gap: timedelta) -> str:
    """« 13 secondes », et des minutes entières à partir d'une."""
    seconds = int(gap.total_seconds())
    n, unit = (seconds, "seconde") if seconds < 60 else (seconds // 60, "minute")
    return f"{n} {unit}{'s' if n > 1 else ''}"


def _what(r: Reaction) -> Dated:
    return dated(f"{_AFTER[r.category][0]} du ", when(r.ts))


def after_all(started: str, first: str, reactions: list[Reaction]) -> Dated:
    """« Session utilisée pour la première fois le …, après la réinitialisation … et la révocation … » : réactions plus anciennes, dans l'ordre."""
    whats = [_what(r) for r in reactions]
    return dated(f"{started} le ", when(first), ", après ", *((dated_join(", ", whats[:-1]), " et ") if whats[:-1] else ()), whats[-1], ".")


def unsure(r: Reaction, then: Dated | str) -> tuple[str, Dated]:
    """(tête, phrase) d'une action du compte dont l'auteur n'est pas connu : le fait, puis ce qui a suivi."""
    return UNPROVEN if r.why == NO_IP else AUTHOR_UNKNOWN, dated(f"{_AFTER[r.category][1]} par le compte le ", when(r.ts), f", {r.why} : peut venir de l'attaquant. ", then)


def _partly(seen: list[str]) -> tuple[str, str]:
    """(« dans les connexions ni dans Teams », ce qui n'a pas été lu) quand une partie seulement des journaux du suivi l'a été."""
    where, left = [_IN[line] for line in seen], [line for line in JOURNAL_LINES if line not in seen]
    said = " ni ".join(filter(None, (", ".join(where[:-1]), where[-1])))
    if len(seen) == 1:
        return said, "Autres journaux : pas lus."
    return said, f"{', '.join(_LEFT[line] for line in left)} : {'pas lu' if left == [TEAMS] or left == [EXCHANGE] else 'pas lus'}."


def said_after(r: Reaction, last: str | None, seen: bool | list[str], subject: str, where: str = "") -> Line:
    """Ce que la dernière utilisation d'une session ou d'une application dit d'une réaction. last : son heure ; where : où elle a servi ; seen : ce
    qui a été lu après la réaction, les lignes de JOURNAL_LINES, ou oui ou non."""
    used = last is not None and parse_utc(last) > r.at
    partly = _partly(seen) if isinstance(seen, list) and 0 < len(seen) < len(JOURNAL_LINES) and not used else None
    unread = partly[1] if partly else None
    if r.why:
        then = (dated(f"{subject} utilisée ensuite {where}le ", when(last), ".") if used else f"{subject} pas vue ensuite {partly[0]}." if partly
                else f"{subject} pas vue ensuite, d'après ce qui a été lu." if seen else "Rien n'a été lu ensuite : non lu.")
        return Line(*unsure(r, then), unread)
    if partly:
        return Line(REACTION, dated(f"Pas vue {partly[0]} après ", _what(r), "."), unread, brief=(_AFTER_REACTION, "pas vue, lu en partie"))
    if not used:
        return Line(REACTION, dated("Pas vue après ", _what(r), ", d'après ce qui a été lu.") if seen else dated("Rien n'a été lu après ", _what(r), " : non lu."),
                    brief=(_AFTER_REACTION, "plus utilisée" if seen else "pas lu"))
    gap = parse_utc(last) - r.at
    if gap <= TOKEN_LIFE:
        return Line(REACTION, dated(f"Utilisée {_lasted(gap)} après ", _what(r), " : peut venir d'un jeton déjà donné."),
                    brief=(_AFTER_REACTION, f"utilisée {_lasted(gap)} après, peut venir d'un jeton déjà donné"))
    return Line(LATE, dated(f"Utilisée {where}le ", when(last), f", {_lasted(gap)} après ", _what(r), "."), brief=(_AFTER_REACTION, f"encore utilisée {later(gap)} plus tard"))


def later(gap: timedelta) -> str:
    """« 21 heures », « 3 jours » : en toutes lettres."""
    hours = int(gap.total_seconds() // 3600)
    return _count(hours, "heure", "heures") if hours < 48 else f"{hours // 24} jours"


def with_late(case: Case, rows: list[dict]) -> list[dict]:
    """elles suivent la case « Malveillante », donc
    rien n'en est gardé dans la base ; et celles d'un ancien compte ou d'un compte non vérifié."""
    who = identity.of(case)
    if who.previous or who.aliases or who.mail or who.retired:
        found: dict[str, set[str]] = {}
        for s in db.signins_of(case):
            found.setdefault(s["session_key"], set()).update(identity.signin_flags(who, s))
        rows = [{**r, "flags": sorted([*(r["flags"] or []), *more])} if (more := found.get(r["session_key"])) else r for r in rows]
    if not any(r.get("malicious") is True and not r["session_key"].startswith("nosession:") for r in rows):
        return rows
    trails = Trails(case)
    more = {**dict.fromkeys(trails.late(), LATE_FLAG), **dict.fromkeys(trails.related, LINKED_FLAG)}  # l'une est cochée, l'autre non
    return [{**r, "flags": sorted([*(r["flags"] or []), more[r["session_key"]]])} if r["session_key"] in more else r for r in rows]
