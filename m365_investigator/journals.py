"""Ce que chaque journal de Microsoft peut prouver.

Un journal vide ne prouve rien si le client n'enregistrait pas. view rend une ligne par journal, son état et sa raison, d'après :

- les réglages d'audit (source mailbox_audit) : chacun garde sa dernière valeur lue, même quand une relecture a échoué (settings) ;
- les licences du compte et du tenant ;
- les événements du dossier : un journal qui en a était enregistré (_Events).

1 Collecte, les copies pour LLM et le rapport « Tout » montrent ces lignes ; les pages 4 n'en ont qu'une phrase (notice). Tout est
calculé à la lecture, sans requête ni écriture.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cached_property

import duckdb

from . import account, audit_changes, collect, db, identity, license_changes, lines, parts
from . import sources as sources_mod
from .case import Case, ToolFileError, collection_runs
from .config import Config
from .details import Dated, dated, dated_join, when
from .normalize import ual_record
from .raw_records import UnreadableRawFile, note_unreadable, noting_unreadable, read_json, tolerant_records
from .timeutil import day, parse_utc, run_iso, run_order

SOURCE = "mailbox_audit"
LOGGED, SEEN, DOUBTFUL, CUT, UNREAD = "journalisé", "constaté", "non garanti", "non journalisé", "non lu"
UNPROVEN = (DOUBTFUL, CUT, UNREAD)  # un résultat vide n'y prouve rien
SIGNINS, ENTRA, UAL, READ, SENT, DELETED, BOX_SEARCH, SP_SEARCH, FILES = JOURNALS = (
    "Connexions", "Audit Entra", "Audit unifié", "Mails lus", "Envois", "Suppressions", "Recherches dans la boîte", "Recherches SharePoint", "Fichiers et Teams")
BOX = {READ: "mails_read", SENT: "sent", DELETED: "deleted", BOX_SEARCH: "mailbox_searches", SP_SEARCH: "sharepoint_searches"}  # clés de logging.mailbox
SEARCHES = (BOX_SEARCH, SP_SEARCH)

PROVES_NOTHING = "Un résultat vide ne prouve rien."
NOTICES = {"mails": ("Mails lus", (READ,)), "searches": ("Recherches", SEARCHES)}
NOTICE = "{} : un résultat vide ne prouve rien."
READ_ON = "Réglages lus le {}."
NEVER_READ = "Aucun réglage d'audit lu."
OLDER_CUT = "Une coupure plus ancienne, rétablie depuis, ne se voit pas ici."
LIMITS = f"{OLDER_CUT} Une lecture en échec est dite dans le rapport d'extraction."


# --- Réglages ------------------------------------------------------------------------------------------------------------

def _boolean(value) -> bool | None:
    if isinstance(value, bool):
        return value
    text = value.strip().lower() if isinstance(value, str) else ""
    return text == "true" if text in ("true", "false") else None


def _actions(value) -> frozenset[str] | None:
    """Actions sans la casse ; None quand la liste n'a pas été lue."""
    if value is None:
        return None
    return frozenset(str(v).strip().lower() for v in (value if isinstance(value, list) else [value]))


@dataclass(frozen=True)
class Setting:
    """name : sa clé dans la page de mailbox_audit, et dans l'endpoint de la source depuis que l'outil le lit."""
    name: str
    command: str
    label: str
    parse: Callable = _boolean


SETTINGS = {
    "unified": Setting("UnifiedAuditLogIngestionEnabled", "Get-AdminAuditLogConfig", "audit unifié"),
    "tenant": Setting("AuditDisabled", "Get-OrganizationConfig", "audit des boîtes du tenant"),
    "bypass": Setting("AuditByPassEnabled", "Get-MailboxAuditBypassAssociation", "exclusion du compte"),
    "owner": Setting("AuditOwner", "Get-Mailbox", "liste des actions de la boîte", _actions),
    "enabled": Setting("AuditEnabled", "Get-Mailbox", "audit de la boîte"),
}
_COMMAND = re.compile(rf"(?:^| ; | — )({'|'.join(sorted({s.command for s in SETTINGS.values()}))}) : ")


@dataclass
class Reading:
    """value : dernière valeur lue, None si jamais lue ; failed_utc, reason : la lecture qui a échoué depuis."""
    value: object = None
    read_utc: str | None = None
    failed_utc: str | None = None
    reason: str | None = None


def _why(entry: dict | None, setting: Setting) -> str:
    """Raison d'un réglage non rendu, tirée de celle de sa source : elle donne le résultat de chaque commande."""
    reason = (entry or {}).get("reason") or ""
    before, *rest = _COMMAND.split(reason)
    said = dict(zip(rest[::2], rest[1::2]))
    if setting.command == "Get-Mailbox" and (entry or {}).get("status") in ("no_mailbox", "onprem_mailbox"):
        why = before
    elif said:
        why = said.get(setting.command, "ok")
    else:
        why = reason or "ok"  # aucune commande n'a tourné : connexion ou module
    return f"valeur non rendue par {setting.command}" if why == "ok" else why.strip().rstrip(".")


def _launches(case: Case) -> dict[str, dict]:
    """{lancement: entrée de mailbox_audit} de toutes les lectures finies ou en échec ; une collecte arrêtée avant n'en a pas."""
    report = case.read_collection() or {}
    found = {e["run"]: e for r in collection_runs(report) for e in r.get("sources") or [] if lines.asked_settings(e) and e["status"] != "no_account" and e.get("run")}
    for entry in report.get("sources") or []:  # rapport d'avant le détail des lancements
        if lines.asked_settings(entry):
            for e in (entry.get("last_read"), entry):
                if e and e["status"] != "no_account" and e.get("run"):
                    found.setdefault(e["run"], e)
    return found


def settings(case: Case) -> dict[str, Reading]:
    """Dernière valeur lue de chaque réglage. Une relecture en partie refusée laisse une page non finie, que Case.pages écarte :
    elle compte ici, si son lancement a donné une issue à la source. Sans issue, la collecte s'est arrêtée."""
    entries, pages = _launches(case), {}
    for f in case.read_manifest()["files"]:
        if f["path"].startswith(f"raw/{SOURCE}/") and (not f.get("unfinished") or f["path"].split("/")[2] in entries):
            pages.setdefault(f["path"].split("/")[2], []).append(f["path"])
    out = {key: Reading() for key in SETTINGS}
    for run in sorted({*entries, *pages}, key=run_order):
        entry, record, lost = entries.get(run), None, None
        if rels := sorted(pages.get(run, [])):
            try:
                data = read_json(case, rels[-1])
                record = next((r for r in (data.get("records") if isinstance(data, dict) else None) or [] if isinstance(r, dict)), None)
            except UnreadableRawFile as exc:
                note_unreadable(exc)
                lost = f"fichier illisible, {exc.rel} ({exc.reason})"
        asked, at = (entry or {}).get("endpoint") or "", run_iso(run)
        for key, setting in SETTINGS.items():
            if "Get-Mailbox" in asked and setting.name not in asked or record is not None and setting.name not in record:
                continue  # version de l'outil qui ne le lisait pas
            value = setting.parse(record[setting.name]) if record is not None else None
            if value is not None:
                out[key] = Reading(value, at)
            else:
                out[key].failed_utc, out[key].reason = at, lost or _why(entry, setting)
    return out


def _dates(reading: Reading) -> tuple[str, str]:
    """Jours de la valeur et de l'échec ; avec l'heure quand c'est le même."""
    days = day(reading.read_utc), day(reading.failed_utc)
    if days[0] != days[1]:
        return days
    return tuple(f"{d} à {parse_utc(at):%H:%M} UTC" for d, at in zip(days, (reading.read_utc, reading.failed_utc)))


# --- Événements du dossier -----------------------------------------------------------------------------------------------

class _Events:
    """Dernier événement de chaque journal, fait par le compte, et sur sa propre boîte pour ceux de la boîte. Une boîte que
    l'événement ne nomme pas n'est pas devinée. Base occupée ou illisible : aucune preuve, sans erreur."""

    def __init__(self, case: Case):
        self.last: dict[str, str] = {}
        self.throttled: str | None = None
        spec = sources_mod.load_sources()
        self._spec, self._owner = spec["logging"], spec["propagation"]["mailbox_owner_fields"]
        self._journal = {op: journal for journal, key in BOX.items() for op in self._spec["mailbox"][key]["operations"]}
        sections = spec["exfiltration"]["sections"]
        self._files = {op for name in ("files", "sharing", "teams") for op in sections[name]}
        self._workloads = {w.lower() for w in self._spec["files_workloads"]}
        self._who = identity.of(case)
        with noting_unreadable():  # le bandeau de la page ne nomme que ce qu'elle montre
            for ts, operation, actor, audit in self._read(case):
                self._add(ts, operation, self._who.did(audit, actor), audit)
        for row in self._query(case, "SELECT max(ts_utc) AS ts FROM signins"):
            self._note(SIGNINS, row["ts"])

    @staticmethod
    def _query(case: Case, sql: str, params: list | None = None) -> list[dict]:
        try:
            return db.query(case, sql, params)
        except (duckdb.Error, ToolFileError):
            return []

    def _read(self, case: Case) -> Iterator[tuple[str | None, str | None, str | None, dict]]:
        for table in ("activity_ual", "ual_records"):
            for r in self._query(case, f"SELECT ts_utc, operation, upn, audit_data FROM {table}"):
                yield r["ts_utc"], r["operation"], r["upn"], json.loads(r["audit_data"] or "{}")
        for source in (*collect.ON_DEMAND, "entry_ual"):
            for rel in case.pages(source):
                for _, record in tolerant_records(case, rel):
                    u = ual_record(record)
                    yield u["ts_utc"], u["operation"], u["upn"], u["audit"]

    def _note(self, journal: str, ts: str | None) -> None:
        if ts and ts > self.last.get(journal, ""):
            self.last[journal] = ts

    def _add(self, ts: str | None, operation: str | None, mine: bool, audit: dict) -> None:
        journal = self._journal.get(operation)
        in_the_box = journal and self._who.is_account(next((audit[f] for f in self._owner if audit.get(f)), None))
        if journal == READ and in_the_box and self._marked(audit):  # quel que soit le lecteur
            self.throttled = max(self.throttled or "", ts or "") or None
        if not mine:
            return
        self._note(UAL, ts)
        if in_the_box:
            self._note(journal, ts)
        elif journal is None and (operation in self._files or str(audit.get("Workload") or "").lower() in self._workloads):
            self._note(FILES, ts)

    def _marked(self, audit: dict) -> bool:
        return any(p.get("Name") == self._spec["throttled_field"] and _boolean(p.get("Value")) is True
                   for p in audit.get("OperationProperties") or [] if isinstance(p, dict))


# --- État d'un journal ------------------------------------------------------------------------------------------------------------

def _length(days: int | None) -> str:
    return "1 an" if days == 365 else f"{days} jours"


_ENTRA_BASIS = {"entra_p2": "Entra ID P2 du tenant", "entra_p1": "Entra ID P1 du tenant", "free": "tenant sans Entra ID P1 ni P2"}


class _Case:
    """Ce que les neuf lignes ont en commun."""

    def __init__(self, case: Case):
        self.case, self.settings = case, settings(case)
        self.report = case.read_collection()
        self.settings_asked = lines.settings_asked(case)
        self.caps = collect.capabilities_from_case(case)
        self.user, lost = account.last_page(case, sources_mod.USER_SOURCE)
        self.user_reason = lost or ("licences non rendues par Entra" if self.user else account.USER_NOT_COLLECTED)

    @cached_property
    def events(self) -> _Events:
        return _Events(self.case)

    # --- Durées ---
    def _shortest(self, days: int | None, what: str) -> str:
        return f"{_length(days)}, la durée la plus courte : {what}"

    def entra_kept(self, source: str) -> str:
        days, basis = collect.retention_days(source, self.caps)
        return f"{_length(days)} ({_ENTRA_BASIS[basis]})" if self.caps.known else self._shortest(days, "licences du tenant non lues")

    def unified_kept(self) -> str:
        days, basis = collect.ual_retention(self.caps, self.user)
        if not self.caps.known:
            return self._shortest(days, "licences du tenant non lues")
        if self.caps.has("audit_premium") and (self.user is None or "assignedPlans" not in self.user):
            return self._shortest(days, basis)
        return f"{_length(days)} ({basis if self.caps.has('audit_premium') else 'tenant sans Audit Premium'})"

    # --- Connexions ---
    @cached_property
    def signins_sides(self) -> tuple[bool, tuple[str, str] | None]:
        """(Entra garde les connexions que l'outil lit, période que l'outil a prise dans l'audit unifié)."""
        signins, ual = parts.of(self.report, "signins"), parts.of(self.report, "ual")
        entra = bool(self.caps.has("entra_p1") or self.caps.has("entra_p2") or not self.caps.known and any(p.get("api_used") == "primary" for p in signins))
        read = [p for p in ual if p["from_utc"] < p["to_utc"]]
        return entra, (min(p["from_utc"] for p in read), max(p["to_utc"] for p in read)) if read else None

    # --- Licences du compte ---
    def mails_license(self) -> str | None:
        """Licence qui garantit les mails lus ; None : aucune."""
        assigned = [lic for lic in self.user.get("assignedLicenses") or [] if isinstance(lic, dict)]
        return license_changes.mails_license(assigned, account.tenant_skus(self.case), collect.has_audit_premium(self.user))

    def licenses_unread(self, journal: str) -> bool:
        if self.user is None:
            return True
        if journal == READ:
            return "assignedLicenses" not in self.user and not collect.has_audit_premium(self.user)
        return "assignedPlans" not in self.user


    # --- Coupures passées et licences retirées ---
    @cached_property
    def history(self) -> tuple[list[audit_changes.Command], list[audit_changes.Period]]:
        active: dict[tuple[str, str | None], str] = {}
        for key, off in ((audit_changes.UNIFIED, False), (audit_changes.TENANT, True), (audit_changes.BYPASS, True), (audit_changes.ENABLED, False)):
            if (reading := self.settings[key]).value is (not off):
                active[(key, None)] = reading.read_utc
        known = {a.casefold(): a for a in audit_changes.spec()["known_actions"]}
        for action in self.settings["owner"].value or ():
            active[("AuditOwner", known.get(action, action))] = self.settings["owner"].read_utc
        return account.audit_history(self.case, active)

    @cached_property
    def cuts(self) -> dict[str, list[Cut]]:
        """{journal: périodes où il n'enregistrait pas}, réunies quand elles se touchent."""
        found: dict[str, list[Cut]] = {}
        for p in self.history[1]:
            for journal in self._touched(p):
                found.setdefault(journal, []).append(Cut(p.start_utc, p.end_utc, p.read_utc, p.setting == audit_changes.ENABLED, ((p.by.actor, p.by.operation),)))
        return {journal: _merged(cuts) for journal in JOURNALS if (cuts := found.get(journal))}

    def _touched(self, p: audit_changes.Period) -> list[str]:
        if p.setting == audit_changes.UNIFIED:
            read = self.signins_sides[1]
            crosses = read is not None and p.start_utc < read[1] and (p.end_utc or p.read_utc or read[1]) > read[0]
            return [j for j in JOURNALS if j != ENTRA and (j != SIGNINS or crosses)]
        if p.setting in (audit_changes.TENANT, audit_changes.BYPASS, audit_changes.ENABLED):
            return list(BOX)
        mailbox = sources_mod.load_sources()["logging"]["mailbox"]
        return [j for j, key in BOX.items() if p.setting == "AuditOwner" and p.action in mailbox[key]["actions"]]

    @cached_property
    def lost_licenses(self) -> dict[str, list[tuple[str, str | None]]]:
        found = account.license_history(self.case)
        return {READ: license_changes.periods(found, license_changes.MAILS), **dict.fromkeys(SEARCHES, license_changes.periods(found, license_changes.SEARCHES))}

    def older_cut_possible(self) -> bool:
        """Une coupure passée a pu échapper à la recherche du tenant : pas cherchée partout, audit unifié encore coupé, ou activé sans que sa
        coupure soit connue."""
        period = self.case.collected_period()
        if period is None or self.settings["unified"].value is False or any(c.unknown_before for c in self.history[0]):
            return True
        return bool(parts.outside((parse_utc(period["from_utc"]), parse_utc(period["to_utc"])), searched(self.report)))


def audit_commands(case: Case) -> bool:
    """Une commande qui change l'audit du tenant ou de la boîte du compte est dans le dossier : coupure, rétablissement ou valeur non lue."""
    return bool(account.audit_history(case, {})[0])


def searched(report: dict | None) -> list[parts.Interval]:
    """Périodes que la recherche du tenant couvre : ce que Microsoft garde de tous, lu en entier."""
    found = [(parse_utc(p["from_utc"]), parse_utc(p["to_utc"])) for p in parts.of(report, collect.TENANT_SOURCE) if p["status"] != "incomplete"]
    return parts.union([(a, b) for a, b in found if a < b])


@dataclass(frozen=True)
class Cut:
    """Période d'un journal. maybe : AuditEnabled à non, dont Microsoft se contredit sur l'effet ; by : (auteur, commande) de chaque coupure."""
    start_utc: str
    end_utc: str | None
    read_utc: str | None
    maybe: bool
    by: tuple[tuple[str | None, str], ...]

    @property
    def last(self) -> str:
        return self.end_utc or self.read_utc or "9999"

    def span(self, more: str = "") -> Dated:
        """Heures en ISO, que l'écran met à l'heure choisie ; minutes les écrit pour un fichier. more : ce qui suit les dates de la coupure."""
        if self.end_utc:
            return dated("du ", when(self.start_utc), " au ", when(self.end_utc), more)
        read = (", lu actif le ", when(self.read_utc), ", rétablissement non trouvé") if self.read_utc else ()
        return dated("depuis le ", when(self.start_utc), more, *read)

    def authors(self) -> str:
        commands: dict[str, list[str]] = {}
        for actor, operation in self.by:
            if operation not in (found := commands.setdefault(actor or "auteur inconnu", [])):
                found.append(operation)
        return " et ".join(f"{actor} ({', '.join(f'`{op}`' for op in found)})" for actor, found in commands.items())


def _merged(cuts: list[Cut]) -> list[Cut]:
    out: list[Cut] = []
    for c in sorted(cuts, key=lambda c: (c.maybe, c.start_utc)):
        if out and out[-1].maybe == c.maybe and c.start_utc <= out[-1].last:
            kept = max((out[-1], c), key=lambda x: x.last)
            out[-1] = Cut(out[-1].start_utc, kept.end_utc, kept.read_utc, c.maybe, out[-1].by + c.by)
        else:
            out.append(c)
    return out


def minutes(text: str) -> str:
    """Phrase dont les heures sont écrites pour un fichier, une copie ou le terminal : « 03/11/2026 14:12 UTC »."""
    out, at = "", 0
    for a, b in getattr(text, "dates", ()):
        out += f"{text[at:a]}{parse_utc(text[a:b]):%d/%m/%Y %H:%M} UTC"
        at = b
    return out + text[at:]


def _unread_text(found: list[tuple[str, str | None]], asked: bool) -> list[str]:
    """Réglages non lus, réunis par raison. None : jamais demandés, ils le seront avec les journaux qui en dépendent ; ou, si d'autres
    l'ont été (asked), l'outil ne lisait pas encore ceux-là."""
    groups: dict[str | None, list[str]] = {}
    for label, why in found:
        groups.setdefault(why, []).append(label)
    out = []
    for why, labels in groups.items():
        one = len(labels) == 1
        out.append(f"{', '.join(labels)} : {'réglage non lu' if one else 'réglages non lus'}, "
                   + (why or (f"cocher « {lines.LABELS[lines.MAILBOX]} » dans 1 Collecte" if asked else
                              f"{'il le sera' if one else 'ils le seront'} à la prochaine recherche dans l'audit unifié")))
    return out


class _Row:
    """Une ligne en construction : ce qui coupe, ce qui n'est pas lu, ce qui fait douter."""

    def __init__(self, facts: _Case, journal: str):
        self.facts, self.journal = facts, journal
        self.cut: list[str] = []
        self.unread: list[tuple[str, str | None]] = []
        self.licenses = False  # celles du compte manquent
        self.doubts: list[str] = []
        self.stale: list[str] = []
        self.sure = ""  # pourquoi c'est enregistré
        self.kept: str | None = None  # combien de temps Microsoft le garde

    def need(self, key: str):
        """Valeur d'un réglage nécessaire ; None s'il n'a jamais été lu."""
        reading = self.facts.settings[key]
        if reading.value is None:
            self.unread.append((SETTINGS[key].label, reading.reason))
        else:
            self._dated(key)
        return reading.value

    def _dated(self, key: str) -> None:
        reading = self.facts.settings[key]
        if reading.failed_utc:
            at, tried = _dates(reading)
            self.stale.append(f"{SETTINGS[key].label} lu{'e' if key in ('bypass', 'owner') else ''} le {at} ; la lecture du {tried} a échoué : {reading.reason}")

    def unified(self, where: str = "") -> None:
        if self.need("unified") is False:
            self.cut.append(f"audit unifié du tenant coupé (UnifiedAuditLogIngestionEnabled){where}")

    def box(self) -> None:
        """Réglages communs aux cinq lignes de la boîte."""
        self.unified()
        if self.need("tenant"):
            self.cut.append("audit des boîtes coupé pour tout le tenant (AuditDisabled)")
        if self.need("bypass"):
            self.cut.append("compte exclu de l'audit des boîtes (AuditByPassEnabled)")
        actions = self.need("owner")
        wanted = sources_mod.load_sources()["logging"]["mailbox"][BOX[self.journal]]["actions"]
        if missing := [a for a in wanted if actions is not None and a.lower() not in actions]:
            self.cut.append(f"{' et '.join([', '.join(missing[:-1]), missing[-1]]) if len(missing) > 1 else missing[0]} "
                            f"absent{'s' if len(missing) > 1 else ''} de la liste des actions enregistrées de la boîte (AuditOwner)")
        if self.facts.settings["enabled"].value is False:
            self.doubts.append("audit désactivé sur la boîte (AuditEnabled), et Microsoft se contredit sur l'effet de ce réglage")
            self._dated("enabled")

    def row(self) -> dict:
        throttled = self.facts.events.throttled if self.journal == READ and not self.cut else None
        logged = not (self.cut or throttled or self.unread or self.licenses or self.doubts)
        last = None if logged else self.facts.events.last.get(self.journal)
        unread = _unread_text(self.unread, self.facts.settings_asked) + ([f"licences du compte non lues ({self.facts.user_reason})"] if self.licenses else [])
        more = []
        if self.cut:
            state, main = CUT, self.cut
            more += [f"Dernier événement dans ce dossier : {day(last)}."] if last else []
        elif throttled:
            state, main = DOUBTFUL, [f"Microsoft a suspendu l'enregistrement des lectures le {day(throttled)} : des lectures peuvent manquer"]
        elif logged:
            state, main = LOGGED, [self.sure or f"gardé {self.kept}"]
        elif last:
            state, main = SEEN, [f"dans ce dossier, dernier le {day(last)}"]
        elif unread:
            state, main = UNREAD, unread
        else:
            state, main = DOUBTFUL, self.doubts
        if self.kept and not (logged and not self.sure):
            more.append(f"Gardé {self.kept}.")
        if state in UNPROVEN:
            more.append(PROVES_NOTHING)
        reason = " ".join([" ; ".join([*main, *self.stale]) + ".", *more])
        return {"journal": self.journal, "state": state, "reason": reason, "last_utc": last, "cuts": self._cuts(), "since": self._since(),
                "text": f"{self.journal} : {state}{' ' if state == SEEN else ', '}{reason}"}


    def _cuts(self) -> list[Dated]:
        """Coupures passées de ce journal, avec leur auteur ; l'état de la ligne, lui, décrit aujourd'hui."""
        end = f". Pour ces dates, {PROVES_NOTHING[0].lower()}{PROVES_NOTHING[1:]}"
        return [dated("Peut-être incomplet ", c.span(f", audit de la boîte réglé sur non par {c.authors()}"), end) if c.maybe
                else dated("Coupé ", c.span(f" par {c.authors()}"), end) for c in self.facts.cuts.get(self.journal, [])]

    def _since(self) -> list[str]:
        """Licence retirée au compte."""
        return [f"Non garanti {f'du {day(a)} au {day(b)}' if b else f'depuis le {day(a)}'}." for a, b in self.facts.lost_licenses.get(self.journal, [])]


def _signins(row: _Row) -> None:
    facts = row.facts
    entra, read = facts.signins_sides
    if not entra:
        row.unified()
        row.sure = f"lu dans l'audit unifié, gardé {facts.unified_kept()}"
        row.kept = None if not row.cut and not row.unread else facts.unified_kept()
        return
    row.kept = facts.entra_kept("signins")
    if read:
        row.unified(f", pour les connexions lues dans ce journal, du {day(read[0])} au {day(read[1])}")
        row.kept = f"par Entra {row.kept}, et par l'audit unifié {facts.unified_kept()}"


def _of(facts: _Case, journal: str) -> dict:
    row = _Row(facts, journal)
    if journal == SIGNINS:
        _signins(row)
    elif journal == ENTRA:
        row.kept = facts.entra_kept("entra_audit")
        row.sure = f"toujours enregistré, gardé {row.kept}"
        row.kept = None
    elif journal in (UAL, FILES):
        row.unified()
        if journal == UAL:
            row.kept = facts.unified_kept()
        row.sure = "" if journal == UAL else "l'audit unifié du tenant est actif"
    else:
        row.box()
        row.sure = "les réglages l'enregistrent"
        if journal == READ or journal in SEARCHES:
            row.licenses = facts.licenses_unread(journal)
        if journal == READ and not row.licenses:
            if name := facts.mails_license():
                row.sure = f"garanti par {name}"
            else:
                row.doubts.insert(0, "Microsoft ne le documente que pour les licences E3 et E5")
        if journal in SEARCHES and not row.licenses:
            if collect.has_audit_premium(facts.user):
                row.sure = "action activée sur la boîte, avec Audit Premium"
            else:
                row.doubts.insert(0, "action activée sur la boîte, mais sans Audit Premium sur le compte, que Microsoft demande encore dans une partie de sa documentation")
    return row.row()


# --- Ce qu'en montrent les pages, les copies et le rapport -------------------------------------------------------------------------------

def _facts(case: Case) -> _Case | None:
    """None dans un dossier jamais collecté."""
    return None if case.read_collection() is None and not case.tool_problem("collection.json") else _Case(case)


def rows(case: Case, only: tuple[str, ...] = JOURNALS) -> list[dict]:
    """Lignes de ces journaux, [{"journal", "state", "reason", "last_utc", "text"}] ; aucune dans un dossier jamais collecté."""
    facts = _facts(case)
    return [_of(facts, journal) for journal in only] if facts else []


def view(case: Case) -> dict | None:
    """Bloc de 1 Collecte : les neuf lignes, la date de la dernière lecture qui a donné un réglage, et ce que le bloc ne dit pas."""
    facts = _facts(case)
    if facts is None:
        return None
    return {"rows": [_of(facts, journal) for journal in JOURNALS],
            "read_utc": max((r.read_utc for r in facts.settings.values() if r.read_utc), default=None), "never": NEVER_READ,
            "limits": LIMITS if facts.older_cut_possible() else LIMITS.removeprefix(OLDER_CUT).strip()}


def read_text(found: dict) -> str:
    """Phrase sous les lignes, dans un fichier : son heure est en UTC."""
    at = found["read_utc"]
    return f"{READ_ON.format(f'{parse_utc(at):%d/%m/%Y %H:%M} UTC') if at else NEVER_READ} {found['limits']}"


def said_lines(row: dict) -> list[str]:
    """Ce qu'une ligne ajoute à son état, pour un fichier : coupures passées, licence retirée."""
    return [*(minutes(c) for c in row["cuts"]), *row["since"]]


# Journaux que montre chaque page ; 4 Point d'entrée : mails lus, Teams et échecs de connexion.
SHOWN = {"applications": (UAL, READ, SENT, DELETED, BOX_SEARCH, SP_SEARCH, FILES), "entry": (SIGNINS, READ, FILES), "activity": (UAL, READ, SENT, DELETED, BOX_SEARCH, SP_SEARCH, FILES), "exfiltration": (READ, SENT, FILES)}


def _extracted(case: Case, page: str) -> bool:
    """Une extraction a été faite pour cette page, même sans résultat, ou son rapport ne se lit pas."""
    if page == "applications" and ((case.read_applications() or {}).get("extractions") or case.report_lost("applications.json")):
        return True  # et l'activité extraite, que cette page montre aussi
    report, name = (case.read_entry(), "entry.json") if page == "entry" else (case.read_activity(), "activity.json")
    return bool(report and report.get("extractions") or case.report_lost(name))


def _looked_at(case: Case, page: str, cfg: Config) -> tuple[str, str] | None:
    """Période que montre la page ; None tant que rien n'a été extrait pour elle."""
    from . import entry  # entry importe ce module

    if not _extracted(case, page):
        return None
    if page == "entry":
        window = entry.bounds(entry.frame(case, cfg).window)
        return (window["from_utc"], window["to_utc"]) if window else None
    period = case.collected_period()
    return (period["from_utc"], period["to_utc"]) if period else None


def _dated_lines(facts: _Case, page: str, cfg: Config | None, only: tuple[str, ...] | None = None) -> tuple[list[Dated], set[str]]:
    """(une phrase par période coupée que la page montre, journaux qu'elles citent), sans auteur. only : ces journaux seulement."""
    looked = _looked_at(facts.case, page, cfg)
    groups: dict[tuple, tuple[Cut, list[str]]] = {}
    for journal in (SHOWN[page] if only is None else only) if looked else ():
        for c in facts.cuts.get(journal, []):
            if c.start_utc < looked[1] and c.last > looked[0]:
                groups.setdefault((c.start_utc, c.end_utc, c.read_utc, c.maybe), (c, []))[1].append(journal)
    said = [dated(f"{', '.join(names)} : ", *(("peut-être incomplets ", c.span(), ".") if c.maybe else ("audit coupé ", c.span(), ", des actions peuvent manquer.")))
            for c, names in sorted(groups.values(), key=lambda g: g[0].start_utc)]
    return said, {j for _, names in groups.values() for j in names}


def cut_lines(case: Case, page: str | None, cfg: Config | None) -> list[str]:
    """Tête des copies pour LLM d'une page : les mêmes phrases, sans quoi un tableau vide passerait pour une preuve."""
    facts = _facts(case) if page in SHOWN and cfg is not None else None
    return [minutes(t) for t in _dated_lines(facts, page, cfg)[0]] if facts else []


def notice(case: Case, what: str, page: str | None = None, cfg: Config | None = None) -> str | None:
    """Phrases courtes d'une page qui montre des mails lus ou des recherches, avec ou sans lignes : celles des périodes coupées, puis « un
    résultat vide ne prouve rien » pour les journaux qu'elles ne citent pas ; None quand un résultat vide y prouve quelque chose.
    Jamais dans un export ; les secondes jamais dans une copie."""
    label, journals = NOTICES[what]
    facts = _facts(case)
    if facts is None:
        return None
    said, cited = _dated_lines(facts, page, cfg) if page and cfg else ([], set())
    # Rien d'extrait : la page le dit déjà, et il n'y a pas de résultat vide.
    if (page is None or _extracted(case, page)) and any(_of(facts, j)["state"] in UNPROVEN for j in journals if j not in cited):
        said.append(NOTICE.format(label))
    return dated_join(" ", [dated(t, " Voir 1 Collecte.") for t in said]) if said else None


# Ce que chaque journal enregistre, et ce qu'un tableau vide laisse possible.
_UNSEEN = {"mails": ("les mails lus", "Si aucun n'est affiché, l'attaquant a quand même pu en lire."), "searches": ("les recherches faites dans la boîte", "Si aucune n'est affichée, l'attaquant a quand même pu en faire.")}


def unproven(case: Case, what: str) -> str | None:
    """La raison que l'outil connaît pour laquelle un tableau vide ne dit rien : un réglage coupé, un réglage ou une licence pas lus, puis la licence. what :
    clé de NOTICES."""
    if (facts := _facts(case)) is None:
        return None
    rows, (seen, still) = [_of(facts, j) for j in NOTICES[what][1]], _UNSEEN[what]
    states = {r["state"] for r in rows}
    if CUT in states:
        return f"Le client n'enregistre pas {seen} : l'audit est coupé, ou réduit. {still}"
    if UNREAD in states:
        why = "Les réglages d'audit de la boîte n'ont pas été lus" if any("réglage" in r["reason"] for r in rows) else "Les licences du compte n'ont pas été lues"
        return f"{why} : l'outil ne sait pas si Microsoft enregistrait {seen}. {still}"
    if DOUBTFUL not in states:
        return None
    if any("suspendu" in r["reason"] for r in rows):
        return f"Microsoft a suspendu un temps l'enregistrement : il en manque parmi {seen}. {still}"
    if any("AuditEnabled" in r["reason"] for r in rows) and not any("licences E3" in r["reason"] or "Audit Premium" in r["reason"] for r in rows):
        return f"L'audit est désactivé sur la boîte : Microsoft n'enregistre peut-être pas {seen}. {still}"
    return f"Avec la licence de ce compte, Microsoft n'enregistre pas toujours {seen}. {still}"


def trail_notes(case: Case, groups: dict[str, tuple[str, ...]]) -> dict[str, tuple[list[Dated], list[str]]]:
    """{ligne: (phrases datées, phrases sans date)} de 4 Activité, chaque ligne n'ayant que celles de ses journaux."""
    if (facts := _facts(case)) is None:
        return {}
    label, searches = NOTICES["searches"]
    out = {}
    for name, mine in groups.items():
        said, cited = _dated_lines(facts, "activity", None, mine)
        unproven = any(_of(facts, j)["state"] in UNPROVEN for j in mine if j in searches and j not in cited)
        out[name] = said, [NOTICE.format(label)] if unproven else []
    return out


def gap_lines(case: Case) -> list[str]:
    """Une phrase par journal qui ne prouve rien, et par journal coupé, même rétabli depuis."""
    if (facts := _facts(case)) is None:
        return []
    out = []
    for journal in JOURNALS:
        if _of(facts, journal)["state"] in UNPROVEN:
            out.append(NOTICE.format(journal))
        out += [f"{journal} : {'peut-être incomplet' if c.maybe else 'audit coupé'} {minutes(c.span())}." for c in facts.cuts.get(journal, [])]
    return out
