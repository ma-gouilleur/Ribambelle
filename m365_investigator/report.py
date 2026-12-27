"""Rapport du dossier, de 6 Rapport : tout le dossier en un fichier Excel ou PDF.

Report réunit les sections d'un niveau, chacune avec ses lignes et ses colonnes ; l'Excel et le PDF lisent les mêmes. Rien n'y
suit les filtres, le tri ni les exclusions de 2 Sessions. Sous le niveau « Tout », aucun texte ne dit comment les données ont été
collectées : ni référence brute, ni fichier, ni recherche, ni compte d'investigation.
"""

from __future__ import annotations

from collections.abc import Callable, Collection
from dataclasses import dataclass, field, replace

import json

from . import (TOOL_SAID, account, activity, activity_parsers, applications, calls, db, details, entry, exfiltration, exports, identity, integrity, ipinfo, journals, launches, leaks, lookups, ms_exports,
               report_gaps, report_mask, report_pdf, results, session_trail, synthesis, tables, timeline, words, touched)
from .anonymize import table_lock
from .case import DOUBTFUL, HELD, Case
from .collect import ON_DEMAND, TENANT_SOURCE
from .config import Config
from .normalize import ual_record, ual_session_id
from .raw_records import RawRecords, noting_unreadable, tolerant_records
from .sheets import Column, Sheet, xlsx_bytes
from .timeutil import to_iso, utcnow

LOGS, ANALYSIS, WHOLE = "journaux", "analyse", "tout"
LEVELS = {LOGS: "Journaux du compte", ANALYSIS: "Journaux et analyse", WHOLE: "Tout"}
FILES = ("xlsx", "pdf")
FIRST = "Rapport"  # première feuille
UAL, UNIFIED = "ual", "Audit unifié"
# Titres plus courts que ceux des tableaux : un nom de feuille a 31 caractères au plus.
TITLES = {
    "entra_audit": "Audit Entra", "extraction": "Relevé des sources", "timeline": "Timeline", "activity": "Activité",
    "exfiltration_forwarding": "Exfiltration — Transfert", "exfiltration_shared": "Exfiltration — Accès partagés",
    **{t: f"Entrée — {tables.SECTIONS[t].partition(' — ')[2]}" for t in tables.ENTRY_TABLES},
}
BUSY = "Une tâche est en cours sur ce dossier : créer le rapport quand elle sera finie."
TRAILS, APPLICATIONS = "Suivi des sessions", "Applications"
TRAILS_REMINDER = "Le suivi des sessions ne dit pas ce qui n'a pas été lu : voir 2 Sessions."
SOURCES = "Sources"  # des opérateurs et des étiquettes de réseau
NEVER_COLLECTED = "Aucune donnée n'a été collectée sur ce dossier"
# Notes de Mails lus qui disent comment la collecte s'est passée, et non ce qui est arrivé.
COLLECTION_NOTES = (entry.TRACE_LOST.partition("{")[0], "message trace en échec", "fichier illisible", entry.OUT_OF_TRACE, entry.NOT_TRACED, entry.NOT_ASKED)
REFERENCES = ("item_key", "event_id", "id")  # clé d'un événement sans identifiant : une référence de fichier brut


class Refused(Exception):
    """Rapport qui ne peut pas être créé ; le message est montré à l'utilisateur."""


class Watch:
    """Aucune tâche du dossier ne doit tourner pendant qu'il est lu : le rapport mêlerait des données d'avant et d'après.
    running : tâches de ce serveur, Have I Been Pwned comprise, qui n'a pas de verrou. Une tâche commencée puis finie entre deux
    regards laisse un journal de plus, ou une base refaite."""

    def __init__(self, case: Case, running: Callable[[], Collection[str]] = tuple):
        self.case, self.running = case, running
        self.before = None
        self.check()
        self.before = self._marks()

    def _marks(self) -> tuple:
        folder = self.case.logs_dir
        return {p.name for p in folder.glob("*.jsonl")} if folder.is_dir() else set(), integrity.read(self.case)["db"]["built_utc"]

    def check(self) -> None:
        state = self.case.lock_state()
        if state and state.kind == DOUBTFUL:
            raise Refused(self.case.lock_refusal(state))
        if state and state.kind == HELD or self.running() or self.before is not None and self._marks() != self.before:
            raise Refused(BUSY)


@dataclass
class Section:
    """table : tableau de tables.COLUMNS dont elle suit les libellés et les masques ; shape : ses colonnes. Sans table, columns
    les donne. note : phrase sous le titre du PDF."""
    title: str
    rows: list[dict]
    table: str | None = None
    shape: exports.Shape | None = None
    columns: list[Column] = field(default_factory=list)
    note: str | None = None


# --- Audit unifié ---------------------------------------------------------------------------------------------------------

def unified_audit(case: Case, seen: account.Context | None = None) -> list[dict]:
    """Événements de l'audit unifié collectés pour le compte, une fois chacun : activité, persistance, point d'entrée, et ce que le compte a fait
    lui-même parmi ce qu'a rendu la recherche du tenant. De la recherche d'une application, seulement ceux d'une malveillante
   . Aucune opération n'est écartée, et une session décochée depuis n'en retire aucun. Les accès d'autres personnes aux fichiers partagés
    n'y sont pas. seen : ajoute « Plage » et « Attribution »."""
    rows: dict[str, dict] = {}
    who = identity.of(case)

    def add(key: str, ts: str | None, operation: str | None, audit: dict, ip: str | None, upn: str | None, session: str | None, ref: str) -> None:
        if key in rows:
            return
        rows[key] = {"ts_utc": ts, "operation": operation, "detail": identity.mentioned(activity_parsers.detail(operation, who.readable(audit)), who.mention(audit, upn)), "ip": ip,
                     "upn": upn, "session_id": session, "event_id": key, "raw_ref": ref}
        if seen:
            rows[key]["range_id"], rows[key]["attribution"] = seen.judged({"kind": "ual", "item_key": f"event:{key}", "ts_utc": ts, "ip": ip, "record": audit})
    for r in activity.unified_rows(case):
        add(r["id"] or r["raw_ref"], r["ts_utc"], r["operation"], json.loads(r["audit_data"] or "{}"), r["client_ip"], r["upn"], r["session_id"], r["raw_ref"])
    for source in (*ON_DEMAND, "entry_ual"):
        for rel in case.pages(source):
            for i, record in tolerant_records(case, rel):
                u, ref = ual_record(record), f"{rel}#{i}"
                if source == TENANT_SOURCE and not who.did(u["audit"], u["upn"]):
                    continue
                ip = u["client_ip"] or u["audit"].get("ClientIPAddress")
                add(u["id"] or ref, u["ts_utc"], u["operation"], u["audit"], ipinfo.normalize_ip(ip) or ip, u["upn"], ual_session_id(u["audit"]), ref)
    return sorted(rows.values(), key=lambda r: (r["ts_utc"] or "", r["event_id"]))


# --- Sections d'un niveau -----------------------------------------------------------------------------------------------------

class Report:
    """Un dossier lu une fois, au niveau demandé. check : appelée entre deux lectures, lève Refused si une tâche a commencé."""

    def __init__(self, case: Case, cfg: Config, level: str, check: Callable[[], None] = lambda: None):
        self.case, self.cfg, self.level, self.check, self.trailed = case, cfg, level, check, False
        self.unread_domains: str | None = None  # page des domaines illisible ; vide : lisible
        self.records = RawRecords(case)
        with noting_unreadable() as noted, db.kept_open():
            self._read()
            self.activity = self._activity() if level != LOGS else None
            check()
            self.missing, self.kept = report_gaps.lines(case, cfg, noted, self.session_of.keys())
            self.never = case.read_collection() is None and not case.tool_problem("collection.json")
        self.missing += self.unread_logs + (report_gaps.call_lines(case, self.launches) if level == WHOLE else [])
        self.created = to_iso(utcnow())

    def _read(self) -> None:
        case, cfg, level = self.case, self.cfg, self.level
        try:
            self.launches, self.unread_logs = launches.of(case), []
        except (OSError, ValueError) as exc:  # journal tenu, ou coupé au milieu d'un caractère
            self.launches, self.unread_logs = [], [f"Journaux des tâches illisibles : {type(exc).__name__}. Les lancements et leurs appels manquent."]
        self.context = account.context_of(case, cfg) if level != LOGS else None
        self.logs = self._logs()
        self.sections = [*self.logs]
        if level != LOGS:
            self.sections += self._analysis()
        if level == WHOLE:
            self.sections += self._collection()
        if cited := lookups.citations(case, [r for s in self.sections if s.table for r in s.rows]):
            self.sections.append(Section(SOURCES, [{"text": text} for text in cited], columns=[Column("text", "Source")]))
        self.empty = [s.title for s in self.sections if not s.rows]
        self.sections = [s for s in self.sections if s.rows]

    # --- Colonnes ---
    def _shape(self, table: str, screen: list[str] | None = None, technical: list[str] | None = None, title: str | None = None,
               raw_json: bool = False) -> exports.Shape:
        base = exports.shape_of(table)
        hidden = set() if self.level == WHOLE else {"raw_ref"}
        technical = base.technical if technical is None else technical
        return replace(base, title=title or TITLES.get(table, tables.SECTIONS[table]), screen=tuple(words.with_names(table, screen) if screen else base.screen),
                       technical=tuple(c for c in technical if c not in hidden), raw_json=raw_json and self.level == WHOLE)

    def _table(self, table: str, rows: list[dict], **shape) -> Section:
        self.check()
        if table in tables.ACCOUNT_TABLES or table.startswith("exfiltration_") or table == "timeline":
            rows = self._with_session(table, rows)
        if self.level != WHOLE:  # clé faite d'une référence brute, fichier illisible, note sur la collecte
            rows = [{**self._without_file(r), **{k: None for k in REFERENCES if "raw/" in str(r.get(k) or "")},
                     **({"note": identity.mention_in(r["note"])} if table == "entry_mails" and (r.get("note") or "").startswith(COLLECTION_NOTES) else {})} for r in rows]
        made = self._shape(table, **shape)
        return Section(made.title, rows, table, made)

    def _without_file(self, row: dict) -> dict:
        """Page des domaines du tenant illisible : ce qu'elle empêche de dire, sans son chemin ni son erreur
       ."""
        if self.unread_domains is None:
            self.unread_domains = account.lost_text(account.domains_lost(self.case)) or ""
        if not (lost := self.unread_domains):
            return row

        def said(text: str) -> str:
            return text.replace(f"domaines du tenant : {lost}", "domaines du tenant non lus").replace(f"tenant du client : {lost}", "tenant non lu").replace(lost, "tenant non lu")
        out = {k: said(v) if isinstance(v, str) and lost in v else v for k, v in row.items()}
        if lost in str(row.get("detail") or ""):
            parts = [replace(p, value=said(p.value) if p.value and lost in p.value else p.value) for p in details.of(row["detail"])]
            out["detail"] = details.Detail(said(str(row["detail"])), parts)
        return out

    def _with_session(self, table: str, rows: list[dict]) -> list[dict]:
        """Session de chaque événement, que le PDF compare même où la section ne la montre pas."""
        def of(r: dict) -> str | None:
            key = r.get("item_key") or ""
            if key.startswith("event:"):
                return self.session_of.get(key.removeprefix("event:"))
            record = self.records.get(r.get("raw_ref")) if table == "exfiltration_shared" else None
            return ual_session_id(ual_record(record)["audit"]) if record else None
        return [{**r, "session": of(r)} for r in rows]

    def _logs(self) -> list[Section]:
        """Connexions, audit unifié, audit Entra : avec leurs colonnes d'analyse à partir du deuxième niveau."""
        case, analysis = self.case, self.context is not None
        signins = tables.get_rows(case, "signins")
        self.check()
        events, audit = unified_audit(case, self.context), tables.get_rows(case, "entra_audit")
        self.session_of = {r["event_id"]: r["session_id"] for r in events}
        placed = ["range_id", "attribution"] if analysis else []
        if analysis:
            audit = account.placed_audit(case, audit, self.context)
        base = exports.shape_of("signins")
        if not analysis:  # sans analyse, seules restent celles qui disent à qui est la connexion
            signins = [{**r, "flags": [f for f in r["flags"] or [] if f in identity.FLAGS]} for r in signins]
        dropped = set() if analysis or any(r["flags"] for r in signins) else {"flags"}
        audit_screen = [c for c in exports.shape_of("entra_audit").screen if analysis or c not in ("range_id", "attribution")]
        return [
            self._table("signins", signins, screen=[c for c in base.screen if c not in dropped],
                        technical=[c for c in base.technical if c not in dropped], raw_json=True),
            self._table("activity", events, title=UNIFIED, raw_json=True, technical=["event_id", "raw_ref"], screen=[
                "ts_utc", *placed[:1], "operation", "detail", "ip", "upn", *placed[1:], "session_id"]),
            self._table("entra_audit", audit, raw_json=True, screen=audit_screen, technical=list(exports.shape_of("entra_audit").technical))]

    def _analysis(self) -> list[Section]:
        """2 Sessions, 4 Compte, 4 Exfiltration, 4 Point d'entrée et 5 Timeline."""
        case, cfg = self.case, self.cfg
        out = [self._table("sessions", tables.get_rows(case, "sessions")), *self._trails()]
        found = synthesis.Synthesis(case, exclusions=False)
        out += [self._table(t, synthesis.written(found.rows(t)), title=label) for t, label in synthesis.TABLES.items()]
        out.append(self._entra())
        view = account.view(case, cfg)
        reached = touched.rows(touched.view(case, cfg, sections=view))  # la liste des personnes, puis ses événements
        for t, name in tables.ACCOUNT_TABLES.items():
            out += [self._table(touched.TABLE, reached)] if t == "account_propagation" else []
            out.append(self._table(t, view[name]["rows"]))
        if rows := applications.report_rows(case, cfg, self.level == WHOLE):  # sans application malveillante, pas de tableau
            out.append(Section(APPLICATIONS, rows, columns=[Column("application", "Application"), Column("field", "Information"), Column("value", "Valeur")]))
        view = exfiltration.view(case, cfg)
        out += [self._table(t, view[name]["rows"]) for t, name in tables.EXFILTRATION_TABLES.items()]
        out.append(self._table("exfiltration_shared", view["sharing"]["shared_rows"]))
        view = entry.view(case, cfg)["sections"]
        out += [self._table(t, view[name]["rows"]) for t, name in tables.ENTRY_TABLES.items()]
        out[-1].note = leaks.spec()["attribution"]  # exigée par Have I Been Pwned partout où ses fuites sont montrées
        out.append(self._table("timeline", timeline.view(case, cfg)["rows"]))
        return out

    def _trails(self) -> list[Section]:
        """Suivi des sessions cochées. Ce qui n'a pas été lu, les coupures et les événements sans identifiant n'y
        sont qu'au niveau « Tout »."""
        found = session_trail.Trails(self.case, self.cfg)
        rows = [{"session_key": key, "head": line.head, "said": said} for key in found.ticked for line in found.of(key)
                if (said := session_trail.shown(line, whole=self.level == WHOLE, unproven=False))]
        self.check()
        self.trailed = bool(rows)
        return [Section(TRAILS, rows, columns=[Column("session_key", "Session"), Column("head", "Suivi"), Column("said", "Constat")])] if rows else []

    def _entra(self) -> Section:
        """Bloc « Compte Entra » de 4 Compte."""
        block = account.entra_account(self.case)
        rows = [{"label": f["label"], "value": f["value"]} for f in block["fields"]]
        if rows:
            rows.insert(0, {"label": "Lu le", "value": block["read_utc"]})
        return Section("Compte Entra", rows, columns=[Column("label", "Propriété"), Column("value", "Valeur", "date")])

    def _collection(self) -> list[Section]:
        """Comment les données ont été collectées : relevé, lancements, appels, ce que les journaux prouvent, licences."""
        case = self.case
        flat = [{**launches.flat(found, tables.status_label), "launch": {
            **found, "asks_microsoft": found["task"] in calls.TASKS and not found["nothing_sent"]}} for found in self.launches]
        asked = []
        for found in self.launches:
            if log := case.read_log(found["log"]) if found["log"] and found["task"] in calls.TASKS else None:
                asked += [{**r, "launch_task": found["label"], "launch_utc": found["started_utc"]} for r in calls.rows(calls.read(case, log))]
            self.check()
        view, logged = account.licenses(case), journals.view(case)
        plans = [{**r, "status": " ; ".join([*([account.DISABLED] if r["disabled"] else []), *([r["status"]] if r["status"] else [])]) or None} for r in view["rows"]]
        return [
            self._table("extraction", results.filed(tables.extraction_rows(case))), self._table("launches", flat),
            self._table("calls", asked, screen=["launch_task", "launch_utc", *exports.shape_of("calls").screen]),
            Section("Journalisation", [{**r, "reason": " ".join([r["reason"], *journals.said_lines(r)]), "read_utc": logged["read_utc"]} for r in logged["rows"]] if logged else [], note=logged and journals.read_text(logged),
                    columns=[Column("journal", "Journal"), Column("state", "État"), Column("reason", "Raison"), Column("read_utc", "Réglages lus le (UTC)", "date")]),
            Section("Licences du compte", plans, columns=[Column("plan", "Plan"), Column("license", "Licence"), Column("service", "Service"),
                                                          Column("status", "État"), Column("assigned_utc", "Attribué le", "date")]),
            Section("Licences du tenant", view["tenant"], columns=[Column("license", "Licence"), Column("status", "État")])]

    def _activity(self) -> Section:
        """« Activité » d'un Excel en mise en forme Microsoft : la plage et l'attribution que ses journaux n'ont plus, pour chaque
        événement d'une plage."""
        _, events, audit = self.logs
        rows = [{**r, "source": "ual"} for r in events.rows]
        rows += [{**r, "source": "entra_audit", "operation": r["activity"], "detail": activity_parsers.detail(r["activity"], None, entra=r),
                  "event_id": r["id"], "upn": r["initiated_by"]} for r in audit.rows]
        rows = sorted((r for r in rows if r["range_id"] is not None), key=lambda r: (r["ts_utc"], r["source"], r["event_id"] or ""))
        return self._table("activity", rows)

    # --- Première page ---
    def first_page(self) -> list[tuple[str, str]]:
        """(champ, valeur), dans l'ordre. Ce qui manque n'y est écrit qu'au niveau « Tout »."""
        gaps = []
        if self.level == WHOLE:
            said = [f"{NEVER_COLLECTED}."] if self.never else self.missing or [report_gaps.NOTHING]
            gaps = [("Ce qui manque", line) for line in said] + [(report_gaps.KEPT, line) for line in self.kept if not self.never] + [("Tableaux sans aucune ligne", title) for title in self.empty if not self.never]
        leaked = [("Fuites", s.note) for s in self.sections if s.note and s.table == "entry_leaks"]
        info, period = self.case.info, self.case.collected_period()
        start, end = (period["from_utc"], period["to_utc"]) if period else (info.from_utc or "maximale", info.to_utc or "à la collecte")
        posed = entry.posed_line(self.case) if self.level == WHOLE else None
        # Le bloc « Compte Entra » les donne à partir du deuxième niveau.
        named = [(f["label"], f["value"]) for f in account.entra_account(self.case)["fields"][len(account.ENTRA_FIELDS):]] if self.level == LOGS else []
        return [("Outil", TOOL_SAID), ("Domaine", info.tenant), ("Compte", info.upn), *named, ("Début de la période (UTC)", start), ("Fin de la période (UTC)", end),
                *([posed] if posed else []), ("Créé le (UTC)", self.created), ("Niveau", LEVELS[self.level]), *leaked, *gaps]


# --- Ce que lisent l'Excel et le PDF ------------------------------------------------------------------------------------------------------

@dataclass
class View:
    """Le rapport tel qu'il sera écrit, en clair ou masqué. first : première page ; logs : les trois journaux, présents ou non dans
    sections ; activity : la feuille « Activité » d'un Excel en mise en forme Microsoft."""
    case: Case
    level: str
    first: list[tuple[str, str]]
    logs: list[Section]
    sections: list[Section]
    activity: Section | None
    records: object


def plain(report: Report) -> View:
    return View(report.case, report.level, report.first_page(), report.logs, report.sections, report.activity, report.records)


# --- Fichier Excel --------------------------------------------------------------------------------------------------------

def _sheet(view: View, section: Section) -> Sheet:
    if section.table is None:
        return Sheet(section.title, section.columns, section.rows)
    return exports.tool_sheet(view.case, section.table, section.rows, shape=section.shape, records=view.records)


def excel(view: View, layout: str = "outil") -> tuple[list[Sheet], list[str]]:
    """(feuilles, annonces de la mise en forme Microsoft)."""
    sheets = [Sheet(FIRST, [Column("field", "Champ"), Column("value", "Valeur", "date")], [{"field": k, "value": v} for k, v in view.first])]
    notices, rest = [], view.sections
    if layout != "outil":
        rest = [*([view.activity] if view.activity and view.activity.rows else []), *(s for s in rest if not any(s is log for log in view.logs))]
        rows = sorted((r for s in view.logs for r in s.rows), key=lambda r: r["ts_utc"] or "")
        if rows:
            found, notices = ms_exports.build(view.case, "report", rows, layout, records=view.records)
            sheets += [sheet for _, sheet in found]
    return [*sheets, *(_sheet(view, s) for s in rest)], notices


# --- Création ------------------------------------------------------------------------------------------------------------------------

@dataclass
class Made:
    """Fichier d'un rapport ; notices : annonces de sa mise en forme ; missing, kept : ce qui manque, et ce que Microsoft n'avait plus, que le fichier ne
    dit pas."""
    body: bytes
    notices: list[str]
    missing: list[str]
    kept: list[str]


def _anonymized(report: Report, keep_clear: Collection[str], write: Callable[[View], tuple]) -> tuple:
    """Ce que write fait du rapport masqué. Refait tant qu'il apprend un nom : un texte écrit avant l'aurait laissé en clair."""
    case = report.case
    with table_lock(case.pseudonyms_path):  # une copie ou un rapport à la fois par dossier
        ps = report_mask.Remembering(case.pseudonyms_path, keep_clear)
        ps.learn(**tables.case_names(case))
        for s in report.sections:
            ps.note_addresses(s.rows)
        while True:
            before = ps.state()
            made = write(report_mask.masked(report, ps))
            if ps.state() == before:
                break
        ps.save()
    return made


def create(case: Case, cfg: Config, level: str, layout: str = "outil", running: Callable[[], Collection[str]] = tuple, pdf: bool = False,
           anonymized: bool = False, keep_clear: Collection[str] = ()) -> Made:
    """Lit le dossier, puis fait le fichier. Refused si une tâche y tourne, ou commence pendant la lecture, ou si le PDF est
    impossible."""
    watch = Watch(case, running)
    if pdf and report_pdf.browser() is None:
        raise Refused(report_pdf.NO_BROWSER)

    def write(view: View) -> tuple:  # lit encore les enregistrements
        return (report_pdf.html(view), []) if pdf else excel(view, layout)
    try:
        report = Report(case, cfg, level, watch.check)
        made, notices = _anonymized(report, keep_clear, write) if anonymized else write(plain(report))
    except Refused:
        raise
    except Exception:
        watch.check()  # base ou fichier pris par la tâche qui commence
        raise
    watch.check()
    if report.never:  # Have I Been Pwned a pu être interrogé avant toute collecte
        notices = [f"{NEVER_COLLECTED}" + (" : le rapport ne contient que sa première page." if not report.sections else ".")]
    elif anonymized:
        notices = [*notices, f"Peuvent rester en clair : {tables.may_stay_clear(frozenset(keep_clear))}. À relire avant l'envoi."]
    if report.trailed and level == ANALYSIS:
        notices = [*notices, TRAILS_REMINDER]
    try:
        body = report_pdf.print_pdf(made) if pdf else xlsx_bytes(made)
    except report_pdf.PdfError as exc:
        raise Refused(str(exc)) from None
    return Made(body, notices, *(([], []) if level == WHOLE else (report.missing, report.kept)))
