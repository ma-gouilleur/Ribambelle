"""Exports des tableaux, mise en forme outil.

Colonnes, dans l'ordre : celles de l'écran, un champ du Détail par colonne à la place du
Détail, les colonnes techniques, l'enregistrement Microsoft entier en JSON. Un
événement qui porte une liste occupe une ligne par élément.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Collection
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path

from . import activity_parsers, applications, countries, db, detections, details, lookups, synthesis, tables, words
from .case import Case
from .normalize import ual_record
from .raw_records import RawRecords, dump
from .sheets import Column, Sheet, csv_bytes, xlsx_bytes

LABELS = Path(__file__).parent / "web" / "static" / "commun" / "labels.json"

_ACCOUNT = ("ACCOUNT_LABELS", ["category", "ts_utc", "operation", "detail", "ip", "actor", "photo", "range", "attribution",
                               "flags", "malicious"])
_EXFIL = ("EXFIL_LABELS", ["ts_utc", "operation", "detail", "ip", "actor", "range", "attribution", "malicious"])
SCREEN: dict[str, tuple[str, list[str]]] = {
    "sessions": ("SESSION_LABELS", ["first_ts_utc", "last_ts_utc", "top_ip", "top_os", "top_device", "countries",
                                    "n_signins", "any_success", "any_interactive", "flags", "malicious"]),
    "signins": ("LABELS", ["ts_utc", "ip", "asn", "as_name", "country_code", "app", "resource", "client_app",
                           "device_name", "user_agent", "auth_detail", "success", "error_code", "ca_status",
                           "interactive", "flags"]),
    **{table: ("SYNTHESIS_LABELS", columns) for table, columns in synthesis.COLUMNS.items()},
    "extraction": ("LABELS", tables.COLUMNS["extraction"]),
    "activity": ("LABELS", ["ts_utc", "range_id", "source", "operation", "detail", "ip", "attribution", "session_id"]),
    **{table: _ACCOUNT for table in tables.ACCOUNT_TABLES},
    "account_securite": (_ACCOUNT[0], [*(c for c in _ACCOUNT[1] if c != "photo"), "n_linked"]),
    "touched": ("TOUCHED_LABELS", tables.COLUMNS["touched"]),
    "timeline": ("TL_LABELS", ["ts_utc", "level", "range_id", "attribution", "sources", "operation", "detail", "ip",
                               "country_code", "asn", "flags", "malicious"]),
    "entra_audit": ("AUDIT_LABELS", ["ts_utc", "range_id", "attribution", "activity", "category", "service", "initiated_by", "ip", "target_details",
                                     "result", "modified_properties"]),
    "entry_mails": ("ENTRY_LABELS", ["kind", "read_ts_utc", "range_id", "attribution", "ip", "folder", "message_id", "received_ts_utc", "sender",
                                     "subject", "trace_status", "note"]),
    "entry_teams": ("ENTRY_LABELS", ["ts_utc", "range_id", "attribution", "ip", "conversation", "members"]),
    "entry_failures": ("ENTRY_LABELS", ["ip", "error_code", "count", "first_ts_utc", "last_ts_utc", "country_code",
                                        "asn", "flags", "n_sessions"]),
    "entry_audit": ("ENTRY_LABELS", ["ts_utc", "range_id", "attribution", "activity", "category", "result", "initiated_by", "ip", "targets"]),
    "entry_leaks": ("ENTRY_LABELS", ["name", "title", "domain", "breach_date", "added_date", "pwn_count",
                                     "data_classes", "is_verified"]),
    **{table: _EXFIL for table in tables.EXFILTRATION_TABLES},
    "exfiltration_forwarding": ("EXFIL_LABELS", ["operation", "detail", "photo"]),
    "exfiltration_shared": ("EXFIL_LABELS", ["ts_utc", "operation", "detail", "ip", "actor", "author", "range_id", "attribution", "malicious"]),
    applications.EVENTS: ("APPLICATION_LABELS", applications.EVENT_COLUMNS[:-2]),
    applications.OTHERS: ("APPLICATION_LABELS", applications.OTHER_COLUMNS),
    "launches": ("LAUNCH_LABELS", tables.COLUMNS["launches"]),
    "calls": ("CALL_LABELS", tables.COLUMNS["calls"]),
}
# Colonnes qui affichent une liste, et les champs de ses éléments.
LIST_COLUMNS = {
    "target_details": ("Type", "Nom"), "targets": ("Type", "Nom"), "members": ("Nom", "UPN"),
    "modified_properties": ("Cible", "Nom", "Ancienne valeur", "Nouvelle valeur"),
}
DATES = {"breach_date", "added_date"}
ELEMENT, RAW = "element", "raw_json"
VERDICT_WORDS = {True: "malveillant", False: "légitime"}


@lru_cache(maxsize=1)
def labels() -> dict[str, dict[str, str]]:
    return json.loads(LABELS.read_text(encoding="utf-8"))


def _codes(table: str, column: str) -> dict | None:
    if column == "attribution":
        return words.mots()["attributions"]
    if table == "extraction" and column == "status":
        return words.mots()["resultats"]
    known = {"status": "STATUS_LABELS", "sources": "TL_SOURCES", "api_used": "API_LABELS",
             "source": "SIGNIN_SOURCES" if table == "signins" else "SOURCE_LABELS"}
    return labels()[known[column]] if column in known else None


def _header(names: str, column: str) -> str:
    """Libellé de l'écran ; à défaut celui des exports (colonne technique, ou réunie à une autre à l'écran)."""
    texts = labels()
    if column == "attribution":
        return words.mots()["attribution_titre"]
    if column.endswith(words.FRENCH):  # le nom français prend le titre de l'écran, l'original le sien
        return _header(names, column.removesuffix(words.FRENCH))
    return next(d[column] for d in (texts[names], texts["EXPORT_LABELS"], texts["LABELS"]) if column in d)


def _column(table: str, names: str, column: str) -> Column:
    kind = ("date" if column.endswith("_utc") or column in DATES
            else "country" if column in countries.COLUMNS else "text")
    header = words.ORIGINAL if words.is_operation(table, column) else words.headers(table).get(column) or _header(names, column)
    # « Verdict » en toutes lettres, comme l'écran ; « Malveillante » de Sessions reste « oui ».
    codes = VERDICT_WORDS if column == "malicious" and header == "Verdict" else _codes(table, column)
    return Column(column, header, kind, codes)


def _slug(text: str) -> str:
    plain = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "_", plain).strip("_") or "champ"


# --- Listes lues dans l'enregistrement brut : jamais redécoupées du texte affiché -----------------------

def _targets(record: dict) -> tuple[details.Fields, ...]:
    return tuple(_present(("Type", t.get("type")), ("Nom", _known(db._audit_target_name(t))))
                 for t in _resources(record))


def _changes(record: dict) -> tuple[details.Fields, ...]:
    return tuple(_present(("Cible", _known(db._audit_target_name(t))), ("Nom", p.get("displayName")),
                          ("Ancienne valeur", p.get("oldValue")), ("Nouvelle valeur", p.get("newValue")))
                 for t in _resources(record) for p in t.get("modifiedProperties") or [])


def _members(record: dict) -> tuple[details.Fields, ...]:
    return tuple(found for _, found in activity_parsers.member_rows(ual_record(record)["audit"]))


_READERS = {"target_details": _targets, "targets": _targets, "modified_properties": _changes, "members": _members}


def _resources(record: dict) -> list[dict]:
    return [t for t in record.get("targetResources") or [] if isinstance(t, dict)]


def _known(text: str | None) -> str | None:
    return None if text == tables.NA else text


def _present(*pairs) -> details.Fields:
    return tuple((label, value if isinstance(value, str) else json.dumps(value, ensure_ascii=False))
                 for label, value in pairs if value not in (None, ""))


def _parts(row: dict, column: str, record: dict | None) -> tuple[details.Part, ...]:
    """Parts d'une colonne Détail ou liste ; sans enregistrement brut, le texte affiché reste entier."""
    if column == "detail":
        parts = details.of(row.get("detail"))
        if record is not None and "targetResources" in record:
            items = _targets(record)
            parts = tuple(details.Part(p.label, items=items) if p.label == "Cible" and items else p for p in parts)
        return parts
    if record is not None and (items := _READERS[column](record)):
        return (details.Part(None, items=items),)
    text = row.get(column)
    return (details.Part(None, fields=(("Nom", text),)),) if text else ()


# --- Feuille -------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Shape:
    """Feuille du rapport du dossier, quand elle n'a pas les colonnes de l'export de son
    tableau. raw_json : elle porte l'enregistrement Microsoft de chaque événement."""
    title: str
    names: str  # dictionnaire de labels.json
    screen: tuple[str, ...]
    technical: tuple[str, ...] = ()
    raw_json: bool = False


def shape_of(table: str) -> Shape:
    """Feuille de l'export d'un tableau."""
    names, screen = SCREEN[table]
    # Une ligne de la synthèse regroupe des connexions, un lancement ou un appel n'est pas un événement : aucun enregistrement.
    return Shape(tables.SECTIONS[table], names, tuple(words.with_names(table, screen)), tuple(c for c in tables.COLUMNS[table] if c not in screen),
                 table not in synthesis.TABLES and table not in (applications.OTHERS, "launches", "calls"))


def screen_columns(table: str, shape: Shape) -> list[Column]:
    """Colonnes de l'écran, le Détail en une seule (PDF du rapport)."""
    return [_column(table, shape.names, c) for c in shape.screen]


def tool_sheet(case: Case, table: str, rows: list[dict], exact: bool = False, shape: Shape | None = None, records=None) -> Sheet:
    """exact : colonnes du Détail en valeurs de Microsoft (CSV outil) ;
    sinon le texte de l'écran (.xlsx outil). shape : colonnes d'une feuille du rapport ; records : ses enregistrements, lus comme
    par RawRecords (masqués dans un rapport anonymisé)."""
    shape = shape or shape_of(table)
    names, screen, technical = shape.names, shape.screen, shape.technical
    shown = details.exact if exact else (lambda text: text)
    raw = records or RawRecords(case)
    detail_keys: dict[str | None, dict[str | None, None]] = {}  # libellé → sous-libellés, par ordre d'apparition
    out, written = [], set()
    for row in map(words.named, rows):
        record = raw.get(row.get("raw_ref"))
        base = {c: _known(row.get(c)) if isinstance(row.get(c), str) else row.get(c)
                for c in (*screen, *technical) if c != "detail" and c not in LIST_COLUMNS}
        if exact and base.get("attribution"):
            base["attribution"] = words.attribution(base["attribution"])
        if not exact:  # .xlsx : pays d'une session avec son nombre de connexions ; le CSV garde « FR (12) »
            base |= {c: countries.display(base[c], row.get("n_signins")) for c in countries.COLUMNS if base.get(c)}
        if base.get("flags"):  # les étiquettes des fichiers de référence avec tous leurs noms ; dans le CSV, un risque de Microsoft dans sa valeur
            base["flags"] = (detections.written if exact else detections.shown)(base["flags"])
        cells: dict[tuple, list[str]] = {}
        elements: list[dict[tuple, str]] = []
        for column in (c for c in (*screen, *technical) if c == "detail" or c in LIST_COLUMNS):
            for part in _parts(row, column, record):
                def key(sub, column=column, label=part.label):
                    if column == "detail":
                        detail_keys.setdefault(label, {}).setdefault(sub)
                    return (column, label, sub)
                for sub, text in ((None, part.value),) if part.value is not None else part.fields:
                    if _known(text) is not None:
                        cells.setdefault(key(sub), []).append(shown(text))
                elements += [{key(sub): shown(text) for sub, text in item} for item in part.items]
        base |= {k: " ; ".join(v) for k, v in cells.items()}
        event = (row.get("item_key") or row.get("event_id") or row.get("id"), row.get("raw_ref"))
        if shape.raw_json and record is not None and event not in written:
            written.add(event)
            raw_json = dump(record)
        else:
            raw_json = None
        if not elements:
            out.append({**base, RAW: raw_json})
        for n, element in enumerate(elements, start=1):
            out.append({**base, **element, ELEMENT: f"{n} / {len(elements)}", RAW: raw_json if n == 1 else None})
    columns, out = _columns(table, shape, detail_keys, out)
    if not exact:  # pays déjà écrits en noms
        columns = [replace(c, kind="text") if c.kind == "country" else c for c in columns]
    return Sheet(shape.title, columns, out)


def _columns(table: str, shape: Shape, detail_keys, rows) -> tuple[list[Column], list[dict]]:
    """Colonnes de la feuille, et les lignes ramenées à leurs identifiants."""
    names, screen, technical = shape.names, shape.screen, shape.technical
    lists = [c for c in (*screen, *technical) if c == "detail" or c in LIST_COLUMNS]
    taken = {_column(table, names, c).header for c in (*screen, *technical, ELEMENT, RAW) if c not in lists or c != "detail"}
    ids: set[str] = set()
    renamed: dict[tuple, str] = {}

    def unique(text: str, used: set[str], pattern: str) -> str:
        name, n = text, 2
        while name in used:
            name, n = text + pattern.format(n), n + 1
        used.add(name)
        return name

    def expand(column: str) -> list[Column]:
        if column == "detail":
            out = []
            for label, subs in detail_keys.items():
                for sub in subs:
                    header = " — ".join(t for t in (label or "Détail", sub) if t)
                    if label is not None and (header in taken or header == "Détail"):
                        header += " (détail)"
                    ident = ".".join(["detail", *(_slug(t) for t in (label, sub) if t)])
                    renamed[column, label, sub] = unique(ident, ids, "_{}")
                    out.append(Column(renamed[column, label, sub], unique(header, taken, " ({})"),
                                      "date" if sub == "Créé le" else "text"))
            return out
        if column in LIST_COLUMNS:
            for sub in LIST_COLUMNS[column]:
                renamed[column, None, sub] = f"{column}.{_slug(sub)}"
            return [Column(renamed[column, None, sub], f"{_header(names, column)} — {sub}") for sub in LIST_COLUMNS[column]]
        return [_column(table, names, column)]

    columns = [col for c in screen for col in expand(c)]
    if lists:
        columns.append(Column(ELEMENT, _header(names, ELEMENT)))
    columns += [col for c in technical for col in expand(c)]
    if shape.raw_json:
        columns.append(Column(RAW, _header(names, RAW), "json"))
    return columns, [{renamed.get(k, k): v for k, v in r.items()} for r in rows]


def cases_sheet(cases: list[Case], collecting: Collection[str] = (), unopenable: Collection[str] = ()) -> Sheet:
    """Liste des dossiers de l'accueil : heures exactes de la période, cellule vide tant qu'aucune collecte ne les a
    fixées, ou si elle s'est arrêtée avant toute lecture finie des connexions. collecting : dossiers dont la collecte tourne dans ce serveur ;
    unopenable : répertoires dont case.json est illisible, une ligne avec leur seul nom."""
    columns = ["case_id", "tenant", "upn", "from_utc", "to_utc", "created_utc"]
    rows = []
    for case in cases:
        stopped = case.period_unfinished() and case.info.case_id not in collecting
        period = {} if stopped else case.collected_period() or {}
        row = {c: getattr(case.info, c) for c in columns}
        rows.append({**row, **{c: row[c] or period.get(c) for c in ("from_utc", "to_utc")}})
    rows += [{**dict.fromkeys(columns), "case_id": name} for name in unopenable]
    rows.sort(key=lambda r: r["case_id"])
    return Sheet("Dossiers", [Column(c, _header("LABELS", c), "date" if c.endswith("_utc") else "text") for c in columns], rows)


def unreadable_notices(found: list[dict], refs: list[list[str]]) -> list[str]:
    """Annonces d'un export qui a rencontré des pages illisibles :
    nombre de lignes exportées dont un enregistrement ne se lit pas, et les fichiers ; un fichier qu'aucune
    ligne ne désigne portait des éléments que le tableau n'a plus : annoncé sans nombre."""
    if not found:
        return []
    lost = {f["file"]: f["reason"] for f in found}
    named = {(ref or "").partition("#")[0] for row in refs for ref in row} & set(lost)
    counted = sum(1 for row in refs if any((ref or "").partition("#")[0] in lost for ref in row))
    out = []
    if counted:
        files = ", ".join(f"{f} ({lost[f]})" for f in sorted(named))
        out.append(f"{counted} {'ligne exportée' if counted == 1 else 'lignes exportées'} dont l'enregistrement "
                   f"ne se lit pas : {files}.")
    out += [f"Des éléments manquent : {f} ne se lit pas ({lost[f]})." for f in sorted(set(lost) - named)]
    return out


def tool_csv(case: Case, table: str, rows: list[dict], delimiter: str) -> bytes:
    return csv_bytes(tool_sheet(case, table, rows, exact=True), delimiter)


def tool_xlsx(case: Case, table: str, rows: list[dict]) -> bytes:
    return xlsx_bytes([tool_sheet(case, table, rows), *sources_sheet(lookups.citations(case, rows))])


def sources_sheet(cited: list[str]) -> list[Sheet]:
    """Feuille « Sources » d'un classeur qui donne un opérateur ou une étiquette de réseau."""
    return [Sheet("Sources", [Column("text", "Source")], [{"text": text} for text in cited])] if cited else []
