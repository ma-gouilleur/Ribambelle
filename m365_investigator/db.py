"""case.duckdb : tables normalisées, reconstruites à partir de raw/.

build_db relit les pages brutes du dernier run de chaque source (indiqué dans
collection.json) et tous les runs de l'activité, normalise, recalcule les
détections et recrée la vue sessions. Seules les tables session_verdicts,
account_verdicts (les verdicts donnés par l'analyste), session_exclusions (ses exclusions de
2 Sessions) et entry_window (la fenêtre du point d'entrée qu'il a posée) sont conservées d'une
reconstruction à l'autre : elles ne viennent pas de raw/, et ont leur copie de secours dans backup/verdicts.json. Une page perdue sans laquelle l'analyste a accepté de continuer garde les lignes
qu'elle avait dans la base. Aucun appel réseau : la géolocalisation en
ligne est relue dans le cache enrichment/geo/.
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Collection, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

import duckdb

from . import detections, geo_online, ipinfo, lookups, networks, references
from . import sources as sources_mod
from .case import (BLOCKED, DB_FILE, INVALID, VERDICTS_FILE, Case, ToolFileError, _READABLE,
                   _write_json_atomic, collection_runs, file_lock, load_tool_json, patiently)
from .app_events import authors
from .collect import DATA_STATUSES
from .config import Config
from .normalize import (
    SIGNIN_COLUMNS,
    graph_signin_row,
    iter_page_records,
    ual_record,
    ual_session_id,
    ual_session_ids,
    ual_signin_row,
)
from .raw_records import UnreadableRawFile, page_records
from .timeutil import iso_or_none, run_order, to_iso, utcnow

# Champs de signins tirés de la géolocalisation pour les connexions sans pays Entra.
GEO_FIELDS = ("country_code", "asn")

SIGNINS_DDL = """
CREATE TABLE signins (
  event_id VARCHAR, ts_utc VARCHAR, upn VARCHAR, ip VARCHAR, country_code VARCHAR,
  asn VARCHAR, as_name VARCHAR, os VARCHAR, browser VARCHAR, user_agent VARCHAR,
  app VARCHAR, client_app VARCHAR, interactive BOOLEAN, success BOOLEAN,
  error_code VARCHAR, auth_detail VARCHAR, ca_status VARCHAR, session_id VARCHAR,
  session_key VARCHAR, source VARCHAR, raw_ref VARCHAR, country_tie VARCHAR, asn_tie VARCHAR, resource VARCHAR,
  device_name VARCHAR, device_id VARCHAR, auth_protocol VARCHAR, transfer_method VARCHAR, risk_types VARCHAR[],
  mfa_declined INTEGER, mfa_no_answer INTEGER, mfa_passed INTEGER, token_id VARCHAR,
  app_id VARCHAR, app_owner VARCHAR, user_id VARCHAR, correlation_id VARCHAR
)
"""

# Version de ce que la base garde. Une base plus ancienne est refaite à l'ouverture du dossier (integrity.upgrade) :
# augmenter ce numéro suffit pour que les dossiers déjà collectés reçoivent une colonne ou une table nouvelle.
VERSION = 9
VERSION_DDL = "CREATE TABLE base_version (version INTEGER)"
# Pages que la base a reçues, écrites avec les données. Une base sans cette table garde la
# règle de dates (integrity._late_tasks) jusqu'à sa prochaine mise à jour : VERSION ne change pas pour elle.
PAGES_DDL = "CREATE TABLE base_pages (path VARCHAR)"
# Fichiers de référence qui n'ont pas pu être lus alors que des valeurs nouvelles en dépendaient : lisibles, l'ouverture du dossier refait la
# base.
UNREAD_DDL = "CREATE TABLE base_unread (file VARCHAR)"

# Valeur la plus fréquente par session ; à égalité, celle apparue la première
# (min(ts_utc)), puis l'ordre alphabétique pour rester déterministe.
_TOP = """
  {name} AS (
    SELECT session_key, v AS {name} FROM (
      SELECT session_key, {col} AS v,
             row_number() OVER (PARTITION BY session_key
                                ORDER BY count(*) DESC, min(ts_utc) ASC, {col} ASC) AS rn
      FROM signins WHERE {col} IS NOT NULL
      GROUP BY session_key, {col}
    ) WHERE rn = 1
  )"""

# Une égalité du vote est stockée « DE / FR » (_tie_text) et affichée « DE ou FR » (tie_display),
# sans le mot « égalité » : le « / » ne sépare plus à l'écran que le pays et l'ASN.
TIE_STORED_SEP = " / "
TIE_SHOWN_SEP = " ou "


_SESSIONS = f"""
WITH
  base AS (
    SELECT session_key, min(upn) AS upn,
           min(ts_utc) AS first_ts_utc, max(ts_utc) AS last_ts_utc, count(*) AS n_signins,
           bool_or(success) AS any_success, bool_or(interactive) AS any_interactive,
           starts_with(session_key, 'nosession:') AS is_pseudo
    FROM signins GROUP BY session_key
  ),
  {_TOP.format(name='top_ip', col='ip').strip()},
  {_TOP.format(name='top_os', col='os').strip()},
  {_TOP.format(name='top_device', col='device_name').strip()},
  -- Tous les pays des connexions, « FR (12), DE ou NL (1) » : une connexion à égalité
  -- de géolocalisation forme une entrée à part, notée comme tie_display ; sans pays ni égalité,
  -- elle n'est pas comptée. Ordre de _TOP : nombre, première apparition, ordre alphabétique.
  country_counts AS (
    SELECT session_key,
           coalesce(country_code, replace(country_tie, '{TIE_STORED_SEP}', '{TIE_SHOWN_SEP}')) AS label,
           count(*) AS n, min(ts_utc) AS first_ts
    FROM signins WHERE country_code IS NOT NULL OR country_tie IS NOT NULL
    GROUP BY session_key, label
  ),
  countries AS (
    SELECT session_key,
           string_agg(label || ' (' || n || ')', ', ' ORDER BY n DESC, first_ts ASC, label ASC) AS countries
    FROM country_counts GROUP BY session_key
  ),
  fl AS (
    SELECT session_key, list(rule_id || coalesce(':' || detail, '') ORDER BY rule_id, detail) AS flags FROM session_flags GROUP BY session_key
  )
SELECT b.session_key, b.upn, b.first_ts_utc, b.last_ts_utc, b.n_signins,
       i.top_ip, o.top_os, d.top_device, c.countries,
       b.any_success, b.any_interactive, b.is_pseudo,
       coalesce(fl.flags, []::VARCHAR[]) AS flags,
       v.malicious
FROM base b
LEFT JOIN top_ip i USING (session_key)
LEFT JOIN top_os o USING (session_key)
LEFT JOIN top_device d USING (session_key)
LEFT JOIN countries c USING (session_key)
LEFT JOIN fl USING (session_key)
LEFT JOIN session_verdicts v USING (session_key)
"""
SESSIONS_VIEW = f"CREATE OR REPLACE VIEW sessions AS {_SESSIONS}"


# Verdicts de la vue Compte, par clé d'élément stable d'une collecte à l'autre.
ACCOUNT_VERDICTS_DDL = ("CREATE TABLE IF NOT EXISTS account_verdicts "
                        "(item_key VARCHAR PRIMARY KEY, malicious BOOLEAN, updated_utc VARCHAR)")


SESSION_VERDICTS_DDL = ("CREATE TABLE IF NOT EXISTS session_verdicts "
                        "(session_key VARCHAR PRIMARY KEY, malicious BOOLEAN, updated_utc VARCHAR)")

# Exclusions de 2 Sessions : champ de synthesis.FIELDS, valeur (« » : non disponible), date.
EXCLUSIONS_DDL = ("CREATE TABLE IF NOT EXISTS session_exclusions "
                  "(field VARCHAR, value VARCHAR, created_utc VARCHAR, PRIMARY KEY (field, value))")

# Fenêtre du point d'entrée posée à la main, une ligne au plus ; la table n'existe que dans un dossier où il y en a eu une
#.
WINDOW_DDL = "CREATE TABLE IF NOT EXISTS entry_window (from_utc VARCHAR, to_utc VARCHAR, set_utc VARCHAR)"


_WRITING: dict[str, threading.RLock] = {}
_WRITING_GUARD = threading.Lock()


def writing(case: Case) -> threading.RLock:
    """Verrou de ce programme pour toute une écriture de la base : une reconstruction et un verdict ne se croisent pas, et la copie
    de secours est celle de la base qu'elle suit. Un autre programme attend, lui,
    que le fichier soit libre (_open)."""
    with _WRITING_GUARD:
        return _WRITING.setdefault(os.path.normcase(os.path.abspath(case.db_path)), threading.RLock())


class _Taken(Exception):
    """Base ouverte par un autre programme."""


def _open(path: Path, read_only: bool = False) -> duckdb.DuckDBPyConnection:
    """Ouvre une base ; ToolFileError si un autre programme la tient. Le verrou est celui de held : DuckDB n'ouvre pas un
    fichier déjà ouvert autrement, même un instant et par ce serveur."""
    def attempt() -> duckdb.DuckDBPyConnection:
        try:
            with file_lock(path):
                return duckdb.connect(str(path), read_only=read_only)
        except duckdb.IOException as exc:
            if "Cannot open file" in str(exc):
                raise _Taken() from None
            raise

    try:
        return patiently(attempt, _Taken)
    except _Taken:
        raise ToolFileError(DB_FILE, BLOCKED, path.parent) from None


def connect(case: Case, read_only: bool = False) -> duckdb.DuckDBPyConnection:
    return _open(case.db_path, read_only)


def _close(con: duckdb.DuckDBPyConnection, path: Path) -> None:
    """Ferme une connexion sous le verrou de _open. La dernière fermée écrit la base et ne rend le fichier qu'ensuite :
    rouvert entre-temps par un autre fil, il passerait pour tenu par un autre programme."""
    with file_lock(path):
        con.close()


_KEPT: ContextVar[dict[str, tuple[duckdb.DuckDBPyConnection, Path] | None] | None] = ContextVar("kept_open", default=None)
# Réponses déjà lues pendant la même lecture : une page pose plusieurs fois les mêmes questions.
_ASKED: ContextVar[dict[tuple, tuple[list[dict], list[str]]] | None] = ContextVar("asked", default=None)


@contextmanager
def kept_open():
    """Le temps d'une lecture du navigateur, une base déjà lue reste ouverte : une page la lit vingt fois, et l'ouvrir est presque
    tout ce qu'elle coûte (une page se montre en 5 secondes au plus). Jamais pendant la tâche
    d'un autre programme, qui doit trouver un instant pour écrire la base."""
    kept: dict = {}
    token, asked = _KEPT.set(kept), _ASKED.set({})
    try:
        yield
    finally:
        _KEPT.reset(token)
        _ASKED.reset(asked)
        for found in kept.values():
            if found:
                _close(*found)


def keeping() -> bool:
    """La lecture en cours est déjà dans kept_open."""
    return _KEPT.get() is not None


def held(case: Case) -> bool:
    """Un autre programme tient-il la base ? Une simple ouverture suffit à dire que non, 500 fois plus vite que DuckDB ;
    refusée, c'est peut-être ce serveur qui a la base ouverte : DuckDB, lui, la partage."""
    try:
        with file_lock(case.db_path), open(case.db_path, "rb"):
            return False
    except PermissionError:
        pass
    except OSError:
        return False
    try:
        _close(connect(case), case.db_path)
    except ToolFileError:
        return True
    except _DAMAGED:  # dit par problem, à la lecture
        pass
    return False


def free(case: Case) -> bool:
    """La base s'ouvre-t-elle à l'instant ? Sans attendre, à la différence de held : une page empêchée le redemande."""
    try:
        with file_lock(case.db_path), open(case.db_path, "rb"):
            return True
    except FileNotFoundError:
        return True
    except OSError:
        return False


# --- Base illisible ------------------------------------------------------------------

# Erreurs d'un fichier abîmé, pas d'une requête ni d'une table absente ; tenu par un autre programme : ToolFileError (_open).
_DAMAGED = (duckdb.IOException, duckdb.SerializationException, duckdb.FatalException, duckdb.InternalException)
_BROKEN: dict[str, tuple[int, int]] = {}  # base trouvée abîmée en la lisant, alors qu'elle s'ouvre : chemin → date, taille


def _stamp(case: Case) -> tuple[int, int]:
    st = case.db_path.stat()
    return st.st_mtime_ns, st.st_size


def problem(case: Case) -> str | None:
    """Motif quand la base présente ne se lit pas, sinon None."""
    if _BROKEN.get(str(case.db_path)) == _stamp(case):
        return INVALID
    try:
        con = connect(case)
        try:
            con.execute("SELECT count(*) FROM information_schema.tables").fetchall()
        finally:
            _close(con, case.db_path)
    except ToolFileError as exc:
        return exc.reason
    except _DAMAGED:
        return INVALID
    return None


# --- Pages perdues, avec l'accord de l'analyste ----------------------------------------------------------------------

# Table de la base qui porte les lignes d'une source de raw/.
SOURCE_TABLES = {"signins": "signins", "ual": "ual_records", "activity_ual": "activity_ual", "entra_audit": "entra_audit",
                 "application_ual": "application_ual"}


def readable_pages(case: Case, rels: list[str], lost: list[str]) -> Iterator[tuple[str, int, dict]]:
    """(chemin, index, enregistrement) de chaque page, dans l'ordre. Une page illisible va dans lost si l'analyste a
    accepté de continuer sans elle ; sinon UnreadableRawFile."""
    from . import integrity  # integrity importe ce module

    known = None
    for rel in rels:
        try:
            records = page_records(case, rel)
        except UnreadableRawFile:
            known = integrity.accepted(case) if known is None else known
            if rel not in known:
                raise
            lost.append(rel)
            continue
        for i, rec in records:
            yield rel, i, rec


def kept_rows(case: Case, table: str, rels: Collection[str]) -> list[dict]:
    """Lignes de la base actuelle venues de ces pages ; aucune si la base est absente ou abîmée. Occupée : ToolFileError,
    sinon la mise à jour effacerait ces lignes, que rien d'autre ne garde."""
    if not rels or not case.db_path.exists():
        return []
    if reason := case.tool_problem(DB_FILE):
        if reason == BLOCKED:
            raise ToolFileError(DB_FILE, BLOCKED, case.root)
        return []
    try:
        return query(case, f"SELECT * FROM {table} WHERE split_part(raw_ref, '#', 1) IN "
                           f"({', '.join('?' for _ in rels)}) ORDER BY raw_ref", list(rels))
    except duckdb.CatalogException:  # base antérieure à cette table
        return []


def count_rows(case: Case, rel: str) -> int:
    """Lignes de la base qui viennent d'une page."""
    table = SOURCE_TABLES.get(rel.split("/")[1])
    return len(kept_rows(case, table, [rel])) if table else 0


def needed_pages(case: Case) -> set[str]:
    """Pages que build_db relit : toutes les parties lues des sources datées, toutes les extractions d'activité et toutes les
    recherches d'une application."""
    rels = {rel for origin, run, _ in _signins_plan(case)
            for rel in _raw_files(case, "signins" if origin == "graph" else "ual", run)}
    return (rels | {rel for run in _ual_runs(case) for rel in _raw_files(case, "ual", run)} | set(_all_raw_files(case, "activity_ual"))
            | set(_all_raw_files(case, "application_ual")) | set(audit_pages(case)))


def _newest_first(runs) -> list[str]:
    return sorted({run for run in runs if run}, key=run_order, reverse=True)


def _ual_runs(case: Case) -> list[str | None]:
    """Lancements dont l'audit unifié des connexions se lit, du plus récent au plus ancien."""
    entry = case.shown_sources().get("ual") or {}
    return _newest_first(p["run"] for p in entry["parts"]) if "parts" in entry else [entry.get("run")]


def audit_runs(case: Case) -> list[str | None]:
    """Lancements dont l'audit Entra se lit, du plus récent au plus ancien : ceux du rapport, et ceux, plus récents, dont la lecture est
    finie et que le rapport, tenu à cet instant, n'a pas pu dire. Un lancement d'une version
    précédente de l'outil ne compte pas parmi ces derniers : elle ne marquait pas les pages d'une lecture coupée."""
    entry = case.shown_sources().get("entra_audit") or {}
    shown = _newest_first(p["run"] for p in entry["parts"]) if "parts" in entry else [entry.get("run")]
    report = case.read_collection() or {}
    tried = next((e.get("run") for e in report.get("sources") or [] if e["source_id"] == "entra_audit"), None)
    if tried is None:
        return shown
    marked = {r["run"] for r in collection_runs(report) if "format" in r}
    later = [run for run in {p.split("/")[2] for p in case.pages("entra_audit")} & marked if run_order(run) > run_order(tried)]
    return _newest_first(later) + shown


def audit_pages(case: Case) -> list[str]:
    """Pages de l'audit Entra à lire, le lancement le plus récent d'abord : un événement relu prend sa dernière version."""
    return [rel for run in audit_runs(case) for rel in _raw_files(case, "entra_audit", run)]


_RECEIVED: dict[str, tuple[tuple[int, int], frozenset[str] | None]] = {}  # base → (date, taille), pages qu'elle a reçues


def received_pages(case: Case) -> frozenset[str] | None:
    """Pages que la base a reçues ; None si elle est absente, ne se lit pas maintenant, ou a été écrite avant cette liste."""
    try:
        key, stamp = str(case.db_path), _stamp(case)
        if (known := _RECEIVED.get(key)) and known[0] == stamp:
            return known[1]
        found = frozenset(r["path"] for r in query(case, "SELECT path FROM base_pages"))
        if not found and case.tool_problem(DB_FILE):  # abîmée : query rend une liste vide
            return None
    except duckdb.CatalogException:
        found = None
    except (OSError, ToolFileError):
        return None
    _RECEIVED[key] = (stamp, found)
    return found


# --- Copie de secours des verdicts et des exclusions --------------------------------------------------------------------------------------

def _verdict_rows(case: Case, table: str, key: str) -> dict[str, dict]:
    try:
        rows = query(case, f"SELECT * FROM {table} ORDER BY {key}")
    except duckdb.CatalogException:  # aucun verdict encore donné, ou base antérieure à cette table
        return {}
    return {r[key]: {"malicious": r["malicious"], "updated_utc": r["updated_utc"]} for r in rows}


def backup_verdicts(case: Case) -> bool:
    """Copie des verdicts, refaite si elle diffère de la base ; faux si elle n'a pas pu l'être : elle le sera à
    l'ouverture suivante (integrity.ensure_backups)."""
    with writing(case):
        try:
            data = {"format": 1, "sessions": _verdict_rows(case, "session_verdicts", "session_key"),
                    "items": _verdict_rows(case, "account_verdicts", "item_key"), "exclusions": exclusions(case)}
            if posed := posed_window(case):  # sans fenêtre, la copie reste celle d'avant : aucune n'est récrite pour elle
                data["entry_window"] = posed
            if case.tool_problem(DB_FILE):  # abîmée ou occupée pendant la lecture : la copie reste telle quelle
                return False
            if read_verdicts_backup(case) != data:
                _write_json_atomic(case.backup_dir / VERDICTS_FILE, data)
        except (OSError, ToolFileError):
            return False
        return True


def read_verdicts_backup(case: Case) -> dict | None:
    """{"sessions", "items", "exclusions", "entry_window"}, ou None si la copie manque ou ne se lit pas ; une copie d'avant les
    exclusions n'a pas leur clé, et entry_window n'y est que si une fenêtre est posée."""
    try:
        data = load_tool_json(case.backup_dir / VERDICTS_FILE, VERDICTS_FILE)
    except ToolFileError:
        return None
    return data if data and isinstance(data.get("sessions"), dict) and isinstance(data.get("items"), dict) else None


def _restore_verdicts(con: duckdb.DuckDBPyConnection, kept: dict | None) -> None:
    for table, key in (("session_verdicts", "sessions"), ("account_verdicts", "items")):
        for name, v in (kept or {}).get(key, {}).items():
            con.execute(f"INSERT INTO {table} VALUES (?, ?, ?)", [name, v.get("malicious"), v.get("updated_utc")])
    for e in (kept or {}).get("exclusions") or []:
        con.execute("INSERT INTO session_exclusions VALUES (?, ?, ?)", [e["field"], e["value"], e["created_utc"]])
    if posed := (kept or {}).get("entry_window"):
        con.execute(WINDOW_DDL)
        con.execute("INSERT INTO entry_window VALUES (?, ?, ?)", [posed["from_utc"], posed["to_utc"], posed["set_utc"]])


def _raw_files(case: Case, source_id: str, run: str | None) -> list[str]:
    """Pages brutes d'une source pour un run donné (ou le dernier), dans l'ordre ; jamais celles d'une lecture coupée."""
    files = case.pages(source_id)
    if not files:
        return []
    if run is None:
        run = max(p.split("/")[2] for p in files)
    return sorted(p for p in files if p.split("/")[2] == run)


def _iter_records(case: Case, source_id: str, run: str | None, lost: list[str]):
    """Enregistrements du run ; une page illisible lève raw_records.UnreadableRawFile, ou va dans lost."""
    for rel, i, rec in readable_pages(case, _raw_files(case, source_id, run), lost):
        yield rec, f"{rel}#{i}"


def _all_raw_files(case: Case, source_id: str) -> list[str]:
    """Pages brutes d'une source, tous runs confondus, dans l'ordre."""
    return case.pages(source_id)


def _signins_plan(case: Case) -> list[tuple[str, str | None, str | None]]:
    """D'où viennent les connexions : [(origine 'graph' | 'ual', run, borne de fin UAL ou None)].

    Deux origines dans le cas (b) : Graph sur la rétention des sign-ins, UAL
    restreinte aux connexions avant elle (entrée ual avec « operations »).
    """
    entries = case.shown_sources()  # dernière lecture finie
    s = entries.get("signins")
    ual = entries.get("ual") or {}
    if s and "parts" in s:
        return _plan_of(s["parts"], ual.get("parts") or [])
    if s and s.get("api_used") == "primary":
        plan = [("graph", s.get("run"), None)]
        if ual.get("operations") and ual.get("status") in DATA_STATUSES:
            plan.append(("ual", ual.get("run"), ual.get("to_utc")))
        return plan
    if s and s.get("api_used") == "fallback":
        return [("ual", ual.get("run"), None)]
    if s:
        return []  # source en échec : aucune connexion, pas de repli implicite
    # Sans rapport d'extraction : ce que raw/ contient.
    if _raw_files(case, "signins", None):
        return [("graph", None, None)]
    if _raw_files(case, "ual", None):
        return [("ual", None, None)]
    return []


def _primary(found: list[dict]) -> list[dict]:
    return [p for p in found if p["api_used"] == "primary"]


def _completes(p: dict, signins: list[dict]) -> bool:
    """Recherche de l'audit unifié qui complète une lecture d'Entra, dont elle a la partie la plus ancienne."""
    return any((g["asked_from_utc"] or "") <= (p["asked_from_utc"] or "") and p["to_utc"] <= g["to_utc"] for g in _primary(signins))


def _plan_of(signins: list[dict], ual: list[dict]) -> list[tuple[str, str, str | None]]:
    """_signins_plan de ces parties, chaque origine du lancement le plus récent au plus ancien : une connexion relue prend sa dernière
    version."""
    plan: list[tuple[str, str, str | None]] = [("graph", run, None) for run in _newest_first(p["run"] for p in _primary(signins))]
    for run in _newest_first(p["run"] for p in ual):
        plan.append(("ual", run, max((p["to_utc"] for p in ual if p["run"] == run and _completes(p, signins)), default=None)))
    return plan


def _graph_spans(signins: list[dict], plan: list[tuple], times: list[tuple[str, str]]) -> list[tuple[str, str | None]]:
    """Périodes où Entra a donné ses connexions, d'après times, le lancement et l'heure de chacune : l'audit unifié ne les double pas.
    Une période commence à la plus ancienne connexion reçue par sa lecture, pas à la date demandée : avant elle, Entra n'a rien, et rien n'est à écarter
    (licences inconnues : Graph peut aussi remonter plus loin). Les identifiants diffèrent d'une source à l'autre : un doublon ne se
    voit que par sa date."""
    if not times:
        return []
    if len({run for _, run, _ in plan}) < 2:  # une seule lecture : tout ce qui suit est à elle
        return [(min(t for _, t in times), None)]
    out = []
    for p in _primary(signins):
        if inside := [t for run, t in times if run == p["run"] and (p["asked_from_utc"] or "") <= t <= p["to_utc"]]:
            out.append((min(inside), p["to_utc"]))
    return out


def _doubled(ts: str, before: str | None, spans: list[tuple[str, str | None]]) -> bool:
    """Connexion de l'audit unifié qu'Entra a déjà donnée, ou qui suit la période que sa recherche complétait."""
    return bool(before and ts >= before) or any(a <= ts and (b is None or ts <= b) for a, b in spans)


def _run_of(ref: str) -> str:
    """Lancement d'une page de raw/, ou d'un de ses enregistrements."""
    return ref.split("/")[2]


def _tolerant(case: Case, source_id: str, runs: Collection[str], lost: list[str]) -> Iterator[tuple[str, dict]]:
    """(lancement, enregistrement) ; une page illisible va dans lost."""
    for rel in (rel for run in runs for rel in _raw_files(case, source_id, run)):
        try:
            yield from ((_run_of(rel), rec) for _, rec in page_records(case, rel))
        except UnreadableRawFile:
            lost.append(rel)


def distinct(case: Case, source_id: str, found: list[dict], ual: list[dict] | None = None) -> int:
    """Nombre d'éléments distincts de toutes les parties d'une source : leur recouvrement empêche de les additionner
   . Pour les connexions, celles d'Entra et celles des lectures qui viennent toutes de l'audit unifié
    (ual) ; la recherche qui complète Entra a sa propre ligne. Une page perdue compte par les lignes que la base en garde."""
    lost: list[str] = []
    if source_id == "signins":
        plan = _plan_of(found, ual or [])
        graph = [(run, rec.get("id"), iso_or_none(rec.get("createdDateTime")))
                 for run, rec in _tolerant(case, "signins", [run for origin, run, _ in plan if origin == "graph"], lost)]
        spans = _graph_spans(found, plan, [(run, t) for run, _, t in graph if t])
        ids, ops = {i for _, i, _ in graph}, set(sources_mod.source("signins")["fallback"]["operations"])
        alone = [p for p in ual or [] if not _completes(p, found)]
        for run in {p["run"] for p in alone}:
            within = [(p["asked_from_utc"] or "", p["to_utc"]) for p in alone if p["run"] == run]
            for u in (ual_record(rec) for _, rec in _tolerant(case, "ual", [run], lost)):
                ts = u["ts_utc"]
                if u["operation"] in ops and ts and not _doubled(ts, None, spans) and any(a <= ts <= b for a, b in within):
                    ids.add(u["id"])
    elif source_id == "entra_audit":
        ids = {rec.get("id") for _, rec in _tolerant(case, source_id, {p["run"] for p in found}, lost)}
    else:
        ids = {ual_record(rec)["id"] for _, rec in _tolerant(case, source_id, {p["run"] for p in found}, lost)}
    if table := SOURCE_TABLES.get(source_id):
        try:
            ids |= {r["event_id"] if table == "signins" else r["id"] for r in kept_rows(case, table, lost)}
        except ToolFileError:  # base tenue : ces lignes seront comptées à la lecture suivante
            pass
    return len(ids)


def _audit_value(value) -> str:
    """Valeur d'une propriété modifiée, telle que Graph la donne (souvent une chaîne JSON), jamais coupée."""
    if value is None or value == "":
        return "non disponible"
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


def _audit_target_name(t: dict):
    """Nom d'une cible : UPN, sinon displayName, sinon id, sinon « non disponible ».

    Une valeur vide, faite seulement d'espaces ou qui n'est pas une chaîne compte comme
    absente (règle de audit_actor) ; une valeur entourée d'espaces autour d'un vrai nom
    est rendue telle quelle.
    """
    named = next((v for v in (t.get("userPrincipalName"), t.get("displayName"), t.get("id")) if isinstance(v, str) and v.strip()), "non disponible")
    # Microsoft met l'identifiant d'un compte supprimé, sans tirets, devant son adresse.
    own = str(t.get("id") or "").replace("-", "").lower()
    return named[len(own):] if own and "@" in named and named.lower().startswith(own) else named


def _audit_target_lines(resources: list[dict]) -> list[str]:
    """Seule règle des cibles d'un événement d'audit Entra : toutes, dans leur ordre, « type : nom ».

    Nom : _audit_target_name ; type absent : « non disponible ».
    """
    return [f"{t.get('type') or 'non disponible'} : {_audit_target_name(t)}" for t in resources]


def _audit_targets(resources: list[dict]) -> str | None:
    """Colonne target_details : une cible par ligne."""
    return "\n".join(_audit_target_lines(resources)) or None


def audit_targets_inline(resources: list[dict]) -> str | None:
    """Colonne targets et historique du Compte : les mêmes cibles, jointes par « ; »."""
    return "; ".join(_audit_target_lines(resources)) or None


def audit_actor(initiated_by: dict | None) -> str:
    """Acteur d'un événement d'audit Entra : premier champ non vide de l'initiateur, valeur seule."""
    init = initiated_by or {}
    user, app = init.get("user") or {}, init.get("app") or {}
    for value in (user.get("userPrincipalName"), user.get("displayName"), user.get("id"),
                  app.get("displayName"), app.get("servicePrincipalName"), app.get("appId"),
                  app.get("servicePrincipalId")):
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "non disponible"


def audit_ip(initiated_by: dict | None) -> str | None:
    """IP de la personne qui a agi, sous la forme canonique des autres IP ; une application n'en a pas."""
    user = (initiated_by or {}).get("user") or {}
    ip = user.get("ipAddress")
    return (ipinfo.normalize_ip(ip) or ip.strip() or None) if isinstance(ip, str) else None


def _audit_changes(resources: list[dict]) -> str | None:
    """Propriétés modifiées de toutes les cibles, une par ligne : « nom : ancienne → nouvelle ».

    Avec plus d'une cible, chaque propriété est précédée du nom de la sienne (_audit_target_name,
    la règle de _audit_target_lines).
    """
    def prefix(t: dict) -> str:
        if len(resources) < 2:
            return ""
        return f"{_audit_target_name(t)} — "
    lines = [f"{prefix(t)}{p.get('displayName') or 'non disponible'} : {_audit_value(p.get('oldValue'))} → "
             f"{_audit_value(p.get('newValue'))}"
             for t in resources for p in t.get("modifiedProperties") or []]
    return "\n".join(lines) or None


def _tie_text(values: dict) -> dict:
    """Égalités du vote en texte (« DE / FR ») pour la table signins."""
    return {k: TIE_STORED_SEP.join(v) if k in ("country_tie", "asn_tie") and v else v for k, v in values.items()}


def tie_display(tie: str | None) -> str | None:
    """« DE ou FR » à partir du texte stocké « DE / FR » ; seule règle d'affichage d'une égalité en Python."""
    return tie.replace(TIE_STORED_SEP, TIE_SHOWN_SEP) if tie else None


ACTIVITY_COLUMNS = ("id", "ts_utc", "operation", "record_type", "upn", "client_ip", "session_id", "audit_data", "raw_ref")
APPLICATION_COLUMNS = (*ACTIVITY_COLUMNS, "app")
UAL_COLUMNS = ("id", "ts_utc", "operation", "record_type", "upn", "client_ip", "audit_data", "raw_ref")
AUDIT_COLUMNS = ("id", "ts_utc", "activity", "category", "result", "initiated_by", "targets", "raw_ref", "service",
                 "result_reason", "target_details", "modified_properties", "ip")


def _kept(case: Case, table: str, lost: list[str], columns: tuple[str, ...], seen: set[str]) -> list[tuple]:
    """Lignes que la base garde des pages perdues, sans celles qu'une autre page a déjà données."""
    out = []
    for row in kept_rows(case, table, lost):
        key = row["id"] or row["raw_ref"]
        if key not in seen:
            seen.add(key)
            out.append(tuple(row.get(c) for c in columns))
    return out


def _application_rows(case: Case, lost: list[str]) -> list[tuple]:
    """Événements que les recherches d'applications ont gardés, une fois chacun, avec l'application cherchée qui les a faits."""
    searched = {a.lower() for a in (case.read_applications() or {}).get("covered_apps") or {}}
    out, seen, gone = [], set(), []
    for rel, i, rec in readable_pages(case, _all_raw_files(case, "application_ual"), gone):
        u = ual_record(rec)
        key = u["id"] or f"{rel}#{i}"
        if key in seen:
            continue
        seen.add(key)
        by = authors(u["audit"])
        out.append((u["id"], u["ts_utc"], u["operation"], u["record_type"], u["upn"], ipinfo.normalize_ip(u["client_ip"]) or u["client_ip"], ual_session_id(u["audit"]),
                    json.dumps(u["audit"], ensure_ascii=False), f"{rel}#{i}", next((a for a in by if a in searched), by[0] if by else None)))
    lost += gone
    return out + _kept(case, "application_ual", gone, APPLICATION_COLUMNS, seen)


def _unknown_networks(case: Case, values: lookups.Values, signins: list[dict], events: list[tuple]) -> detections.NetworkRule:
    """Sessions qu'une règle unknown_network marque, et pourquoi elle n'est pas évaluée. events : lignes d'activity_ual ; une connexion que seul l'audit unifié a donnée compte comme
    une connexion."""
    def found(rule: dict) -> tuple[set[str], str | None]:
        if not events and not (case.read_activity() or {}).get("extractions"):
            return set(), detections.NOT_EXTRACTED
        by_session: dict[str, list[dict]] = {}
        for s in signins:
            if s["session_id"]:
                by_session.setdefault(s["session_key"], []).append(s)
        keys, logins = {k.lower(): k for k in by_session}, set(sources_mod.source("signins")["fallback"]["operations"])
        used: dict[str, list] = {}
        for _, _, operation, _, _, ip, _, audit, _ in events:
            for key in {keys[i] for i in ual_session_ids(json.loads(audit or "{}")) if i in keys}:
                used.setdefault(key, []).append((operation in logins, ip))
        seen = networks.Networks(values, rule.get("ignored_operators") or ())
        unread = any(ipinfo.normalize_ip(ip) and values.ip(ip) is None for rows in used.values() for _, ip in rows)
        return {key for key, rows in used.items() if seen.unknown(by_session[key], [(ip, ip) for login, ip in rows if not login], [ip for login, ip in rows if login])}, (
            lookups.gap_text(values.gaps, [references.IPINFO]) if unread else None)
    return found


def build_db(case: Case, cfg: Config, unread: list[str] | None = None) -> dict:
    """Refait la base. unread reçoit les pages perdues sans lesquelles l'analyste a accepté de continuer."""
    unread = [] if unread is None else unread
    needed = needed_pages(case)  # avant toute lecture : une page finie depuis manquera à la base, et sera dite
    plan = _signins_plan(case)
    fb_ops = {op: op == "UserLoggedIn" for op in sources_mod.source("signins")["fallback"]["operations"]}

    pending: list[tuple[str, dict, str, str | None]] = []
    kept_signins: list[tuple[str, dict]] = []  # connexions que la base garde d'une page perdue
    for origin, run, before in plan:
        source_id, lost = "signins" if origin == "graph" else "ual", []
        pending += [(origin, rec, ref, before) for rec, ref in _iter_records(case, source_id, run, lost)]
        kept_signins += [(origin, row) for row in kept_rows(case, "signins", lost)]
        unread += lost

    activity_rows = []
    activity_seen: set[str] = set()
    activity_lost: list[str] = []
    for rel, i, rec in readable_pages(case, _all_raw_files(case, "activity_ual"), activity_lost):
        u = ual_record(rec)
        key = u["id"] or f"{rel}#{i}"
        if key in activity_seen:  # une ré-extraction peut renvoyer le même enregistrement
            continue
        activity_seen.add(key)
        ip = ipinfo.normalize_ip(u["client_ip"]) or u["client_ip"]
        activity_rows.append((u["id"], u["ts_utc"], u["operation"], u["record_type"], u["upn"], ip,
                              ual_session_id(u["audit"]), json.dumps(u["audit"], ensure_ascii=False), f"{rel}#{i}"))
    activity_rows += _kept(case, "activity_ual", activity_lost, ACTIVITY_COLUMNS, activity_seen)

    application_rows = _application_rows(case, unread)

    ips = {r[5] for r in (*activity_rows, *application_rows)} | {row["ip"] for _, row in kept_signins}
    ual_ips = set()  # IP des connexions sans pays Entra
    for origin, rec, _, _ in pending:
        if origin == "graph":
            ips.add(ipinfo.normalize_ip(rec.get("ipAddress")))
        else:
            ip = ipinfo.normalize_ip(ual_record(rec)["client_ip"])
            ips.add(ip)
            ual_ips.add(ip)
    audit_lost: list[str] = []
    audit_read = list(readable_pages(case, audit_pages(case), audit_lost))
    # Ce que le dossier a déjà lu ne change pas ; seules les IP nouvelles sont lues dans la base IPinfo.
    values = lookups.opened(case)
    values.learn(cfg, {*ips, *(audit_ip(rec.get("initiatedBy")) for _, _, rec in audit_read), *lookups.outside_ips(case)})
    geo = {ip: found for ip in ips if ip and (found := values.ip(ip))}
    # Géolocalisation en ligne (cache enrichment/geo/, jamais le réseau) : seulement
    # pour les connexions sans pays Entra, et les IP analysées (une réponse ok au
    # moins). Les connexions Graph gardent le pays d'Entra.
    cache = geo_online.load_cache(case)
    online = {ip: _tie_text(geo_online.retained(geo.get(ip), cache[ip]))
              for ip in ual_ips if ip in cache and geo_online.is_analyzed(cache[ip])}
    geo_ual = {**geo, **online}
    geo_basis = "online_majority" if online else "offline"

    built = []
    for origin, rec, ref, before in pending:
        row = graph_signin_row(rec, ref, geo) if origin == "graph" else ual_signin_row(rec, ref, geo_ual, fb_ops)
        if row is not None and row["ts_utc"]:
            built.append((origin, row, ref, before))
    # Une connexion UAL ne compte que hors de ce que Graph a donné (_graph_spans), et avant la fin de l'UAL (before).
    spans = _graph_spans((case.shown_sources().get("signins") or {}).get("parts") or [], plan,
                         [(_run_of(row["raw_ref"]), row["ts_utc"]) for origin, row in ((b[0], b[1]) for b in (*built, *kept_signins))
                          if origin == "graph"])
    rows: list[dict] = []
    seen: set[str] = set()
    for origin, row, ref, before in built:
        if origin != "graph" and _doubled(row["ts_utc"], before, spans):
            continue
        key = row["event_id"] or ref
        if key in seen:  # doublons entre pages ou fenêtres de recherche
            continue
        seen.add(key)
        rows.append(row)
    for _, row in kept_signins:
        key = row["event_id"] or row["raw_ref"]
        if key not in seen:
            seen.add(key)
            rows.append({c: row.get(c) for c in SIGNIN_COLUMNS})
    values.learn(cfg, asns=[r["asn"] for r in rows], countries=[r["country_code"] for r in rows], agents=[r["user_agent"] for r in rows])
    lookups.save(case, values)
    unread_ip = f"{lookups.NOT_READ}{references.UNREADABLE}"
    for row in rows:
        if values.gaps.get(references.IPINFO) == references.UNREADABLE and ipinfo.normalize_ip(row["ip"]) and values.ip(row["ip"]) is None and not row["as_name"]:
            row["as_name"] = unread_ip
        elif row["as_name"] == unread_ip:  # ligne gardée d'une page perdue, écrite quand la base IPinfo ne s'ouvrait pas
            found = values.ip(row["ip"]) or {}
            row["as_name"] = found.get("as_name") if found.get("asn") == row["asn"] else None

    ual_rows, ual_read = [], []
    ual_lost: list[str] = []
    ual_seen: set[str] = set()  # événements d'une lecture plus récente
    for run in _ual_runs(case):
        found = [(ual_record(rec), ref) for rec, ref in _iter_records(case, "ual", run, ual_lost)]
        ual_read += [(u, ref) for u, ref in found if u["id"] not in ual_seen]
        ual_seen |= {u["id"] for u, _ in found if u["id"]}
    for u, ref in ual_read:
        ual_rows.append((u["id"], u["ts_utc"], u["operation"], u["record_type"], u["upn"], u["client_ip"],
                         json.dumps(u["audit"], ensure_ascii=False), ref))
    ual_rows += _kept(case, "ual_records", ual_lost, UAL_COLUMNS, {r[0] or r[-1] for r in ual_rows})

    audit_rows = []
    audit_seen: set[str] = set()
    for rel, i, rec in audit_read:
        ref = f"{rel}#{i}"
        if rec.get("id") in audit_seen:
            continue
        audit_seen.add(rec.get("id"))
        resources = rec.get("targetResources") or []
        audit_rows.append((rec.get("id"), iso_or_none(rec.get("activityDateTime")), rec.get("activityDisplayName"),
                           rec.get("category"), rec.get("result"), audit_actor(rec.get("initiatedBy")),
                           audit_targets_inline(resources), ref,
                           rec.get("loggedByService") or None, rec.get("resultReason") or None,
                           _audit_targets(resources), _audit_changes(resources), audit_ip(rec.get("initiatedBy"))))
    audit_rows += _kept(case, "entra_audit", audit_lost, AUDIT_COLUMNS, audit_seen)

    unread += [*activity_lost, *ual_lost, *audit_lost]
    network_rule = _unknown_networks(case, values, rows, activity_rows)
    hits, gaps = lookups.signin_labels(values, rows)
    if any(r["source"] == "ual" and r["ip"] not in online and ipinfo.normalize_ip(r["ip"]) and values.ip(r["ip"]) is None for r in rows):
        gaps |= dict.fromkeys(GEO_FIELDS, lookups.gap_text(values.gaps, [references.IPINFO]))  # leur pays et leur ASN n'ont pas d'autre source

    with writing(case):  # un verdict donné pendant l'écriture attend, puis s'ajoute à la base finie
        # Base perdue, abîmée ou jamais écrite : une nouvelle est écrite à part, avec les verdicts de leur copie de secours, et
        # ne prend sa place qu'une fois finie : une page ne la lit jamais à moitié faite. L'abîmée est mise de côté.
        lost_base = case.tool_problem(DB_FILE)
        if lost_base == BLOCKED:
            raise ToolFileError(DB_FILE, BLOCKED, case.root)
        apart = bool(lost_base) or not case.db_path.exists()
        target = case.root / f"{DB_FILE}.new" if apart else case.db_path
        if apart:
            target.unlink(missing_ok=True)
        con = _open(target)
        try:
            con.execute("BEGIN TRANSACTION")
            con.execute(SESSION_VERDICTS_DDL)
            con.execute(ACCOUNT_VERDICTS_DDL)
            con.execute(EXCLUSIONS_DDL)
            if lost_base:
                _restore_verdicts(con, read_verdicts_backup(case))
            con.execute("DROP VIEW IF EXISTS sessions")
            for table in ("signins", "ual_records", "activity_ual", "entra_audit", "session_flags", "signin_flags", "detection_runs", "base_version",
                          "base_pages", "application_ual", "base_unread"):
                con.execute(f"DROP TABLE IF EXISTS {table}")
            con.execute(VERSION_DDL)
            con.execute("INSERT INTO base_version VALUES (?)", [VERSION])
            con.execute(PAGES_DDL)
            if needed:
                con.executemany("INSERT INTO base_pages VALUES (?)", [[rel] for rel in sorted(needed)])
            con.execute(UNREAD_DDL)
            if values.gaps:
                con.executemany("INSERT INTO base_unread VALUES (?)", [[name] for name in sorted(values.gaps)])
            con.execute(SIGNINS_DDL)
            if rows:
                con.executemany(
                    f"INSERT INTO signins VALUES ({', '.join('?' for _ in SIGNIN_COLUMNS)})",
                    [tuple(r[c] for c in SIGNIN_COLUMNS) for r in rows],
                )
            con.execute("CREATE TABLE ual_records (id VARCHAR, ts_utc VARCHAR, operation VARCHAR, record_type VARCHAR, upn VARCHAR, client_ip VARCHAR, audit_data VARCHAR, raw_ref VARCHAR)")
            if ual_rows:
                con.executemany("INSERT INTO ual_records VALUES (?, ?, ?, ?, ?, ?, ?, ?)", ual_rows)
            # Activité extraite sur les plages des sessions malveillantes, tous runs confondus.
            # L'attribution n'est pas stockée : elle suit les verdicts (activity.timeline).
            con.execute("CREATE TABLE activity_ual (id VARCHAR, ts_utc VARCHAR, operation VARCHAR, record_type VARCHAR, "
                        "upn VARCHAR, client_ip VARCHAR, session_id VARCHAR, audit_data VARCHAR, raw_ref VARCHAR)")
            if activity_rows:
                con.executemany("INSERT INTO activity_ual VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", activity_rows)
            # Recherches d'applications, à part : build_db prendrait leurs pages pour l'activité des plages.
            con.execute("CREATE TABLE application_ual (id VARCHAR, ts_utc VARCHAR, operation VARCHAR, record_type VARCHAR, "
                        "upn VARCHAR, client_ip VARCHAR, session_id VARCHAR, audit_data VARCHAR, raw_ref VARCHAR, app VARCHAR)")
            if application_rows:
                con.executemany("INSERT INTO application_ual VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", application_rows)
            con.execute("CREATE TABLE entra_audit (id VARCHAR, ts_utc VARCHAR, activity VARCHAR, category VARCHAR, "
                        "result VARCHAR, initiated_by VARCHAR, targets VARCHAR, raw_ref VARCHAR, service VARCHAR, "
                        "result_reason VARCHAR, target_details VARCHAR, modified_properties VARCHAR, ip VARCHAR)")
            if audit_rows:
                con.executemany("INSERT INTO entra_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", audit_rows)
            con.execute("CREATE TABLE session_flags (session_key VARCHAR, rule_id VARCHAR, detail VARCHAR)")
            con.execute("CREATE TABLE signin_flags (raw_ref VARCHAR, rule_id VARCHAR, detail VARCHAR)")
            con.execute("CREATE TABLE detection_runs (rule_id VARCHAR, label VARCHAR, status VARCHAR, reason VARCHAR, "
                        "n_sessions INTEGER, geo_basis VARCHAR)")
            detections.run_rules(con, detections.RULES_DIR, network_rule, hits, gaps)
            # Base de géolocalisation des règles qui lisent le pays ou l'ASN.
            geo_rules = [r["id"] for r in detections.load_rules() if r.get("field") in GEO_FIELDS]
            if geo_rules:
                con.execute(f"UPDATE detection_runs SET geo_basis = ? WHERE rule_id IN ({', '.join('?' for _ in geo_rules)})",
                            [geo_basis, *geo_rules])
            con.execute(SESSIONS_VIEW)
            con.execute("COMMIT")
        except Exception:
            con.execute("ROLLBACK")
            raise
        finally:
            _close(con, target)
        if apart:
            from .integrity import _aside  # integrity importe ce module

            _aside(case.db_path)
            wal = case.root / f"{DB_FILE}.wal"  # journal de la base abîmée : la nouvelle ne doit pas le relire
            _aside(wal)
            os.replace(target, case.db_path)
        _SHAPES.pop(str(case.db_path), None)
        _RECEIVED.pop(str(case.db_path), None)  # une lecture en cours peut retarder la date du fichier
        backup_verdicts(case)
    origins = sorted({origin for origin, _, _ in plan})
    return {"signins": len(rows), "ual_records": len(ual_rows), "activity_ual": len(activity_rows),
            "entra_audit": len(audit_rows), "origin": "+".join(origins) or None, "geo_basis": geo_basis}


def _written(case: Case) -> tuple:
    """Date et taille de la base et de son journal : une écriture change l'un ou l'autre."""
    wal = case.db_path.with_name(case.db_path.name + ".wal")
    try:
        st = wal.stat()
    except OSError:
        return _stamp(case)
    return (*_stamp(case), st.st_mtime_ns, st.st_size)


def query(case: Case, sql: str, params: list | None = None) -> list[dict]:
    """Lignes d'une requête. Pendant kept_open, la même question n'est posée qu'une fois tant que rien n'est écrit ; chaque appelant reçoit ses
    propres lignes, qu'il peut changer."""
    asked = _ASKED.get()
    if asked is None or not case.db_path.exists():
        return _query(case, sql, params)
    key = (str(case.db_path), _written(case), sql, tuple(params or ()))
    if key not in asked:
        rows = _query(case, sql, params)
        asked[key] = rows, [c for c in (rows[0] if rows else ()) if any(isinstance(r[c], list) for r in rows)]
    rows, lists = asked[key]
    return [{**r, **{c: r[c] and [*r[c]] for c in lists}} for r in rows] if lists else [dict(r) for r in rows]


def _query(case: Case, sql: str, params: list | None = None) -> list[dict]:
    """Lignes d'une requête ; aucune si la base est absente ou abîmée, ce que dit tool_problem. Tenue par un autre
    programme : ToolFileError, jamais une liste vide qui passerait pour une absence de lignes
   ."""
    if not case.db_path.exists() or _BROKEN.get(str(case.db_path)) == _stamp(case):
        return []
    # Même configuration que les écritures : dans un même processus, DuckDB refuse d'ouvrir le
    # fichier en écriture tant qu'une connexion en lecture seule y est ouverte, et une lecture du
    # web pendant une tâche (collecte, extraction) faisait échouer la tâche à sa reconstruction.
    try:
        con = connect(case)
        try:
            cur = con.execute(sql, params or [])
            cols = [d[0] for d in cur.description]
            rows = [dict(zip(cols, row)) for row in cur.fetchall()]
            if (kept := _KEPT.get()) is not None and str(case.db_path) not in kept:
                kept[str(case.db_path)] = None if case.elsewhere() else (connect(case), case.db_path)
            return rows
        finally:
            _close(con, case.db_path)
    except _DAMAGED:  # la page s'ouvre, et dit que la base ne se lit pas
        _BROKEN[str(case.db_path)] = _stamp(case)
        _READABLE.pop(str(case.db_path), None)
        return []


def sessions(case: Case) -> list[dict]:
    """Sessions selon la définition actuelle, et non la vue enregistrée dans la base : un dossier collecté
    avant une colonne (pays, poste) se lit sans reconstruction, la colonne absente valant NULL."""
    present = _shape(case).columns.get("signins")
    if not present:
        return query(case, "SELECT * FROM sessions ORDER BY first_ts_utc, session_key")
    missing = "".join(f", NULL::VARCHAR AS {c}" for c in SIGNIN_COLUMNS if c not in present)
    return query(case, f"WITH signins AS (SELECT *{missing} FROM main.signins), session_flags AS (SELECT * FROM {_flags(case, 'session_flags')}) "
                       f"SELECT * FROM ({_SESSIONS}) ORDER BY first_ts_utc, session_key")


def signins_of(case: Case, session_key: str | None = None) -> list[dict]:
    if session_key is None:
        return query(case, "SELECT * FROM signins ORDER BY ts_utc, event_id")
    return query(case, "SELECT * FROM signins WHERE session_key = ? ORDER BY ts_utc, event_id", [session_key])


@dataclass(frozen=True)
class _Shape:
    """Colonnes de chaque table de la base, et les fichiers de référence qui lui ont manqué."""
    columns: dict[str, set[str]]
    unread: tuple[str, ...]


_SHAPES: dict[str, tuple[tuple[int, int], _Shape]] = {}  # base → (date, taille), ce qu'elle a


def _shape(case: Case) -> _Shape:
    """Relu seulement si la base a changé : chaque page le demande plusieurs fois."""
    if not case.db_path.exists():
        return _Shape({}, ())
    key, stamp = str(case.db_path), _stamp(case)
    if (known := _SHAPES.get(key)) and known[0] == stamp:
        return known[1]
    columns: dict[str, set[str]] = {}
    for r in query(case, "SELECT table_name, column_name FROM information_schema.columns"):
        columns.setdefault(r["table_name"], set()).add(r["column_name"])
    found = _Shape(columns, tuple(r["file"] for r in query(case, "SELECT file FROM base_unread")) if "base_unread" in columns else ())
    if columns:  # abîmée : query rend une liste vide
        _SHAPES[key] = (stamp, found)
    return found


def _flags(case: Case, table: str) -> str:
    """Table d'étiquettes, avec un détail vide dans une base d'avant cette colonne."""
    return f"main.{table}" if "detail" in _shape(case).columns.get(table, ()) else f"(SELECT *, NULL::VARCHAR AS detail FROM main.{table})"


def unread_references(case: Case) -> tuple[str, ...]:
    """Fichiers de référence qui ont manqué à la base."""
    return _shape(case).unread


def rules_by_signin(case: Case) -> dict[str, list[str]]:
    """Étiquettes de chaque connexion, avec leur détail, par raw_ref ; aucune dans une base antérieure à signin_flags. Ne pas donner à
    cette fonction le nom de la table : absente de la base, DuckDB la chercherait parmi les noms de ce module."""
    out: dict[str, list[str]] = {}
    try:
        for r in query(case, f"SELECT raw_ref, rule_id, detail FROM {_flags(case, 'signin_flags')} ORDER BY rule_id"):
            out.setdefault(r["raw_ref"], []).append(r["rule_id"] + (f":{r['detail']}" if r["detail"] else ""))
    except duckdb.CatalogException:
        pass
    return out


def unread_signals(case: Case) -> dict[str, dict[str, int]]:
    """{origine: {page: nombre}} des connexions dont les champs lus par les règles de connexion n'ont jamais été lus."""
    out: dict[str, dict[str, int]] = {}
    for r in query(case, "SELECT source, split_part(raw_ref, '#', 1) AS page, count(*) AS n FROM signins "
                         "WHERE auth_protocol IS NULL GROUP BY ALL ORDER BY page"):
        out.setdefault(r["source"], {})[r["page"]] = r["n"]
    return out


def _require_base(case: Case) -> None:
    """Un verdict ne s'enregistre pas dans une base illisible, ni dans une base vide à la place d'une perdue."""
    if reason := case.tool_problem(DB_FILE):
        raise ToolFileError(DB_FILE, reason, case.root)


@contextmanager
def _deciding(case: Case, table: str) -> Iterator[duckdb.DuckDBPyConnection]:
    """Connexion d'une décision de l'analyste, puis sa copie de secours ; elle attend la fin d'une écriture de la base."""
    with writing(case):
        _require_base(case)
        con = connect(case)
        try:
            con.execute(table)
            yield con
        finally:
            _close(con, case.db_path)
        backup_verdicts(case)


def malicious_sessions(case: Case) -> list[str]:
    """Sessions cochées malveillantes, sans lire les connexions."""
    return [key for key, v in _verdict_rows(case, "session_verdicts", "session_key").items() if v["malicious"] is True]


def set_verdict(case: Case, session_key: str, malicious: bool | None) -> None:
    set_verdicts(case, [session_key], malicious)


def set_verdicts(case: Case, session_keys: Collection[str], malicious: bool | None) -> None:
    """Le même verdict pour toutes ces sessions, ou aucun changement."""
    now, keys = to_iso(utcnow()), sorted(set(session_keys))
    with _deciding(case, SESSION_VERDICTS_DDL) as con:
        if keys:
            _in_one_go(con, [("DELETE FROM session_verdicts WHERE session_key = ?", [[k] for k in keys])]
                       + ([("INSERT INTO session_verdicts VALUES (?, ?, ?)", [[k, malicious, now] for k in keys])]
                          if malicious is not None else []))


def _in_one_go(con: duckdb.DuckDBPyConnection, writes: list[tuple[str, list[list]]]) -> None:
    con.execute("BEGIN TRANSACTION")
    try:
        for sql, rows in writes:
            con.executemany(sql, rows)
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise


# --- Exclusions de 2 Sessions, version de la base -------------------------------

def exclusions(case: Case) -> list[dict]:
    """[{"field", "value", "created_utc"}], dans l'ordre où elles ont été posées."""
    try:
        return query(case, "SELECT field, value, created_utc FROM session_exclusions ORDER BY rowid")
    except duckdb.CatalogException:  # base antérieure à cette table
        return []


def set_exclusion(case: Case, field: str, value: str, excluded: bool) -> None:
    """Pose une exclusion, ou l'efface ; déjà posée, elle garde sa date."""
    with _deciding(case, EXCLUSIONS_DDL) as con:
        if excluded:
            con.execute("INSERT INTO session_exclusions VALUES (?, ?, ?) ON CONFLICT DO NOTHING", [field, value, to_iso(utcnow())])
        else:
            con.execute("DELETE FROM session_exclusions WHERE field = ? AND value = ?", [field, value])


# --- Fenêtre du point d'entrée posée à la main ---------------------------------------

def posed_window(case: Case) -> dict | None:
    """{"from_utc", "to_utc", "set_utc"}, ou None quand la fenêtre est celle que l'outil calcule. Comme rules_by_signin, cette
    fonction ne peut pas porter le nom de sa table."""
    try:
        found = query(case, "SELECT from_utc, to_utc, set_utc FROM entry_window")
    except duckdb.CatalogException:  # aucune fenêtre encore posée dans ce dossier
        return None
    return found[0] if found else None


def set_window(case: Case, bounds: tuple[str, str] | None) -> None:
    """Pose cette fenêtre à la place de la précédente ; None la retire."""
    with _deciding(case, WINDOW_DDL) as con:
        con.execute("BEGIN TRANSACTION")
        try:
            con.execute("DELETE FROM entry_window")
            if bounds:
                con.execute("INSERT INTO entry_window VALUES (?, ?, ?)", [*bounds, to_iso(utcnow())])
            con.execute("COMMIT")
        except Exception:
            con.execute("ROLLBACK")
            raise


_CURRENT: dict[str, tuple[int, int]] = {}  # base trouvée à jour : chemin → date, taille


def outdated(case: Case) -> bool:
    """La base, présente et lisible, a-t-elle été écrite par une version plus ancienne de l'outil ?"""
    if not case.db_path.exists():
        return False
    key, stamp = str(case.db_path), _stamp(case)
    if _CURRENT.get(key) == stamp:
        return False
    if case.tool_problem(DB_FILE):
        return False
    try:
        found = query(case, "SELECT version FROM base_version")
    except duckdb.CatalogException:
        return True
    except ToolFileError:  # prise par un autre programme à l'instant : la page le dira
        return False
    if not found or found[0]["version"] < VERSION:
        return True
    _CURRENT[key] = stamp
    return False


def set_account_verdict(case: Case, item_key: str, malicious: bool | None, others: Collection[str] = ()) -> None:
    """Verdict d'un élément de la vue Compte ; None l'efface. others : clés du même événement dans l'autre journal, dont le verdict part
    (account.set_verdict)."""
    with _deciding(case, ACCOUNT_VERDICTS_DDL) as con:
        for key in (item_key, *others):
            con.execute("DELETE FROM account_verdicts WHERE item_key = ?", [key])
        if malicious is not None:
            con.execute("INSERT INTO account_verdicts VALUES (?, ?, ?)", [item_key, malicious, to_iso(utcnow())])
