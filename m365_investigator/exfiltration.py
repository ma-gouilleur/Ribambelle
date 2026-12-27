"""Exfiltration : tout ce qui est sorti, par section.

Fonctions pures sur case.duckdb, raw/ et les JSON du dossier, sans réseau ni
écriture. Les sections d'événements reclassent l'activité déjà extraite
(activity_ual : plages des sessions malveillantes et leurs marges) ; aucune
recherche n'est lancée ici. `forwarding` est l'état de la boîte
(mailbox_forwarding). Les accès aux fichiers partagés viennent de la recherche
lancée par l'analyste (SharedFilesExtractor, raw/shared_ual/).

Verdict : clé event:<id> pour une ligne d'activity_ual (celle de la vue Compte
et de la timeline), shared:<Id> pour un accès de la recherche.
"""

from __future__ import annotations

import json
from datetime import datetime

from . import account, activity, identity, journals
from . import sources as sources_mod
from .activity_parsers import FOLDER_ITEM_TYPES, is_folder, with_folder_note  # noqa: F401 (noms gardés ici)
from .activity_parsers import detail as op_detail
from .case import Case
from .config import Config
from .details import dated_join
from .normalize import ual_record
from .raw_records import tolerant_records  # page illisible : relevée pour le bandeau
from .timeutil import parse_utc

SECTIONS = ("mails_read", "mails_sent", "files", "sharing", "forwarding", "teams", "ediscovery", "forms")
LABELS = {"mails_read": "Mails lus", "mails_sent": "Mails envoyés", "files": "Fichiers", "sharing": "Partages",
          "forwarding": "Transfert de courrier", "teams": "Teams", "ediscovery": "eDiscovery", "forms": "Forms"}
COLUMNS = ["ts_utc", "operation", "detail", "ip", "actor", "range", "attribution", "malicious", "highlight",
           "item_key", "raw_ref"]
FORWARDING_COLUMNS = ["operation", "detail", "photo", "item_key", "raw_ref"]
SHARED_COLUMNS = ["ts_utc", "operation", "detail", "ip", "actor", "author", "range_id", "attribution", "malicious", "highlight", "item_key",
                  "raw_ref"]

FOLDER_NOTE = "dossier partagé : les accès aux fichiers qu'il contient ne sont pas recherchés"
OWN_ACCOUNT = "compte du dossier"
MEMBER = "membre du client"
EXTERNAL = "externe ou inconnu"
NO_DOMAINS = "domaines du tenant non collectés : les membres ne sont pas distingués"
DOMAINS_LOST = "domaines du tenant : {} ; les membres ne sont pas distingués"
# UserType du Common schema : 0 Regular, 2 Admin.
MEMBER_USER_TYPES = {0, 2}


def spec() -> dict:
    return sources_mod.load_sources()["exfiltration"]


# --- Partages et chemins de la recherche ------------------------------------------------
# is_folder et FOLDER_ITEM_TYPES vivent dans activity_parsers (lus aussi par activity et account).


def shared_targets(case: Case) -> tuple[list[str], str | None]:
    """(chemins, heure du plus ancien partage) : ObjectId distincts des partages créés par le compte,
    dans l'ordre de première apparition."""
    creations = set(spec()["shared_search"]["sharing_operations"])
    paths, oldest = [], None
    for r in activity.unified_rows(case):
        if r["operation"] not in creations:
            continue
        audit = json.loads(r["audit_data"] or "{}")
        path = audit.get("ObjectId")
        if not isinstance(path, str) or not path.strip():
            continue
        if path not in paths:
            paths.append(path)
        if r["ts_utc"] and (oldest is None or r["ts_utc"] < oldest):
            oldest = r["ts_utc"]
    return paths, oldest


# --- Auteur d'un accès -------------------------------------------------------------------

def _user_type(value) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def author(audit: dict, who: identity.Identity, domains: list[str] | None) -> str:
    """Compte du dossier, membre du client (deux signaux à la fois), sinon externe ou inconnu."""
    user = str(audit.get("UserId") or "")
    if user and who.did(audit, user):
        return OWN_ACCOUNT
    if domains is None or "#ext#" in user.lower() or "@" not in user:
        return EXTERNAL
    if _user_type(audit.get("UserType")) not in MEMBER_USER_TYPES:
        return EXTERNAL
    return MEMBER if user.rpartition("@")[2].lower() in {d.lower() for d in domains} else EXTERNAL


# --- Lecture ---------------------------------------------------------------------------------

def shared_records(case: Case) -> list[dict]:
    """Enregistrements de raw/shared_ual/ des opérations gardées, sans doublon (même Id, le premier lu)."""
    keep = set(spec()["shared_search"]["operations"])
    out, seen = [], set()
    for rel in case.pages("shared_ual"):
        for i, rec in tolerant_records(case, rel):
            u = ual_record(rec)
            key = u["id"] or f"{rel}#{i}"
            if key in seen:
                continue
            seen.add(key)
            if u["operation"] not in keep:
                continue
            out.append({"id": key, "ts_utc": u["ts_utc"], "operation": u["operation"], "ip": u["client_ip"],
                        "audit": u["audit"], "raw_ref": f"{rel}#{i}"})
    out.sort(key=lambda r: (r["ts_utc"] or "", r["id"]))
    return out


def _event_row(r: dict, section: str, ctx: account.Context, marks: dict, folder_ops: set[str]) -> dict:
    audit = json.loads(r["audit_data"] or "{}")
    detail = op_detail(r["operation"], audit)
    if section == "sharing":
        detail = with_folder_note(detail, r["operation"], audit, folder_ops, FOLDER_NOTE)
    detail = identity.mentioned(detail, ctx.who.mention(audit, r["upn"]))
    key = f"event:{r['id'] or r['raw_ref']}"
    event = {"kind": "activity", "item_key": key, "ts_utc": r["ts_utc"], "ip": r["client_ip"], "record": audit}
    return {"ts_utc": r["ts_utc"], "operation": r["operation"], "detail": detail, "ip": r["client_ip"],
            "actor": r["upn"], "range": ctx.range_text(event), "attribution": ctx.attribution_of(event),
            "malicious": marks.get(key), "highlight": section == "ediscovery", "item_key": key,
            "raw_ref": r["raw_ref"]}


def shared_rows(case: Case, ctx: account.Context) -> tuple[list[dict], str | None]:
    """« Plage » et « Attribution » : seulement pour ce que le compte enquêté a fait ; l'heure seule attribuerait à l'attaquant l'accès d'un autre
   ."""
    domains, _ = account.tenant_photo(case)
    domains_lost = account.lost_text(account.domains_lost(case))
    marks = account.verdicts(case)
    owner = identity.of(case)
    rows = []
    for r in shared_records(case):
        who = author(r["audit"], owner, domains)
        key = f"shared:{r['id']}"
        place, attribution = ctx.judged({"kind": "ual", "item_key": f"event:{r['id']}", "ts_utc": r["ts_utc"], "ip": r["ip"],
                                         "record": r["audit"]}) if who == OWN_ACCOUNT else (None, None)
        rows.append({"ts_utc": r["ts_utc"], "operation": r["operation"], "detail": op_detail(r["operation"], r["audit"]),
                     "ip": r["ip"], "actor": r["audit"].get("UserId"), "author": who, "range_id": place, "attribution": attribution,
                     "malicious": marks.get(key),
                     "highlight": who == EXTERNAL, "item_key": key, "raw_ref": r["raw_ref"],
                     # Auteur jugé sans la liste des domaines, dont le fichier est perdu : annoncé par l'export.
                     **({"without_domains": True} if domains_lost and who != OWN_ACCOUNT else {})})
    lost = case.report_lost("shared.json")
    launched = bool(lost or (case.read_shared() or {}).get("extractions"))
    unread = DOMAINS_LOST.format(domains_lost) if domains_lost else NO_DOMAINS
    return rows, " ; ".join(t for t in (lost, unread if domains is None and launched else None) if t) or None


def _forwarding_rows(case: Case) -> list[dict]:
    return [{"operation": i.get("operation"), "detail": i.get("detail"), "photo": i.get("photo"),
             "item_key": i["item_key"], "raw_ref": i.get("raw_ref")}
            for i in account.state_items(case, "mailbox_forwarding")]


def shared_search_state(case: Case) -> dict:
    paths, oldest = shared_targets(case)
    launches = [{k: e.get(k) for k in ("run", "started_utc", "from_utc", "to_utc", "status", "event_count", "reason")}
                for e in (case.read_shared() or {}).get("extractions") or []]
    return {"enabled": bool(paths), "paths": paths, "from_utc": oldest, "launches": launches,
            "lost": case.report_lost("shared.json")}


def view(case: Case, cfg: Config, sections: list[str] | None = None) -> dict:
    """{section: {"rows", "notice"}} ; sharing porte aussi shared_rows, shared_notice, shared_search."""
    wanted = sections or list(SECTIONS)
    ops = spec()["sections"]
    folder_ops = set(spec()["shared_search"]["sharing_operations"])
    report = case.read_activity()
    lost = case.report_lost("activity.json")  # la base garde l'activité : ses lignes restent montrées
    extracted = bool(lost or report and report.get("extractions"))
    ctx = account.context_of(case, cfg)
    marks = account.verdicts(case)
    rows = activity.unified_rows(case)
    out = {}
    for name in wanted:
        if name == "forwarding":
            out[name] = {"rows": _forwarding_rows(case), "notice": None}
            continue
        names = set(ops[name])
        section_rows = [_event_row(r, name, ctx, marks, folder_ops) for r in rows if r["operation"] in names]
        out[name] = {"rows": section_rows, "notice": lost if extracted else account.NO_ACTIVITY}
        if name == "mails_read":  # avec ou sans lignes, quand un résultat vide ne prouve rien
            out[name]["notice"] = dated_join(" ; ", [t for t in (out[name]["notice"], journals.notice(case, "mails", "exfiltration", cfg)) if t]) or None
        if name == "sharing":
            srows, snotice = shared_rows(case, ctx)
            out[name].update(shared_rows=srows, shared_notice=snotice, shared_search=shared_search_state(case))
    return out


def search_window(case: Case, now: datetime) -> tuple[list[str], datetime | None, datetime]:
    """Chemins, début (plus ancien partage, avant rétention) et fin (le lancement) de la recherche."""
    paths, oldest = shared_targets(case)
    return paths, parse_utc(oldest) if oldest else None, now
