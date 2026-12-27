"""Tableaux affichés, et leur copie pour LLM (les fichiers .xlsx et CSV sont dans exports.py).

La copie pour LLM est pseudonymisée. Seuls les types que l'analyste coche
(keep_clear : e-mails, domaines, IP, identifiants, personnes, groupes, téléphones, postes) y restent
en clair, et son en-tête le dit ;"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from datetime import datetime

from . import TOOL_SAID, account, activity, applications, calls, countries, db, detections, details, entry, exfiltration, file_names, identity, journals, launches, leaks, lookups, security, synthesis, timeline, words
from .raw_records import RawRecords, noting_unreadable, tolerant_records
from .anonymize import (AGENT_COLUMNS, FILELESS, GROUP, PATTERNS, SCHEMAS, WORDS, Pseudonymizer, rule_field, rule_names,
                        table_lock)
from .case import UNFINISHED, Case, collection_runs, entry_search, shown_entry
from .collect import LINE_NOT_REQUESTED_REASON, ON_DEMAND, SIGNINS_PAIR
from . import lines as lines_mod
from . import session_trail, tenant_search, touched
from .config import Config
from .launches import auth_scopes
from .normalize import ual_record
from .timeutil import utcnow

NA = "non disponible"
CARRIED = ("n_signins", "network_note", "without_domains", "refs", "call", "launch", "linked", "row_key")  # clés gardées par get_rows hors des colonnes du tableau
LLM_MAX_ROWS = 500

SECTIONS = {
    "sessions": "Sessions",
    "signins": "Connexions",
    **synthesis.TABLES,
    "extraction": "Rapport d'extraction",
    "activity": "Activité pendant la compromission",
    "account_persistance": "Compte — Persistance",
    "account_admin": "Compte — Actions admin",
    touched.TABLE: "Personnes touchées",
    "account_propagation": "Compte — Propagation",
    "account_securite": "Compte — Sécurité du compte",
    "timeline": "Timeline unifiée",
    "entra_audit": "Audit Entra",
    "entry_mails": "Point d'entrée — Mails lus",
    "entry_teams": "Point d'entrée — Teams",
    "entry_failures": "Point d'entrée — Échecs de connexion",
    "entry_audit": "Point d'entrée — Audit Entra",
    "entry_leaks": "Point d'entrée — Fuites",
    **{f"exfiltration_{name}": f"Exfiltration — {label}" for name, label in exfiltration.LABELS.items()},
    "exfiltration_shared": "Exfiltration — Accès aux fichiers partagés",
    applications.EVENTS: "Applications — Événements sur le compte",
    applications.OTHERS: "Applications — Autres boîtes et sites",
    "launches": "Lancements",
    "calls": "Détail des appels",
}
NO_BASE = ("extraction", "launches", "calls")  # tableaux qui ne lisent pas la base
# Tableau de chaque rubrique du point d'entrée (entry.SECTIONS).
ENTRY_TABLES = {f"entry_{name}": name for name in entry.SECTIONS}
# Tableau de chaque section de la vue Compte (account.SECTIONS).
ACCOUNT_TABLES = {f"account_{name}": name for name in account.SECTIONS}
# Tableau de chaque section de l'onglet Exfiltration (exfiltration.SECTIONS), plus les accès aux fichiers partagés.
EXFILTRATION_TABLES = {f"exfiltration_{name}": name for name in exfiltration.SECTIONS}

COLUMNS = {
    "sessions": [
        "session_key", "upn", "first_ts_utc", "last_ts_utc", "n_signins", "top_ip", "top_os", "top_device",
        "countries", "any_success", "any_interactive", "is_pseudo", "flags", "malicious",
    ],
    "signins": [
        "ts_utc", "upn", "ip", "asn", "as_name", "country_code", "app", "resource", "client_app", "os", "browser",
        "device_name", "user_agent", "auth_detail", "success", "error_code", "ca_status", "interactive",
        "flags", "session_id", "session_key", "event_id", "source", "raw_ref",
    ],
    **synthesis.COLUMNS,
    "extraction": ["request", "sought", "status", "event_count", "from_utc", "to_utc", "reason", "source_id", "api_used", "endpoint"],
    "activity": ["ts_utc", "range_id", "attribution", "source", "operation", "detail", "ip", "upn",
                 "session_id", "event_id", "raw_ref"],
    **{table: account.COLUMNS for table in ACCOUNT_TABLES},
    "account_securite": account.SECURITY_COLUMNS,
    touched.TABLE: touched.COLUMNS,
    "timeline": timeline.COLUMNS,
    # Tous les événements collectés, sans filtre ; cibles et propriétés modifiées une par ligne.
    "entra_audit": ["ts_utc", "range_id", "attribution", "activity", "category", "service", "initiated_by", "ip", "target_details", "result",
                    "result_reason", "modified_properties", "id", "raw_ref"],
    "entry_mails": entry.MAIL_COLUMNS,
    "entry_teams": entry.TEAMS_COLUMNS,
    "entry_failures": entry.FAILURE_COLUMNS,
    "entry_audit": entry.AUDIT_COLUMNS,
    "entry_leaks": leaks.BREACH_COLUMNS,
    # highlight reste dans les lignes de la vue (mise en évidence à l'écran), pas dans les exports.
    **{table: exfiltration.FORWARDING_COLUMNS if name == "forwarding" else
       [c for c in exfiltration.COLUMNS if c != "highlight"]
       for table, name in EXFILTRATION_TABLES.items()},
    "exfiltration_shared": [c for c in exfiltration.SHARED_COLUMNS if c != "highlight"],
    applications.EVENTS: applications.EVENT_COLUMNS,
    applications.OTHERS: applications.OTHER_COLUMNS,
    "launches": launches.COLUMNS,
    "calls": calls.COLUMNS,
}


# Tableaux qui ajoutent la plage et l'attribution à des lignes de tout le dossier : hors de
# toute plage, leur cellule est vide.
PLACED = ("entra_audit", "entry_mails", "entry_teams", "entry_audit", "exfiltration_shared")


def _shared_name(shared: dict, n: int, extraction: dict) -> str | None:
    """Nom de la recherche Purview de la nième recherche des fichiers partagés, que shared.json n'a que dans ses requêtes. Une requête
    d'une version précédente ne dit pas sa demande : son numéro, qui est ce rang, la désigne."""
    asked = (extraction["from_utc"], extraction["to_utc"], sorted(extraction.get("paths") or []))
    for q in reversed(shared.get("audit_queries") or []):
        request, name = q.get("request"), q.get("displayName")
        if ((request["from_utc"], request["to_utc"], sorted(request.get("paths") or [])) == asked if request
                else (name or "").endswith(f" fichiers partagés {n}")):
            return name
    return None


def extraction_rows(case: Case, now: datetime | None = None) -> list[dict]:
    """Sources de la collecte, intervalles de l'activité et du point d'entrée, recherches des fichiers partagés, puis décomptes dérivés.

    Les décomptes viennent d'activity.json dès qu'une extraction a eu lieu ;
    avant, ceux de collection.json, à null (« calculés à l'extraction »).
    """
    report = case.read_collection()
    if not report:
        return []
    # Une relecture des connexions que rien ne peut plus rattraper n'est plus un échec : la lecture gardée se montre à sa place.
    gone = SIGNINS_PAIR if lines_mod.lapsed_signins(case, now or utcnow()) else ()
    entries = [shown_entry(e) if e["source_id"] in gone else e for e in report.get("sources", [])]
    entries.sort(key=lambda e: e["status"] == "not_requested" and e["source_id"] != "ual")  # ce qui n'a pas été demandé, après ce qui est lu
    rows = [{c: e.get(c) for c in COLUMNS["extraction"]} for e in entries]
    for r in rows:  # une version précédente disait autrement comment demander la persistance : le fichier reste tel quel
        if r["status"] == "not_requested" and r["source_id"] != "ual":
            r["reason"] = LINE_NOT_REQUESTED_REASON.format(lines_mod.LABELS[lines_mod.line_of(r["source_id"])])
    for e, r in zip(entries, rows):  # nombre de commandes d'autres personnes, que l'outil n'a pas écrites
        if "discarded" in (shown := shown_entry(e)):
            r["reason"] = " ".join(t for t in (r["reason"], tenant_search.discarded_text(shown["discarded"], shown["unidentified"])) if t)
    act = case.read_activity() or {}
    for extraction in act.get("extractions", []):
        for it in extraction["intervals"]:
            rows.append({**{c: it.get(c) for c in COLUMNS["extraction"]},
                         "source_id": f"{'session' if it.get('session') else 'activité'} {it['n']}", "endpoint": it.get("display_name"), **({"of": {"session": it["session"]}} if it.get("session") else {})})
    for extraction in (case.read_entry() or {}).get("extractions", []):
        for it in extraction["intervals"]:
            rows.append({**{c: it.get(c) for c in COLUMNS["extraction"]},
                         "source_id": f"point d'entrée {it['n']}", "endpoint": it.get("display_name")})
        t = extraction["trace"]
        rows.append({"source_id": "message trace (point d'entrée)", "status": t["status"], "api_used": None,
                     "endpoint": f"Get-MessageTraceV2 ({t['requests']} requête(s))",
                     "from_utc": extraction["window"]["from_utc"], "to_utc": extraction["window"]["to_utc"],
                     "event_count": t["records"], "reason": t["reason"]})
    shared = case.read_shared() or {}
    for n, extraction in enumerate(shared.get("extractions") or [], start=1):
        rows.append({**{c: extraction.get(c) for c in COLUMNS["extraction"]},
                     "source_id": f"fichiers partagés {n}", "endpoint": _shared_name(shared, n, extraction)})
    for extraction in (case.read_applications() or {}).get("extractions") or []:
        for it in extraction["intervals"]:
            rows.append({**{c: it.get(c) for c in COLUMNS["extraction"]}, "source_id": f"application {it['n']}", "endpoint": it.get("display_name"), "of": {"app": it.get("app"), "scope": it.get("scope") or extraction.get("scope")}})
    for d in act.get("derived") or report.get("derived", []):
        detail = ", ".join(f"{op} : {n}" for op, n in (d.get("by_operation") or {}).items() if n)
        rows.append({
            "source_id": f"{d['label']} (dérivé de l'UAL)",
            "status": "dérivé",
            "api_used": None,
            "endpoint": None,
            "from_utc": None,
            "to_utc": None,
            "event_count": d.get("event_count"),
            "reason": d.get("reason") or detail or None,
        })
    from .results import decorated  # results lit, par periods, ce module

    return decorated(case, rows)


def audit_queries(case: Case) -> list[dict]:
    """Recherches Purview de la collecte puis de l'extraction d'activité, avec leur origine."""
    out = [dict(q, origin="collecte") for run in collection_runs(case.read_collection())
           for q in run.get("audit_queries") or []]
    out += [dict(q, origin="activité") for q in (case.read_activity() or {}).get("audit_queries") or []]
    out += [dict(q, origin="point d'entrée") for q in (case.read_entry() or {}).get("audit_queries") or []]
    out += [dict(q, origin="fichiers partagés") for q in (case.read_shared() or {}).get("audit_queries") or []]
    out += [dict(q, origin="applications") for q in (case.read_applications() or {}).get("audit_queries") or []]
    return out


_SEARCHES_OF = {"collecte": "", "activité": " de l'extraction d'activité", "point d'entrée": " du point d'entrée", "fichiers partagés": " des fichiers partagés",
                "applications": " des applications"}
_ORIGINS = {"collect": "collecte", "activity": "activité", "entry": "point d'entrée", "shared": "fichiers partagés", "applications": "applications"}


def _query_line(ps: Pseudonymizer, query_id: str | None, name: str | None, created: str | None, origin: str) -> str:
    return (f"- Recherche d'audit Purview{_SEARCHES_OF[origin]} {fmt(ps.token('guid', query_id) if query_id else None)} "
            f"« {fmt(name)} », créée (UTC) {fmt(created)}")


def status_label(status: str) -> str:
    from .exports import labels  # exports importe ce module

    return labels()["STATUS_LABELS"].get(status, status)


def _trace_lines(case: Case, ps: Pseudonymizer, running: Sequence[str] = ()) -> list[str]:
    """Lancements du dossier, pour l'en-tête de la copie du rapport d'extraction.

    Chaque lancement, le plus récent d'abord : son issue, sa connexion, son constat, ses recherches et ses résultats. Les
    recherches d'avant ce changement, dont le dossier ne dit pas le lancement, suivent.
    """
    lines, shown = [], set()
    for launch in launches.of(case, running):
        auth, missing = launch["auth"], launch["missing"]
        run = launch["item_key"].removeprefix(f"{launch['task']}-").removesuffix(".jsonl")
        mode = "sélection" if launch["label"].startswith(launches.MODES["select"]) else {"failed_only": "rattrapage", "resume": "reprise", "full": "collecte complète", "extend": "prolongation"}.get(
            launch["mode"], launch["label"][0].lower() + launch["label"][1:])
        lines.append(f"Lancement {run} ({mode}) :")
        lines.append(f"Issue : {launches.OUTCOMES[launch['outcome']]}" + (f" — {launch['reason']}" if launch["reason"] else "")
                     + f", début (UTC) {launch['started_utc']}, fin (UTC) {fmt(launch['finished_utc'])}")
        if launch["nothing_sent"]:
            lines.append(launches.NOTHING_SENT)
            continue
        if launch["task"] not in calls.TASKS:
            lines.append(f"Envoi : {launch['sent'] or launches.NOT_RECORDED}")
            continue
        if auth:
            account = ps.value("email", auth.get("account"))
            oid = ps.value("guid", auth.get("account_object_id"))
            lines.append(f"Connexion : compte {fmt(account)} (oid {fmt(oid)}), application {fmt(auth.get('client_id'))}, "
                         f"connexion interactive (UTC) {fmt(auth.get('interactive_login_utc'))}")
            lines.append(f"Permissions demandées : {fmt(auth.get('requested_scopes'))}")
            view = auth_scopes(auth)["granted_scopes"]
            granted = None if view is None else [
                g["scope"] + (" (déjà accordée dans le tenant)" if g["already_granted"] else "") for g in view]
            lines.append(f"Permissions du jeton (claim scp) : {fmt(granted)}")
        else:
            lines.append(f"Connexion : {launches.NOT_RECORDED if 'auth' in missing else NA}")
        changes = launch["tenant_changes"] or {}
        if changes:
            reason = f" — {changes['reason']}" if changes.get("reason") else ""
            lines.append(f"Créations dans le tenant, lancement {run} ({mode}) : {changes['status']}{reason}")
        elif launch["task"] != "collect":
            lines.append(f"Créations dans le tenant, lancement {run} ({mode}) : {launches.NO_CHANGES}")
        # Un lancement arrêté n'a pas de constat : ses recherches existent chez le client quand même.
        for q in launch["queries"]:
            shown.add(q["id"])
            lines.append(_query_line(ps, q["id"], q["name"], q["created_utc"], "point d'entrée" if entry_search({"display_name": q["name"]}) else _ORIGINS[launch["task"]]))
        lines += [f"- {text}" for text in launches.results(launch, status_label)]
        if "sources" in missing:
            lines.append(f"Résultat par source : {launches.NOT_RECORDED}")
        for item in changes.get("items") or []:
            event_id = ps.token("guid", item["audit_event_id"]) if item.get("audit_event_id") else None
            note = f" — {item['note']}" if item.get("note") else ""
            lines.append(f"- {item['activity']} (UTC) {fmt(item.get('activity_utc'))}, cible {fmt(item.get('target'))}, "
                         f"événement {fmt(event_id)}{note}")
    return lines + [_query_line(ps, q.get("id"), q.get("displayName"), q.get("created_utc"), q["origin"])
                    for q in audit_queries(case) if q.get("id") not in shown]


def journal_lines(view: dict | None) -> list[str]:
    """Ce que les journaux peuvent prouver, leurs périodes coupées, et la date des réglages."""
    if not view:
        return []
    periods = [f"{r['journal']} : {text}" for r in view["rows"] for text in journals.said_lines(r)]
    return [*(r["text"] for r in view["rows"]), *periods, journals.read_text(view)]


def license_lines(view: dict) -> list[str]:
    """Licences du compte, une ligne par plan, puis celles du tenant, pour la copie du rapport d'extraction (après les lancements).

    Noms de licence et de plan en clair (identifiants Microsoft, pas des données du
    client) ; un GUID affiché faute de nom passe par la seconde passe de llm_text.
    """
    lines = ["Licences du compte : aucune licence."] if view["no_license"] else []  # avant les anciens plans que Microsoft garde
    for r in view["rows"]:
        when = f"attribué le {r['assigned_utc']}" if r["assigned_utc"] else "date d'attribution non disponible"
        state = [t for t in (account.DISABLED if r["disabled"] else None, r["status"]) if t] or ["état non disponible"]
        lines.append(f"Licence du compte {fmt(r['license'])} : plan {fmt(r['plan'])}, service {fmt(r['service'])}, "
                     f"{', '.join(state)}, {when}")
    if view["reason"]:
        lines.append(f"Licences du compte : {view['reason']}")
    elif not lines:
        lines.append("Licences du compte : aucune licence.")
    lines += [f"Licence du tenant {r['license']} : {fmt(r['status'])}" for r in view["tenant"]]
    if view["tenant_reason"] and view["tenant_reason"] not in (view["reason"] or ""):
        lines.append(f"Licences du tenant : {view['tenant_reason']}")
    return lines


def tie_label(tie: str | None) -> str | None:
    """« DE ou FR » : affichage d'une égalité du vote de géolocalisation (règle de db.tie_display)."""
    return db.tie_display(tie)


def _with_ties(row: dict, pairs: tuple[tuple[str, str], ...]) -> dict:
    """Une valeur absente à cause d'une égalité affiche l'égalité ; absente sans égalité, elle reste None."""
    out = dict(row)
    for col, tie_col in pairs:
        if out.get(col) is None and out.get(tie_col):
            out[col] = tie_label(out[tie_col])
    return out


def get_rows(case: Case, table: str, session_keys: list[str] | None = None,
             event_ids: list[str] | None = None, cfg: Config | None = None,
             item_keys: list[str] | None = None, detail: dict | None = None, running: Sequence[str] = ()) -> list[dict]:
    """Lignes d'un tableau, restreintes aux lignes affichées si le front les précise. detail : détail des appels lu par
    calls.read ; running : tâches de ce serveur, pour les lancements."""
    if table == "sessions":
        rows = session_trail.with_late(case, db.sessions(case))  # countries porte déjà les égalités (« DE ou NL (1) »)
        if session_keys is not None:
            wanted = set(session_keys)
            rows = [r for r in rows if r["session_key"] in wanted]
    elif table == "signins":
        raised, who = db.rules_by_signin(case), identity.of(case)
        rows = [_with_ties(r, (("country_code", "country_tie"), ("asn", "asn_tie")))
                | {"flags": detections.signin_labels([*raised.get(r["raw_ref"], []), *identity.signin_flags(who, r)], r.get("risk_types"))} for r in db.signins_of(case)]
        if session_keys is not None:
            wanted = set(session_keys)
            rows = [r for r in rows if r["session_key"] in wanted]
        if event_ids is not None:
            wanted_ev = set(event_ids)
            rows = [r for r in rows if r["event_id"] in wanted_ev]
    elif table in synthesis.TABLES:
        rows = synthesis.written(synthesis.Synthesis(case).rows(table))
        if item_keys is not None:
            wanted_items = set(item_keys)
            rows = [r for r in rows if r["item_key"] in wanted_items]
    elif table == "extraction":
        from .results import filed

        rows = filed(extraction_rows(case))
    elif table == "launches":
        rows = [{**launches.flat(found, status_label), "launch": found} for found in launches.of(case, running)]
    elif table == "calls":
        rows = [r for r in calls.rows(detail or {"lines": []}) if item_keys is None or r["item_key"] in set(item_keys)]
    elif table == "activity":
        if cfg is None:
            raise ValueError("le tableau activity a besoin de la configuration (marges)")
        rows = activity.timeline(case, cfg)["rows"]
        if event_ids is not None:
            wanted_ev = set(event_ids)
            rows = [r for r in rows if r["event_id"] in wanted_ev]
    elif table in ACCOUNT_TABLES:
        if cfg is None:
            raise ValueError("la vue Compte a besoin de la configuration (marges des plages)")
        rows = account.view(case, cfg)[ACCOUNT_TABLES[table]]["rows"]
        if item_keys is not None:
            wanted_items = set(item_keys)
            rows = [r for r in rows if r["item_key"] in wanted_items]
    elif table == touched.TABLE:
        if cfg is None:
            raise ValueError("les personnes touchées ont besoin de la configuration (marges des plages)")
        rows = touched.rows(touched.view(case, cfg), item_keys)
    elif table == "timeline":
        if cfg is None:
            raise ValueError("la timeline a besoin de la configuration (marges des plages)")
        rows = timeline.view(case, cfg)["rows"]
        if item_keys is not None:
            wanted_items = set(item_keys)
            rows = [r for r in rows if r["item_key"] in wanted_items]
    elif table == "entra_audit":
        rows = db.query(case, "SELECT * FROM entra_audit ORDER BY ts_utc, id")
        if event_ids is not None:
            wanted_ev = set(event_ids)
            rows = [r for r in rows if r["id"] in wanted_ev]
        if cfg is not None:
            rows = account.placed_audit(case, rows, account.context_of(case, cfg))
        if (who := identity.of(case)).previous:  # aucune colonne libre : la mention suit la raison
            records = RawRecords(case)
            rows = [{**r, "result_reason": identity.mentioned(r["result_reason"], who.entra_mention(records.get(r["raw_ref"]) or {}))} for r in rows]
    elif table in ENTRY_TABLES:
        if cfg is None:
            raise ValueError("le point d'entrée a besoin de la configuration (fenêtre)")
        rows = entry.view(case, cfg)["sections"][ENTRY_TABLES[table]]["rows"]
        if item_keys is not None:  # la copie LLM ne porte que les lignes affichées
            wanted_items = set(item_keys)
            rows = [r for r in rows if shown_key(r) in wanted_items or r["item_key"] in wanted_items]
    elif table in EXFILTRATION_TABLES or table == "exfiltration_shared":
        if cfg is None:
            raise ValueError("l'onglet Exfiltration a besoin de la configuration (marges des plages)")
        if table == "exfiltration_shared":
            rows = exfiltration.view(case, cfg, ["sharing"])["sharing"]["shared_rows"]
        else:
            name = EXFILTRATION_TABLES[table]
            rows = exfiltration.view(case, cfg, [name])[name]["rows"]
        if item_keys is not None:
            wanted_items = set(item_keys)
            rows = [r for r in rows if r["item_key"] in wanted_items]
    elif table in (applications.EVENTS, applications.OTHERS):
        if cfg is None:
            raise ValueError("la vue Applications a besoin de la configuration (marges des plages)")
        rows = applications.table_rows(applications.view(case, cfg), table)
        if item_keys is not None:
            wanted_items = set(item_keys)
            rows = [r for r in rows if shown_key(r) in wanted_items]
    else:
        raise ValueError(f"tableau inconnu : {table}")
    cols = COLUMNS[table]
    # n_signins suit une ligne de session de la Timeline sans en être une colonne : le résumé de ses pays
    # en a besoin (countries.display).
    carried = [c for c in CARRIED if c not in cols]
    return [{c: r.get(c) for c in cols} | {c: r[c] for c in carried if c in r} for r in rows]


def shown_key(row: dict) -> str:
    """Clé d'une ligne affichée : row_key quand une ligne n'est qu'une partie de son élément (un message d'un
    accès de Mails lus), sinon item_key. Une clé d'élément reçue garde toutes ses lignes."""
    return row.get("row_key") or row["item_key"]


def fmt(value) -> str:
    if value is None or value == "":
        return NA
    if isinstance(value, bool):
        return "oui" if value else "non"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value) if value else ""
    return str(value)


def fmt_shown(column: str, value, total: int | None = None) -> str:
    """Valeur affichée (terminal, copie LLM) : comme fmt, un pays avec son nom. Le CSV garde les codes.
    total : nombre de connexions de la session, pour le résumé de ses pays (countries.display)."""
    text = fmt(detections.shown(value) if column == "flags" and value else value)
    return countries.display(text, total) if column in countries.COLUMNS else text


def _md_cell(value) -> str:
    """Cellule Markdown : les lignes d'un détail sont jointes par <br>."""
    return fmt(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", "").replace("\n", "<br>")


# Libellés des types du pseudonymiseur (anonymize.KINDS), dans l'en-tête de la copie et le web.
KIND_LABELS = {"email": "e-mails", "domain": "domaines", "ip": "IP", "guid": "identifiants", "person": "personnes",
               "group": "groupes", "phone": "téléphones", "host": "postes", "file": "noms de fichiers"}


def mask_sessions(ps: Pseudonymizer, cut: Sequence[str]) -> list[str]:
    """Phrases de readings.cut_lines en tête d'une copie : l'identifiant d'une session y a le jeton qu'il a dans les tableaux ; le nom d'une
    application reste lisible. Une adresse du compte, entre accents graves, y a celui des
    tableaux."""
    return [re.sub(r"`([^`\s]+@[^`\s]+)`", lambda m: f"`{ps.value('email', m[1])}`", re.sub(r"^Session (\S+)(?= du )", lambda m: f"Session {ps.value('session_key', m[1])}", line))
            for line in cut]


def _pseudonymized_line(keep: frozenset) -> str:
    """Valeurs pseudonymisées de la copie, sans les types laissés en clair (TENANT_n suit les domaines)."""
    tokens = []
    if "email" not in keep:
        tokens.append("USER_n@" + ("<domaine en clair>" if "domain" in keep else "DOMAIN_m"))
    tokens += [tok for kind, tok in (("domain", "DOMAIN_m"), ("domain", "TENANT_n"), ("ip", "IP_n"), ("guid", "ID_n"),
                                     ("person", "PERSON_n"), ("group", "GROUP_n"), ("group", "SITE_n"), ("phone", "PHONE_n"),
                                     ("host", "HOST_n"), ("file", "FILE_n")) if kind not in keep]
    return f"Valeurs pseudonymisées : {', '.join(tokens) if tokens else 'aucune'}. "


def word_line(keep: frozenset) -> str:
    """Ce qu'est WORD_n, dans l'en-tête d'une copie ; vide quand ces mots sont laissés en clair
   ."""
    return ("" if {"email", "person"} <= keep
            else "WORD_n : mot écrit dans une règle (adresse cherchée, destinataire ou groupe).")


# Pages UAL dont les membres et les conversations Teams, et les destinataires des commandes Exchange, sont relevés.
UAL_SOURCES = ("ual", "activity_ual", "entry_ual", "shared_ual", "ual_persistence", "ual_tenant", "application_ual")


def _raw_pages(case: Case, source_id: str, url_part: str | None = None):
    """Enregistrements des pages brutes d'une source, tous runs, dont l'URL contient url_part."""
    for f in sorted(case.read_manifest()["files"], key=lambda f: f["path"]):
        if not f["path"].startswith(f"raw/{source_id}/"):
            continue
        if url_part and url_part.lower() not in (f.get("url") or "").lower():
            continue
        for _, rec in tolerant_records(case, f["path"]):  # page illisible : relevée, ses noms manquent
            yield rec


def names_and_lost(case: Case) -> tuple[dict[str, list], list[dict]]:
    """case_names, et les pages illisibles où des noms n'ont pas pu être relevés."""
    with noting_unreadable() as lost:
        names = case_names(case)
    return names, lost


def names_lost_lines(lost: list[dict]) -> list[str]:
    """Avertissement d'une copie pour LLM faite sans ces pages : demande de confirmation, puis en-tête."""
    return [f"Fichier illisible : {f['file']} ({f['reason']}). Les noms qu'il contient ne sont pas relevés : "
            "ils peuvent rester en clair dans la copie." for f in lost]


def case_names(case: Case) -> dict[str, list]:
    """Noms, adresses et domaines relevés dans tout le dossier, pour la copie LLM
   . La règle des noms retenus est dans
    Pseudonymizer.learn."""
    persons, groups, hosts, emails, files = [], [], [], [], []

    def learn_field(name, value) -> None:
        """Destinataires et groupes d'un champ de règle : masqués dès la première copie, quel que soit le tableau
       . Un nom d'un seul mot n'est pas retenu."""
        kind = rule_field(name)
        if kind in (None, WORDS, PATTERNS) or not isinstance(value, (str, list)):
            return
        for found, address in rule_names(kind, value):
            (groups if kind == GROUP else persons).append(found)
            emails.append(address)
    for rec in _raw_pages(case, "signins"):
        persons.append(rec.get("userDisplayName"))
    for rec in (rec for source_id in ("entra_audit", "account_apps") for rec in _raw_pages(case, source_id)):
        for t in rec.get("targetResources") or []:
            if not isinstance(t, dict):
                continue
            kind = (t.get("type") or "").lower() if isinstance(t.get("type"), str) else ""
            if kind == "user":
                persons.append(t.get("displayName"))
                emails.append(t.get("userPrincipalName"))
            elif kind == "group":
                groups.append(t.get("displayName"))
            elif kind == "device":
                hosts.append(t.get("displayName"))
        hosts += security.device_names(rec)
        user = ((rec.get("initiatedBy") or {}).get("user") or {}) if isinstance(rec.get("initiatedBy"), dict) else {}
        if isinstance(user, dict):
            persons.append(user.get("displayName"))
            emails.append(user.get("userPrincipalName"))
    for source_id in UAL_SOURCES:
        for rec in _raw_pages(case, source_id):
            audit = ual_record(rec)["audit"]
            if not isinstance(audit, dict):
                continue
            hosts += security.device_names(audit)
            files += file_names.of_audit(audit)
            for m in audit.get("Members") or []:
                if isinstance(m, dict):
                    persons.append(m.get("DisplayName"))
                    emails.append(m.get("UPN"))
            for src in [audit, *(m for m in audit.get("Messages") or [] if isinstance(m, dict))]:
                groups += [src.get(k) for k in ("ChatName", "TeamName", "ChannelName")]
            for p in audit.get("Parameters") or []:
                if isinstance(p, dict):
                    learn_field(p.get("Name"), p.get("Value"))
            if source_id in ON_DEMAND:  # nom de la boîte, au bout du chemin interne que vise une commande Exchange
                persons += [str(audit.get(k) or "").split("\\")[0].rpartition("/")[2] for k in ("ObjectId", "ModifiedObjectResolvedName") if "/" in str(audit.get(k) or "")]
    for rec in _raw_pages(case, "account_oauth", "/appRoleAssignments"):
        principal_type = rec.get("principalType")
        principal_type = principal_type.lower() if isinstance(principal_type, str) else None
        if principal_type == "serviceprincipal":
            continue  # nom d'application : en clair
        (groups if principal_type == "group" else persons).append(rec.get("principalDisplayName"))
    # Destinataires des règles collectées et du transfert de la boîte : même jeton dans les copies de tableaux et du
    # JSON.
    for source_id in ("mailbox_rules", "mailbox_forwarding"):
        for rec in _raw_pages(case, source_id):
            files += file_names.of_rule(rec.items())
            for field_name, value in rec.items():
                learn_field(field_name, value)
    for rec in _raw_pages(case, "account_mfa"):
        hosts.append(rec.get("displayName"))
    for rel in ("/registeredDevices", "/ownedDevices"):
        for rec in _raw_pages(case, "account_devices", rel):
            hosts.append(rec.get("displayName"))
    domains, _ = account.tenant_photo(case)
    # Nom du client : domaines vérifiés de
    # la dernière photo réussie, sinon le domaine du dossier et celui de l'UPN ; nom de l'organisation.
    info = case.info
    client_domains = domains or [info.tenant, info.upn.rpartition("@")[2]]
    display = account.tenant_display_name(case)
    who = identity.of(case)
    # Un nom d'un seul mot n'est pas retenu, comme pour une personne : « compta » masquerait un mot courant partout.
    logins = {local for a in who.addresses if re.search(r"[^\W\d_]", local := a.partition("@")[0]) and re.search(r"[.\-_\d]", local)}
    return {"persons": persons, "groups": groups, "hosts": hosts, "emails": [*emails, *who.addresses], "logins": sorted(logins), "domains": domains or [],
            "client_domains": client_domains, "client_names": [display] if display else [], "files": files}


def same_account(case: Case, ps: Pseudonymizer, text: str) -> list[str]:
    """« USER_1, USER_4 et USER_7 désignent le même compte. », quand ce texte a plusieurs adresses du compte."""
    low = text.lower()
    found = {re.sub(r"^(USER_\d+)@.*", r"\1", shown) for a in identity.of(case).addresses if (shown := ps.address_as_written(a)) and shown.lower() in low}
    named = sorted(found, key=lambda t: (len(t), t))
    return [f"{', '.join(named[:-1])} et {named[-1]} désignent le même compte."] if len(named) > 1 else []


def may_stay_clear(keep: frozenset) -> str:
    """Ce que l'outil ne sait pas masquer."""
    return ("les noms de personne, de groupe ou d'appareil absents des champs relevés ou d'un seul "
            "mot (sauf un nom d'appareil qui contient un chiffre), "
            + ("" if "domain" in keep else
               "un nom du client collé à d'autres lettres ou absent des domaines et du nom de l'organisation, ")
            + ("" if "file" in keep else "un nom de dossier de moins de quatre lettres, ") + "et les téléphones sans indicatif international")


def context_lines(case: Case, ps: Pseudonymizer, what: str, n_rows: int, collecting: bool = False) -> list[str]:
    """En-tête de contexte d'une copie : le dossier, la période, ce qui est masqué et ce qui ne l'est pas.
    collecting : une collecte de ce dossier tourne dans ce serveur."""
    info = case.info
    tenant = ps.token("domain", info.tenant)
    user = ps.token("email", info.upn)
    # Période des connexions affichées ; avant toute collecte,
    # ce que dit case.json, sans deviner les dates d'une période maximale.
    period = case.collected_period()
    if period:
        start, end = period["from_utc"], period["to_utc"]
        if case.period_unfinished() and not collecting:  # bornes que l'outil a calculées, pas toutes lues
            start += "" if info.from_utc else f" (maximale ; {UNFINISHED})"
            end += "" if info.to_utc else f" (à la collecte ; {UNFINISHED})"
    else:
        start, end = info.from_utc or "maximale", info.to_utc or "à la collecte"
    client_clear = "domain" in ps.keep  # le nom du client suit la case « domaines »
    lines = [
        f"Contexte : {TOOL_SAID} ; {what}",
        f"Dossier : {info.case_id} (tenant {tenant}, utilisateur ciblé {user})",
        f"Période (UTC) : {start} → {end}",
        f"Lignes : {n_rows}",
        _pseudonymized_line(ps.keep)
        + "Pays, ASN, OS, navigateurs, applications, codes d'erreur et flags sont en clair. "
        + ("" if client_clear else
           "TENANT_n : nom du client (préfixe SharePoint, nom tiré d'un domaine du tenant ou nom de l'organisation), "
           "y compris dans un nom d'application. ")
        + f"Restent en clair : {may_stay_clear(ps.keep)}. "
        "Horodatages en UTC. « non disponible » : valeur absente de la source.",
    ]
    if words := word_line(ps.keep):
        lines.append(words)
    if ps.keep:
        lines.append("Laissés en clair à la demande de l'analyste : "
                     + ", ".join(KIND_LABELS[k] for k in KIND_LABELS if k in ps.keep))
    return lines


# Verdict dans une copie de tableau ; le terminal garde fmt.
COPY_VERDICTS = {True: "malveillant", False: "légitime", None: "pas encore jugé"}
COPY_SESSION_VERDICTS = {True: "malveillante", False: "non marquée malveillante", None: "non marquée malveillante"}


def _copy_value(table: str, column: str, value):
    """Valeur d'une cellule de copie avant sa mise en texte : verdict en toutes lettres ; étiquettes d'une connexion
    comme à l'écran ; raison d'un pré-marquage vide quand il n'y en a pas. Un tuple vide s'écrit cellule vide."""
    if column == "malicious":
        return (COPY_SESSION_VERDICTS if table == "sessions" else COPY_VERDICTS).get(value, value)
    if column == "reasons" and value is None:
        return ()
    if table == "extraction" and column == "status":
        return words.result(value)
    if column == "attribution":  # hors de toute plage, vide
        return words.attribution(value) if value else ()
    if column == "range_id" and table in PLACED and value is None:
        return ()
    if column == "flags":
        return detections.shown(value or [])
    return value


def table_lines(ps: Pseudonymizer, table: str, rows: list[dict], cols: list[str]) -> list[str]:
    """Tableau Markdown pseudonymisé, une ligne de texte par ligne.

    « non disponible » : valeur absente de la source ; une liste vide donne une cellule vide.
    """
    # Destinataires, groupes et mots d'adresse d'une règle sont masqués d'après leur champ, tant que le Détail le porte.
    anon = ps.rows([{c: details.map_fields(r.get(c), ps.field) if c == "detail" and r.get(c)
                     else ps.changes(r[c]) if c == "modified_properties" and r.get(c)
                     else applications.masked_address(ps, r[c]) if c == "address"
                     else _copy_value(table, c, r.get(c)) for c in cols} for r in rows], SCHEMAS.get(table))
    # Une opération a son nom français, puis son nom d'origine ; il se tire de la valeur déjà masquée.
    anon, cols = [words.named(r) for r in anon], words.with_names(table, cols)
    out = ["| " + " | ".join(words.mots()["attribution_titre"] if c == "attribution" else words.headers(table).get(c, c) for c in cols) + " |", "| " + " | ".join("---" for _ in cols) + " |"]
    # Seconde passe sur le texte final : rien d'identifiant ne doit subsister,
    # même dans une colonne au schéma inconnu. Elle relit les lignes du tableau cellule par
    # cellule, pour qu'un nom d'appareil ne soit jamais remplacé dans la colonne user_agent.
    # Les noms de pays s'écrivent après : un client nommé « France » ne masque pas le pays.
    # La cellule ne repasse pas par fmt : une liste vide, déjà écrite « », deviendrait « non disponible ».
    for row, r in zip(rows, anon):
        cells = (ps.text(_md_cell(r.get(c)), hosts=c != "user_agent", ips=c not in AGENT_COLUMNS,
                         device_lines=c == "detail", files=c not in FILELESS) for c in cols)
        out.append("| " + " | ".join(countries.display(cell, row.get("n_signins")) if c in countries.COLUMNS and cell
                                     else cell for c, cell in zip(cols, cells)) + " |")
    return out


def llm_text(case: Case, table: str, rows: list[dict], keep_clear=(), collecting: bool = False,
             notes: Sequence[str] = (), masked: Callable[[Pseudonymizer], list[str]] | None = None, cut: Sequence[str] = (),
             running: Sequence[str] = ()) -> str:
    """En-tête de contexte puis tableau Markdown, pseudonymisé sauf les types de keep_clear.

    notes : ce qui manque ou a changé dans les fichiers de ce tableau (losses.Losses.copy_lines), dit en tête.

    keep_clear : types de anonymize.KINDS laissés en clair ; ValueError pour un type inconnu.
    masked : lignes d'en-tête déjà masquées, chaque valeur d'après son type (synthesis.exclusion_lines).
    cut : recherches coupées par Microsoft (readings.cut_lines), avant tout le reste : sans elles, le LLM conclurait à une absence.
    """
    with table_lock(case.pseudonyms_path):
        ps = Pseudonymizer(case.pseudonyms_path, keep_clear)
        names, lost = names_and_lost(case)
        ps.learn(**names)
        lines = context_lines(case, ps, f"section « {SECTIONS[table]} »", len(rows), collecting)
        lines += [*names_lost_lines(lost), *notes]
        # Identifiants, comptes et filtres : masqués d'après leur champ, avant d'être réunis en texte.
        if table == "launches":
            rows = [launches.flat(r["launch"], status_label, lambda v: ps.token("guid", v)) for r in rows]
        elif table == "calls":
            rows = [calls.row(calls.masked(ps, r["call"])) for r in rows]
        body = table_lines(ps, table, rows, COLUMNS[table])
        if table == "extraction":
            lines += _trace_lines(case, ps, running)
            lines += journal_lines(journals.view(case))
            lines += license_lines(account.licenses(case))
        if table == "entry_leaks":
            lines.append(leaks.spec()["attribution"])
        head = "\n".join([*mask_sessions(ps, cut), ps.text("\n".join(lines)), *(masked(ps) if masked else []), *lookups.citations(case, rows)])
        head = "\n".join([head, *same_account(case, ps, "\n".join([head, *body]))])
        text = head + "\n\n" + "\n".join(body) + "\n"
        ps.save()
    return text
