"""« Droits chez le client » : ce que l'outil peut lire, avec quel droit et quel rôle, et ce qu'il laisse derrière lui.

Un droit ajouté à sources.yaml paraît ici sans autre changement. L'état se lit dans les lancements du dossier : les droits du jeton que Microsoft a rendu,
et les refus de ses sources. Rien n'est demandé au client, et rien ne se retire d'ici.
"""

from __future__ import annotations

from . import launches, readings, tables
from . import sources as sources_mod
from .auth import CONSENT_NOTE, RESERVED_SCOPES
from .case import Case
from .collect import DATA_STATUSES
from .config import GRAPH_CLI_CLIENT_ID

GRANTED, NEVER, REFUSED, FAILED = "Accordé", "Pas encore demandé", "Refusé", "Demandé, en échec"
ASK_CLIENT = "À vérifier avec le client"
EXCHANGE = "Exchange Online"
PURPOSES = {
    "LicenseAssignment.Read.All": "Savoir quelles licences a le client : elles disent quels journaux existent, et combien de temps Microsoft les garde",
    "AuditLog.Read.All": "Lire les connexions et l'audit Entra",
    "AuditLogsQuery.Read.All": "Chercher dans l'audit unifié : activité, persistance, effacement des traces, point d'entrée, fichiers partagés, applications",
    "UserAuthenticationMethod.Read.All": "Lire les méthodes MFA du compte",
    "Directory.Read.All": "Lire la fiche du compte, ses appareils, ses consentements, ses applications, ses rôles et les domaines du client",
    "openid": "Identifier le compte d'investigation. Ajouté par Microsoft à toute connexion",
    "profile": "Lire le nom du compte d'investigation. Ajouté par Microsoft à toute connexion",
    "offline_access": "Garder la connexion sans la redemander. Ajouté par Microsoft à toute connexion",
    EXCHANGE: "Lire la boîte, ses règles, ses transferts et ses réglages d'audit, et suivre les messages. L'outil ne lance que des commandes de lecture",
}
_SEARCHES = ("ual_persistence", "ual_tenant", "activity_ual", "entry_ual", "shared_ual", "application_ual")


def _roles(source_ids: list[str]) -> str:
    """Rôles que le compte doit avoir, d'après sources.yaml ; un rôle que l'outil ne sait pas nommer est à vérifier."""
    known, wanted = sources_mod.load_sources()["sources"], []
    for sid in source_ids:
        said = str((known.get(sid) or {}).get("role") or "unverified")
        if said.startswith("unverified"):
            continue
        # « View-Only Audit Logs | Audit Logs (Purview) » : le service se dit une fois, après.
        roles, _, where = said.partition(" (")
        wanted.append(([r.strip() for r in roles.split("|")], f", dans {where.rstrip(')')}" if where else ""))
    if not wanted:
        return ASK_CLIENT
    # Un rôle qui suffit à toutes les sources de ce droit ; à défaut, ceux de chacune.
    common = [r for r in wanted[0][0] if all(r in roles for roles, _ in wanted)]
    if common:
        return " ou ".join(common) + wanted[0][1]
    return " ; ".join(dict.fromkeys(" ou ".join(roles) + where for roles, where in wanted))


def _state(asked: bool, granted: bool, statuses: list[str]) -> str:
    if "denied_role" in statuses:
        return REFUSED
    if granted:
        return GRANTED
    return FAILED if asked else NEVER


def view(case: Case) -> dict:
    """{"rights": [{"scope", "purpose", "role", "state"}], "left": ce qui reste chez le client, "account": compte utilisé}."""
    runs = launches.of(case)
    entries = {e["source_id"]: e for e in (case.read_collection() or {}).get("sources") or []}
    searched = [i["status"] for run in runs[:1] if run["task"] in launches.EXTRACTIONS for i in run["intervals"] if i["status"]]
    token = next((run["auth_view"]["granted_scopes"] for run in runs if run["auth_view"] and run["auth_view"]["granted_scopes"] is not None), [])
    granted, asked = {s["scope"].lower() for s in token}, {s.lower() for run in runs for s in (run["auth"] or {}).get("requested_scopes") or []}
    out = []
    for spec in sources_mod.load_sources()["auth"]["graph_scopes"]:
        scope, uses = spec["scope"], spec["for"] if isinstance(spec["for"], list) else [spec["for"]]
        related = [*uses, *(_SEARCHES if "ual" in uses else ())]
        statuses = [entries[s]["status"] for s in related if s in entries] + (searched if "ual" in uses else [])
        out.append({"scope": scope, "purpose": PURPOSES.get(scope) or f"Lire : {', '.join(readings.LABELS.get(s, s) for s in uses)}", "role": _roles(uses),
                    "state": _state(scope.lower() in asked, scope.lower() in granted, statuses)})
    for scope in RESERVED_SCOPES:  # Microsoft ne les écrit pas toujours dans le jeton : ils viennent avec la connexion
        out.append({"scope": scope, "purpose": PURPOSES[scope], "role": "Aucun", "state": GRANTED if token else NEVER})
    box = [entries[s]["status"] for s in sources_mod.MAILBOX_SOURCES if s in entries and entries[s]["status"] != "not_requested"]
    out.append({"scope": EXCHANGE, "purpose": PURPOSES[EXCHANGE], "role": ASK_CLIENT, "state": REFUSED if "denied_role" in box else GRANTED if any(s in DATA_STATUSES for s in box) else FAILED if box else NEVER})
    changes = [i for run in runs for i in (run["tenant_changes"] or {}).get("items") or []]
    seen = list({(i.get("activity"), i.get("activity_utc"), i.get("target")): {k: i.get(k) for k in ("activity", "activity_utc", "target", "note")} for i in changes}.values())
    account = next((run["auth"].get("account") for run in runs if run["auth"] and run["auth"].get("account")), None)
    return {"rights": out, "account": account, "application": {"name": "Microsoft Graph Command Line Tools", "id": GRAPH_CLI_CLIENT_ID}, "connected": bool(token), "consent_note": CONSENT_NOTE,
            "left": {"searches": [{k: q.get(k) for k in ("id", "displayName", "created_utc", "result", "origin")} for q in tables.audit_queries(case)], "audit": seen}}
