"""« Résultat de chaque demande » : chaque lecture du dossier, dans les mots de « Demander des données ».

tables.extraction_rows garde ses lignes et leur nom interne ; decorated y ajoute la demande et ce qui a été cherché, et view la page qui le montre. Les
décomptes tirés de l'activité restent des lignes dans un fichier ; à l'écran, ils sont dans le détail de l'activité.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime

from . import applications, countries, db, periods, words
from . import sources as sources_mod
from .case import Case
from .collect import DATA_STATUSES
from .details import Dated, date_places, dated, when

DERIVED = "dérivé"
MESSAGE_TRACE = "message trace (point d'entrée)"
_NUMBERED = re.compile(r"(activité|session|point d'entrée|fichiers partagés|application) \d+")
_LINES = {"activité": "activity", "session": "sessions", "point d'entrée": "entry", "fichiers partagés": "shared", "application": "applications"}
SOUGHT = {
    "licenses": "Les licences du client", "account_user": "La fiche du compte", "signins": "Dans les connexions d'Entra", "entra_audit": "Dans l'audit Entra",
    "account_mfa": "Les méthodes MFA", "account_devices": "Les appareils du compte", "account_oauth": "Les applications autorisées", "account_apps": "Les noms des applications",
    "account_roles": "Les rôles du compte", "tenant_domains": "Les domaines du client", "mailbox_recipient": "Le type de la boîte", "mailbox_rules": "Les règles de la boîte",
    "mailbox_forwarding": "Le transfert de la boîte", "mailbox_permissions": "Les permissions de la boîte", "mailbox_audit": "Les réglages d'audit de la boîte",
    "ual_persistence": "Règles, transferts, délégations et mots de passe, dans l'audit unifié", "ual_tenant": "Coupures de l'audit et actions d'autres personnes, dans l'audit unifié",
}
# Page qui montre ce qu'une lecture a trouvé ; tenant_domains n'en a pas.
PAGES = {
    "signins": "sessions", "ual": "sessions", "licenses": "journaux", "mailbox_audit": "journaux", "account_user": "changements?onglet=fiche", "entra_audit": "changements?onglet=entra",
    "account_oauth": "applications", "account_apps": "applications", **{s: "changements" for s in ("account_mfa", "account_devices", "account_roles", "mailbox_recipient", "mailbox_rules",
                                                                                                 "mailbox_forwarding", "mailbox_permissions", "ual_persistence", "ual_tenant")},
    "activity": "actions", "sessions": "chronologie", "entry": "entree", "shared": "sorties", "applications": "applications",
}


class Namer:
    """Dit chaque lecture d'un dossier. Les sessions et les applications ne sont lues qu'une fois, si une ligne en parle."""

    def __init__(self, case: Case):
        self.case = case

    def _session(self, key: str) -> Dated | str:
        if not hasattr(self, "_sessions"):
            usable = self.case.db_path.exists() and not self.case.tool_problem(db.DB_FILE)
            self._sessions = {s["session_key"].lower(): s for s in db.sessions(self.case)} if usable else {}
        if not (s := self._sessions.get(key.lower())):
            return f"La session {key}"
        place = countries.display(s["countries"], s["n_signins"]) or countries.UNKNOWN
        return dated("Session du ", when(s["first_ts_utc"]), f", {place}, {s['top_ip'] or 'IP inconnue'}")

    def _app(self, app: str) -> str:
        if not hasattr(self, "_apps"):
            self._apps = {a.app_id: a.name for a in applications.known(self.case).apps}
        return self._apps.get(app) or app

    def said(self, source_id: str, of: dict | None = None) -> tuple[str, Dated | str]:
        """(demande, ce qui a été cherché). of : {"session"} ou {"app", "scope"} d'une recherche."""
        from .asks import LABELS  # asks lit, par periods, le module des tableaux
        from .lines import LINES

        of = of or {}
        if source_id == MESSAGE_TRACE:
            return LABELS["entry"], "Le suivi des messages lus et reçus"
        if m := _NUMBERED.fullmatch(source_id):
            line = _LINES[m[1]]
            what = {"activity": "Pendant l'attaque, dans l'audit unifié", "entry": "Avant l'attaque, dans l'audit unifié", "shared": "Ce que les autres ont ouvert, dans l'audit unifié"}.get(line)
            if line == "sessions":
                what = self._session(of["session"]) if of.get("session") else "Une session malveillante"
            elif line == "applications":
                scope = applications.SCOPE_LABELS.get(of.get("scope"))
                what = (self._app(of["app"]) if of.get("app") else "Une application") + (f", {scope}" if scope else "")
            return LABELS[line], what
        if source_id == "ual":  # sans P1, toutes les connexions en viennent
            entra = next((e for e in (self.case.read_collection() or {}).get("sources") or [] if e["source_id"] == "signins"), {})
            return LABELS["signins"], "Dans l'audit unifié, avant ce que garde Entra" if entra.get("status") in DATA_STATUSES and entra.get("api_used") != "fallback" else "Dans l'audit unifié"
        line = next((line for line, sids in LINES.items() if source_id in sids), None)
        if source_id in SOUGHT and line:
            return LABELS[line], SOUGHT[source_id]
        label = (sources_mod.load_sources()["sources"].get(source_id) or {}).get("label") or source_id  # ajoutée depuis, sans nom ici
        return LABELS.get(line) or label, label


def page_of(source_id: str) -> str | None:
    m = _NUMBERED.fullmatch(source_id)
    return PAGES.get("entry" if source_id == MESSAGE_TRACE else _LINES[m[1]] if m else source_id)


def decorated(case: Case, rows: list[dict]) -> list[dict]:
    """Les lignes, chacune avec sa demande (« request ») et ce qui a été cherché (« sought », un texte daté)."""
    namer, out = Namer(case), []
    for r in rows:
        if r["status"] == DERIVED:
            request, sought = "Activité pendant l'attaque", f"Décompte de l'activité lue : {r['source_id'].removesuffix(' (dérivé de l\'UAL)')}"
        else:
            request, sought = namer.said(r["source_id"], r.get("of"))
        out.append({**r, "request": request, "sought": sought})
    return out


def filed(rows: list[dict]) -> list[dict]:
    """Les mêmes pour un fichier ou une copie : la date de la session en toutes lettres."""
    return [{**r, "sought": str(periods.filed(r["sought"]))} for r in rows]


def view(rows: list[dict], derived: list[dict], now: datetime | None = None, plain: Callable[[str], dict] | None = None) -> list[dict]:
    """Pour l'écran : sans les décomptes, que l'activité porte, opération par opération ; page : où voir ce qui a été trouvé."""
    counts = [{"label": d["label"], "count": d.get("event_count"), "operations": [{"operation": op, "count": n} for op, n in (d.get("by_operation") or {}).items() if n], "reason": d.get("reason")}
              for d in derived]
    out = []
    for r in rows:
        if r["status"] == DERIVED:
            continue
        numbered = _NUMBERED.fullmatch(r["source_id"])
        out.append({**r, "result": words.result(r["status"]), "sought": {"text": str(r["sought"]), "dates": date_places(r["sought"])}, "page": page_of(r["source_id"]) if r.get("event_count") else None,
                    "counts": counts if numbered and numbered[1] == "activité" else []})
    return out
