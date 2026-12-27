"""Applications du compte : celles qu'il a autorisées ou utilisées, ce qu'Entra en dit, et ce qu'elles ont fait.

Tout est calculé à la lecture, sans requête ni écriture, sauf set_verdict. Une application est désignée par son identifiant public (app_id), le
même dans tous les tenants ; les consentements et les octrois ne donnent souvent que son identifiant d'objet, propre au client.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime
from functools import cached_property

from . import account, activity, app_events, db, exfiltration, identity, journals, parts, readings, session_trail
from . import names as names_mod
from . import sources as sources_mod
from .activity_parsers import detail as op_detail
from .app_events import DELETED, DISABLED, ENABLED, GRANTED, REMOVED, AppEvent
from .case import HELD, Case, ToolFileError, finished_entry, noting_held
from .collect import DATA_STATUSES, ON_DEMAND, UNREAD
from .config import Config
from .details import Dated, dated, dated_join, when
from .ipinfo import normalize_ip
from .normalize import ual_record, ual_session_id
from .raw_records import noting_unreadable, replay, tolerant_json, tolerant_records
from .timeutil import parse_utc, run_iso, run_order, to_iso, utcnow

SOURCE, RAW = "account_apps", "application_ual"
ALL, ACCOUNT = SCOPES = ("all", "account")  # portée d'une recherche : toutes les boîtes, ou ce compte seulement
SCOPE_LABELS = {ALL: "toutes les boîtes", ACCOUNT: "ce compte seulement"}
NA = "non disponible"
NO_IDENTIFIER = "Identifiant non lu : relire « État du compte » dans 1 Collecte."
NONE = "Aucune application."
NOT_READ = "Autorisation actuelle non lue."
NOT_IN_ENTRA = "Pas lue dans Entra : relire « État du compte » dans 1 Collecte."
JOURNAL_UNREAD = "Journal non lu."
ROLES_UNREAD = "Permissions d'application non lues."
NO_GRANT = "Aucune autorisation n'a été trouvée."
FOR_ANOTHER = "Autorisée par le compte pour un autre utilisateur le "  # il n'est pas nommé
UNKNOWN_DATE = "Date d'autorisation inconnue : elle a pu être autorisée après."
# Ce que la page dit de ce qu'elle n'a pas lu.
NEVER_SEARCHED = "Pas cherchée : seuls les événements déjà dans le dossier sont montrés."
OTHERS_UNSEARCHED = "Autres boîtes : pas cherchées."
NO_MAIL_READ, NO_OTHER = "Aucune lecture de mail trouvée", "Aucune autre boîte"  # suivi de la période lue, si ce n'est pas toute celle du dossier
PROVES_NOTHING = "Cela ne prouve pas qu'il n'y en a pas eu : Microsoft n'écrit pas toujours quelle application a lu, notamment en IMAP."


def by_microsoft(tenant: str | None) -> bool:
    """Tenants que la règle « Consentement à une application non vérifiée d'un autre tenant » exclut déjà."""
    known = next(r for r in account.load_rules() if r["type"] == "unverified_foreign_app")["excluded_owner_tenants"]
    return bool(tenant) and str(tenant).lower() in {t.lower() for t in known}


@dataclass
class App:
    app_id: str | None = None
    object_ids: set[str] = field(default_factory=set)
    names: dict[int, str] = field(default_factory=dict)  # rang de la source → nom ; le plus petit rang l'emporte
    grants: dict[str, dict] = field(default_factory=dict)  # consentements de l'état du compte, de toutes ses lectures
    granted_now: set[str] = field(default_factory=set)  # ceux de la dernière
    events: dict[str, AppEvent] = field(default_factory=dict)
    listed_events: set[str] = field(default_factory=set)  # ceux des journaux du compte, que 4 Compte montre
    foreign: set[str] = field(default_factory=set)  # autorisations et retraits qui ne valent que pour un autre utilisateur
    for_another: str | None = None  # dernière autorisation que le compte n'a donnée qu'à un autre utilisateur
    authorized: bool = False
    owner: str | None = None
    publisher: dict | None = None  # account._client_app
    signins: int = 0
    first_signin: str | None = None  # connexions réussies
    used_signin: str | None = None  # la dernière
    read: dict[str, tuple[str, dict, list[dict]]] = field(default_factory=dict)  # ce qu'Entra en a dit : {quoi: (lancement, en-tête, éléments)}
    others: int = 0
    by_signins: str | None = None  # propriétaire que les connexions donnent

    @property
    def object_id(self) -> str | None:
        return min(self.object_ids, default=None)

    @property
    def key(self) -> str:
        return f"app:{self.app_id or self.object_id}"

    @property
    def name(self) -> str:
        return self.names[min(self.names)] if self.names else self.app_id or self.object_id or NA

    @property
    def listed(self) -> bool:
        return self.authorized or (self.used_signin or self.for_another) is not None and not by_microsoft(self.owner)

    def take(self, other: App) -> None:
        self.app_id = self.app_id or other.app_id
        self.object_ids |= other.object_ids
        self.names = {**other.names, **self.names}
        self.events.update(other.events)
        self.listed_events |= other.listed_events

    @cached_property
    def changes(self) -> set[str]:
        return app_events.changes(self.events.values())

    def of_kind(self, *kinds: str, whole: bool = False) -> list[AppEvent]:
        """Événements de ces sortes, dans l'ordre ; une portée modifiée n'est ni une autorisation ni un retrait. whole : même ceux qui ne valent que
        pour un autre utilisateur."""
        return sorted((e for e in self.events.values() if e.kind in kinds and e.key not in self.changes and (whole or e.key not in self.foreign)), key=lambda e: e.ts)

    def settle(self, mine: Collection[str], by_the_account: Callable[[AppEvent], bool]) -> None:
        """Pour qui vaut chaque autorisation et chaque retrait : le bénéficiaire nommé ; sinon celui du consentement de même corrélation, s'il n'y
        en a qu'un ; sinon qui l'a fait. mine : identifiants du compte ; vide, un bénéficiaire ne se compare à rien, et c'est qui l'a fait."""
        everyone = "tous"
        named: dict[str, set[str]] = {}
        for e in self.events.values():
            if e.consent and e.corr and (who := everyone if e.everyone else e.principal):
                named.setdefault(e.corr, set()).add(who)

        def counts(e: AppEvent) -> bool:
            shared = named.get(e.corr or "") or set()
            who = everyone if e.everyone else e.principal or (next(iter(shared)) if len(shared) == 1 else None)
            return who == everyone or (who in mine if who and mine else by_the_account(e))
        self.foreign = {e.key for e in self.events.values() if e.permission and not counts(e)}
        given = [e for k in self.listed_events if (e := self.events[k]).kind == GRANTED and by_the_account(e)]
        self.authorized |= any(e.key not in self.foreign for e in given)
        others = sorted((e for e in given if e.key in self.foreign and e.key not in self.changes), key=lambda e: e.ts)
        # Le consentement et son octroi sont une seule autorisation : l'heure du premier des deux.
        self.for_another = next((e.ts for e in others if e is others[-1] or e.corr and e.corr == others[-1].corr), None)

    @property
    def authorized_utc(self) -> str | None:
        """Début de l'autorisation en cours, ou de la dernière."""
        return self._since(self.of_kind(GRANTED), self.of_kind(REMOVED, DELETED))

    @staticmethod
    def _since(granted: list[AppEvent], removed: list[AppEvent]) -> str | None:
        if not granted:
            return None
        before = max((r.ts for r in removed if r.ts < granted[-1].ts), default="")
        return next(g.ts for g in granted if g.ts > before)

    @property
    def permissions(self) -> list[str]:
        """Celles d'aujourd'hui quand Entra les a dites, sinon toutes celles que les journaux et l'état du compte ont données."""
        if "grants" in self.read and self.read["grants"][2]:
            found = [g.get("scope") or "" for g in self.read["grants"][2]]
        else:
            found = [g.get("scope") or "" for i, g in self.grants.items() if not self.granted_now or i in self.granted_now]
            found += [" ".join(e.permissions) for e in self.of_kind(GRANTED, whole=True)] if not found else []
        return list(dict.fromkeys(p for text in found for p in text.split()))


class Known:
    """Toutes les applications que le dossier connaît, lues une fois."""

    def __init__(self, case: Case):
        self.case, self.apps = case, []
        self.who = identity.of(case)
        self.apis: dict[str, dict] = {}  # API → ses rôles d'application
        self.partial = False  # un fichier n'a pas pu être lu : il a pu cacher une application
        self._entra()
        self._state()
        self._journals()
        self._signins()

    def _app(self, app_id: str | None, object_id: str | None) -> App:
        app_id, object_id = (str(v).lower() if v else None for v in (app_id, object_id))
        found = [a for a in self.apps if app_id and a.app_id == app_id or object_id and object_id in a.object_ids]
        app = found[0] if found else App()
        for other in found[1:]:
            app.take(other)
            self.apps.remove(other)
        if not found:
            self.apps.append(app)
        app.app_id = app.app_id or app_id
        if object_id:
            app.object_ids.add(object_id)
        return app

    def _entra(self) -> None:
        """Pages d'account_apps : la dernière de chaque sorte, et tous les événements, que Microsoft a pu effacer depuis."""
        for rel in sorted(self.case.pages(SOURCE), key=lambda r: run_order(r.split("/")[2])):
            data = tolerant_json(self.case, rel)
            head = data.get("m365_investigator") if isinstance(data, dict) else None
            if not head:
                continue
            run, what, items = rel.split("/")[2], head["what"], data.get("value") or []
            if what == "api":
                self.apis.update({i["id"]: i for i in items if i.get("id")})
            elif what == "journal":
                for e in filter(None, map(app_events.of_entra, items)):
                    self._app(e.app_id, e.object_id).events.setdefault(e.key, e)
                for app_id in [head["app_id"]] if head["app_id"] else head.get("apps") or []:
                    self._app(app_id, None).read["journal des permissions" if head["app_id"] is None else what] = (run, head, items)
            else:
                sp = items[0] if what == "fiche" and items else {}
                app = self._app(head["app_id"], sp.get("id") or head.get("object_id"))
                app.read[what] = (run, head, items)
                if sp:
                    app.names[0] = sp.get("displayName") or app.names.get(0) or ""
                    app.names = {k: v for k, v in app.names.items() if v}
                    app.publisher, app.owner = account._client_app(sp), str(sp.get("appOwnerOrganizationId") or "").lower() or None
                if what == "grants":
                    app.others = head["others"]
                    app.authorized |= any(str(g.get("principalId") or "").lower() in self.who.ids for g in items)

    def _state(self) -> None:
        """Consentements de l'état du compte, et la fiche de l'application que chacun autorise."""
        photos = account._photos(self.case, "account_oauth")
        for n, (_, pages) in enumerate(photos):
            grants = [rec for rec, _, _ in account._records(pages, "/oauth2PermissionGrants")]
            sps = {str(o.get("id")).lower(): o for o in account._objects(pages, "/servicePrincipals/")}
            for g in grants:
                sp = sps.get(str(g.get("clientId")).lower()) or {}
                app = self._app(sp.get("appId"), g.get("clientId"))
                app.authorized = True
                app.grants[f"grant:{g.get('id')}"] = g
                if n == len(photos) - 1:
                    app.granted_now.add(f"grant:{g.get('id')}")
                if sp:
                    app.names[1] = sp.get("displayName") or app.names.get(1) or app.name
                    app.publisher = app.publisher or account._client_app(sp)
                    app.owner = app.owner or str(sp.get("appOwnerOrganizationId") or "").lower() or None

    def _journals(self) -> None:
        """Audit Entra et audit unifié du dossier : ce que le compte a fait ou subi."""
        found = [app_events.of_entra(rec) for rel in db.audit_pages(self.case) for _, rec in tolerant_records(self.case, rel)
                 if app_events.followed(rec.get("activityDisplayName"))]
        names = ", ".join(f"'{n}'" for n in app_events.operation_names())
        for r in activity._query(self.case, f"SELECT * FROM activity_ual WHERE lower(rtrim(trim(operation), '.')) IN ({names})"):
            found.append(app_events.of_unified({"id": r["id"], "operation": r["operation"], "createdDateTime": r["ts_utc"], "userPrincipalName": r["upn"],
                                                "auditData": r["audit_data"]}, r["raw_ref"]))
        for rel in (rel for s in ON_DEMAND for rel in self.case.pages(s)):
            found += [app_events.of_unified(rec, f"{rel}#{i}") for i, rec in tolerant_records(self.case, rel) if app_events.followed(ual_record(rec)["operation"])]
        # Un consentement donne les deux identifiants : lu d'abord, il nomme l'application d'un octroi.
        for e in sorted(filter(None, found), key=lambda e: not e.consent):
            app = self._app(e.app_id, e.object_id)
            kept = app.events.setdefault(e.key, e)
            if e.sessions and not kept.sessions:  # le journal d'une application, lu en v1.0, n'a pas la session
                app.events[e.key] = replace(kept, sessions=e.sessions)
            app.listed_events.add(e.key)
            if e.name and e.consent:
                app.names.setdefault(2, e.name)
        # Sans la fiche du compte, son identifiant est celui que ses propres événements lui donnent.
        mine = self.who.ids if self.who.ids else {e.actor_id for a in self.apps for e in a.events.values() if e.actor_id and self.by_the_account(e)}
        for app in self.apps:
            app.settle(mine, self.by_the_account)

    def by_the_account(self, e: AppEvent) -> bool:
        return self.who.is_account(e.actor, e.actor_id)

    def _signins(self) -> None:
        for r in activity._query(self.case, "SELECT app_id, max(app_owner) AS owner, max(CASE WHEN source <> 'ual' THEN app END) AS name, count(*) AS n, "
                                            "min(CASE WHEN success THEN ts_utc END) AS first, max(CASE WHEN success THEN ts_utc END) AS last FROM signins WHERE app_id IS NOT NULL GROUP BY app_id ORDER BY app_id"):
            app = self._app(r["app_id"], None)
            app.signins, app.first_signin, app.used_signin = r["n"], r["first"], r["last"]
            app.owner = app.owner or r["owner"]
            app.by_signins = r["owner"]
            if r["name"]:
                app.names.setdefault(3, r["name"])


_READ: dict[str, tuple[tuple, object, Known]] = {}  # dossier → (date et taille de ses fichiers, ce que la lecture a rencontré, applications)


def known(case: Case) -> Known:
    """Applications du dossier ; relues quand un de ses fichiers a changé."""
    def stamp(path):
        try:
            st = path.stat()
            return st.st_mtime_ns, st.st_size
        except OSError:
            return None
    key = str(case.root)
    now = tuple(stamp(p) for p in (case.manifest_path, case.db_path, case.collection_path, case.applications_path))
    if (kept := _READ.get(key)) is None or kept[0] != now or kept[1]:
        with noting_unreadable() as noted, noting_held() as held:
            found = Known(case)
        found.partial = bool(noted or held)
        kept = _READ[key] = (now, noted, found)
        if held:  # rendu depuis, rien dans le dossier ne le dirait : l'ouverture suivante relit tout
            del _READ[key]
    replay(kept[1])
    return kept[2]


def names(case: Case) -> frozenset[str]:
    """Noms de toutes les applications que le dossier connaît, sans la casse. Base occupée, aucun : une copie masque alors un nom de trop."""
    try:
        found = known(case).apps
    except ToolFileError:
        return frozenset()
    return frozenset(name.strip().casefold() for app in found for name in app.names.values() if name.strip())


def listed(case: Case) -> list[App]:
    return sorted((a for a in known(case).apps if a.listed), key=lambda a: (a.name.casefold(), a.key))


def to_read(case: Case) -> list[App]:
    """Applications à demander à Entra : celles de la liste, et celles dont les connexions ne disent pas à qui elles sont."""
    found = [a for a in known(case).apps if a.authorized or a.for_another or a.used_signin and not by_microsoft(a.by_signins)]
    return sorted((a for a in found if a.app_id or a.object_id), key=lambda a: (a.name.casefold(), a.key))


# --- La recherche d'une application ------------------------------------------------------------------------------------------------------

def _report(case: Case) -> dict:
    return case.read_applications() or {}


def intervals(case: Case, app_id: str | None) -> list[dict]:
    """Recherches de cette application, dans l'ordre."""
    return [i for e in _report(case).get("extractions") or [] for i in e["intervals"] if app_id and i["app"] == app_id]


def covered(case: Case, app_id: str | None, scope: str, name: str | None = None) -> list[parts.Interval]:
    """Périodes déjà cherchées ; toutes les boîtes valent aussi pour ce compte, sous tous ses noms, et pas l'inverse. name : le compte de base par
    défaut."""
    def of(report: dict, s: str) -> list[dict]:
        return ((report.get("covered_apps") or {}).get(app_id or "") or {}).get(s) or []
    report = _report(case)
    mine = [] if scope == ALL else of(names_mod.view(report, name or identity.of(case).base, case.info.upn), ACCOUNT)
    return names_mod.spans([*of(report, ALL), *mine])


def todo(case: Case, app_id: str, scope: str, asked: list[str] | None = None) -> list[tuple[str, str, list[str] | None]]:
    """[(début, fin, noms)] de ce qui reste à chercher ; sans noms sur toutes les boîtes, dont la recherche n'est pas limitée au compte."""
    if not (period := case.collected_period()):
        return []
    whole = parse_utc(period["from_utc"]), parse_utc(period["to_utc"])
    if scope == ALL:
        return [(a, b, None) for a, b in parts.after(whole, covered(case, app_id, ALL))]
    left = {n: [(parse_utc(a), parse_utc(b)) for a, b in parts.after(whole, covered(case, app_id, scope, n))] for n in asked or [identity.of(case).base]}
    return [(to_iso(a), to_iso(b), who) for a, b, who in names_mod.split(left)]


def last_scope(case: Case, app_id: str | None) -> str | None:
    return next((i["scope"] for i in reversed(intervals(case, app_id))), None)


# --- Ce qu'il en reste à lire ------------------------------------------------------

_SINCE = re.compile(r"données disponibles depuis (\S+?Z)")  # phrase de collect.py : ce que Microsoft avait encore


def _span(i: dict) -> parts.Interval:
    return parse_utc(i["from_utc"]), parse_utc(i["to_utc"])


def _shared(a: parts.Interval, spans: Iterable[parts.Interval]) -> list[parts.Interval]:
    return [(max(a[0], c), min(a[1], d)) for c, d in spans if max(a[0], c) < min(a[1], d)]


def _period(case: Case) -> parts.Interval | None:
    return _span(found) if (found := case.collected_period()) else None


def _done(i: dict) -> bool:
    return i["status"] in DATA_STATUSES


def _serves(i: dict, scope: str) -> bool:
    """La recherche dit quelque chose de cette portée : sur toutes les boîtes, elle vaut aussi pour ce compte."""
    return i["scope"] == ALL or scope == ACCOUNT


@dataclass
class Left:
    """Ce que la période du dossier a et qu'aucune recherche de cette portée n'a lu : never, jamais demandé ; failed, avec la raison du dernier
    échec."""
    never: list[parts.Interval]
    failed: list[tuple[parts.Interval, str]]


def left(case: Case, app_id: str | None, scope: str) -> Left:
    if (period := _period(case)) is None:
        return Left([], [])
    never, out = parts.outside(period, covered(case, app_id, scope)), []
    for i in reversed(intervals(case, app_id)):  # le dernier essai d'abord
        if _done(i) or not _serves(i, scope):
            continue
        out += [(piece, (i.get("reason") or "raison non disponible").strip().rstrip(".")) for piece in _shared(_span(i), never)]
        never = [rest for gap in never for rest in parts.outside(gap, _shared(gap, [_span(i)]))]
    return Left(never, sorted(out))


def _since(i: dict) -> datetime | None:
    """Date depuis laquelle Microsoft avait encore des données, quand il n'avait plus le début de cette recherche."""
    found = _SINCE.search(i.get("reason") or "")
    return at if found and (at := parse_utc(found[1])) > _span(i)[0] else None


def _really_read(case: Case, app_id: str | None, scope: str) -> list[parts.Interval]:
    """Périodes lues, sans ce que Microsoft n'avait plus."""
    if (period := _period(case)) is None:
        return []
    found = [(max(a, _since(i) or a), b) for i in intervals(case, app_id) if _done(i) and _serves(i, scope) for a, b in [_span(i)]]
    return parts.union([piece for a, b in found if a < b for piece in _shared(period, [(a, b)])])


def failed(case: Case, app_id: str) -> bool:
    """Une période en échec reste à faire, même si une recherche plus récente a réussi."""
    return any(left(case, app_id, scope).failed for scope in SCOPES)


def failed_apps(case: Case) -> list[str]:
    """Celles de la liste : une application qui en est sortie ne se relance plus."""
    tried = dict.fromkeys(i["app"] for e in _report(case).get("extractions") or [] for i in e["intervals"] if not _done(i))
    return [a for a in tried if a in {app.app_id for app in listed(case)} and failed(case, a)] if tried else []


def _searching(case: Case) -> bool:
    lock = case.lock_state()
    return lock is not None and lock.kind == HELD and lock.task == "applications"


def wanted_scope(case: Case, app_id: str | None) -> str:
    """Portée que propose le menu de 3 Extraction : celle qui est en échec, toutes les boîtes d'abord, sinon la dernière demandée
   ."""
    return next((s for s in SCOPES if left(case, app_id, s).failed), None) or last_scope(case, app_id) or ALL


def search_state(case: Case, app: App) -> dict:
    """{"state", "text", "scope"} : jamais cherchée, cherchée, en cours, en échec ou arrêtée, telle qu'elle est maintenant."""
    asked = []  # recherches créées dont personne n'a lu le résultat, et que rien n'a remplacées
    for q in _report(case).get("audit_queries") or [] if app.app_id else ():
        request = q.get("request") or {}
        if q.get("result") == UNREAD and request.get("app") == app.app_id:
            scope = ALL if request.get("everyone") else ACCOUNT
            if parts.outside(_span(request), covered(case, app.app_id, scope)):
                asked.append(scope)
    if asked and _searching(case):
        return {"state": "running", "text": "en cours", "scope": asked[-1]}
    if app.app_id and failed(case, app.app_id):
        return {"state": "failed", "text": "en échec", "scope": wanted_scope(case, app.app_id)}
    if asked:
        return {"state": "stopped", "text": "arrêtée", "scope": asked[-1]}
    for scope in SCOPES:
        if spans := covered(case, app.app_id, scope):
            return {"state": "searched", "text": dated("cherchée ", _between(spans), f", {SCOPE_LABELS[scope]}"), "scope": scope}
    return {"state": "never", "text": "jamais cherchée", "scope": None}


def _between(spans: Iterable[parts.Interval]) -> Dated:
    return dated_join(" et ", [dated("du ", when(to_iso(a)), " au ", when(to_iso(b))) for a, b in spans])


def unread(case: Case, app_id: str) -> list[Dated | str]:
    """Une phrase par période que cette application n'a pas eue : pour ce compte, puis pour les seules autres boîtes, puis ce que Microsoft n'avait
    plus (lost). Rien pour une application jamais cherchée et sans échec : la page le dit autrement."""
    mine, all_boxes, searched = left(case, app_id, ACCOUNT), left(case, app_id, ALL), intervals(case, app_id)
    out: list[Dated | str] = [dated("Pas cherchée ", _between(mine.never), ".")] if searched and mine.never else []
    out += [dated("En échec ", _between([span]), f" : {why}.") for span, why in mine.failed]
    gone = [*mine.never, *(span for span, _ in mine.failed)]  # déjà dit, pour toutes les boîtes
    never = [rest for span in all_boxes.never for rest in parts.outside(span, _shared(span, gone))]
    failures = [(rest, why) for span, why in all_boxes.failed for rest in parts.outside(span, _shared(span, gone))]
    if never and not failures and not covered(case, app_id, ALL):
        out.append(OTHERS_UNSEARCHED)
    elif never:
        out.append(dated("Autres boîtes : pas cherchées ", _between(never), "."))
    out += [dated("Autres boîtes : en échec ", _between([span]), f" : {why}.") for span, why in failures]
    return list(dict.fromkeys(out + lost(case, app_id)))


def lost(case: Case, app_id: str) -> list[Dated]:
    """Une phrase par recherche dont Microsoft n'avait plus le début."""
    out = []
    for i in intervals(case, app_id):
        a, b = _span(i)
        if _done(i) and (since := _since(i)) and parts.outside((a, min(since, b)), _really_read(case, app_id, i["scope"])):
            out.append(dated("Du ", when(to_iso(a)), " au ", when(to_iso(b)), " : données disponibles depuis le ", when(to_iso(since)), " seulement."))
    return list(dict.fromkeys(out))


def _doubt(case: Case, app_id: str | None) -> str | None:
    """Raison d'une recherche coupée, ou que rien n'a pu contrôler, tant qu'une recherche entière de la même période ne l'a pas remplacée. Celle d'un
    échec est dite avec ce qui manque."""
    found = intervals(case, app_id)
    said = [f"{SCOPE_LABELS[i['scope']]} : {i['reason']}" if i["status"] == "incomplete" else i["reason"] for n, i in enumerate(found) if i.get("reason") and i["status"] in ("incomplete", "empty")
            and parts.outside(_span(i), [_span(j) for j in found[n + 1:] if _done(j) and j["status"] != "incomplete" and _serves(j, i["scope"])])]
    return "; ".join(dict.fromkeys(said)) or None


# --- Ce qu'est devenue l'autorisation ------------------------------------------------------------------------------------------------------------

def _disabled(app: App) -> list[Dated | str]:
    if "fiche" not in app.read or not (items := app.read["fiche"][2]):
        return []
    if str(items[0].get("disabledByMicrosoftStatus") or "NotDisabled").casefold() != "notdisabled":
        return ["Désactivée par Microsoft."]
    if items[0].get("accountEnabled") is not False:
        return []
    switches = app.of_kind(DISABLED, ENABLED)
    if switches and switches[-1].kind == DISABLED:
        return [dated("Désactivée le ", when(switches[-1].ts), ".")]
    return [dated("Désactivée au ", when(run_iso(app.read["fiche"][0])), ", date inconnue.")]


def _authorized(app: App, apis: dict[str, dict]) -> list[Dated | str]:
    # Autorisée pour les deux : la fiche ne parle que de l'autorisation du compte, ou de toute l'entreprise.
    another = [dated(FOR_ANOTHER, when(app.for_another), ".")] if app.for_another and not (app.authorized or app.of_kind(GRANTED)) else []
    if "grants" not in app.read:
        return [*another, NOT_READ]
    run, _, grants = app.read["grants"]
    at, out = when(run_iso(run)), []
    everyone = [g for g in grants if str(g.get("consentType") or "").casefold() == "allprincipals"]
    if len(everyone) < len(grants):
        out.append(dated("Encore autorisée au ", at, "."))
    if everyone:
        since = app._since([e for e in app.of_kind(GRANTED) if e.everyone and not e.app_only], [e for e in app.of_kind(REMOVED, DELETED) if e.everyone or e.kind == DELETED])
        out.append(dated("Encore autorisée pour toute l'entreprise au ", at, *((", depuis le ", when(since)) if since else ()), "."))
    if "roles" in app.read and (roles := app.read["roles"][2]):
        names = [next((r.get("value") for r in (apis.get(g.get("resourceId")) or {}).get("appRoles") or [] if r.get("id") == g.get("appRoleId")), None) or g.get("appRoleId") for g in roles]
        out.append(dated("Permissions d'application, sans utilisateur, au ", when(run_iso(app.read["roles"][0])), f" : {', '.join(dict.fromkeys(map(str, names)))}."))
    if not out:
        granted, gone = app.of_kind(GRANTED), app.of_kind(REMOVED, DELETED)
        if gone and (not granted or gone[-1].ts >= granted[-1].ts):
            out.append(dated("Retirée le ", when(gone[-1].ts), "."))
        elif app.authorized or granted:
            out.append(dated("Plus autorisée au ", at, ", date du retrait inconnue."))
        elif not another:
            out.append(NO_GRANT)
    if "fiche" in app.read and _roles_unread(app):
        out.append(ROLES_UNREAD)
    if "journal" not in app.read or "journal des permissions" not in app.read:
        out.append(JOURNAL_UNREAD)
    return [*another, *out]


def _roles_unread(app: App) -> bool:
    """Les autorisations ont été lues, et pas les permissions données à l'application elle-même, qui peut encore agir sans utilisateur. Une
    lecture plus ancienne et vide ne dit rien d'aujourd'hui ; une ancienne qui en a trouvé est montrée avec sa date."""
    if "roles" not in app.read:
        return True
    run, _, found = app.read["roles"]
    return not found and run_order(run) < run_order(app.read["grants"][0])


def authorization(app: App, apis: dict[str, dict]) -> list[Dated | str]:
    """Phrases sur l'autorisation du moment ; une application désactivée le dit d'abord."""
    if "fiche" in app.read and app.read["fiche"][1].get("missing"):
        return [dated("Introuvable chez le client au ", when(run_iso(app.read["fiche"][0])), ".")]
    out = [*_disabled(app), *_authorized(app, apis)]
    if app.others:
        out.append("Autorisée aussi par 1 autre utilisateur." if app.others == 1 else f"Autorisée aussi par {app.others} autres utilisateurs.")
    return out if "fiche" in app.read else [*out, NOT_IN_ENTRA]


# --- Verdict commun à l'application et à ses consentements --------------------------------------------------------------------------------------------

def groups(case: Case) -> list[set[str]]:
    """Clés qui ont toujours le même verdict : une application, ses consentements de l'état du compte, et ceux que ses journaux montrent."""
    out = []
    for app in known(case).apps:
        consents = {k for k in app.listed_events if app.events[k].kind == GRANTED and not app.events[k].app_only}
        out.append({*(f"app:{i}" for i in (app.app_id, *app.object_ids) if i), *app.grants, *consents})
    return out


def malicious(case: Case) -> dict[str, str]:
    """{identifiant: nom} des applications jugées malveillantes."""
    marks = account.verdicts(case)
    return {a.app_id: a.name for a in known(case).apps if a.app_id and marks.get(a.key) is True} if True in marks.values() else {}


# --- Ce que l'application a fait sur le compte -------------------------------------------------------------------------------------------------------------

def _rows(case: Case) -> Iterable[dict]:
    """Événements du compte que le dossier a, une fois chacun, quelle que soit la recherche : lignes de la forme d'activity_ual."""
    seen, who = set(), identity.of(case)
    for table in ("activity_ual", RAW):
        for r in activity._query(case, f"SELECT * FROM {table} ORDER BY ts_utc, id"):
            if (key := r["id"] or r["raw_ref"]) not in seen:
                seen.add(key)
                yield r
    for rel in (rel for s in (*ON_DEMAND, "entry_ual") for rel in case.pages(s)):
        for i, rec in tolerant_records(case, rel):
            u = ual_record(rec)
            if (key := u["id"] or f"{rel}#{i}") not in seen and who.did(u["audit"], u["upn"]):
                seen.add(key)
                yield {"id": u["id"], "ts_utc": u["ts_utc"], "operation": u["operation"], "upn": u["upn"], "client_ip": u["client_ip"],
                       "session_id": ual_session_id(u["audit"]), "audit_data": json.dumps(u["audit"], ensure_ascii=False), "raw_ref": f"{rel}#{i}"}


def events(case: Case, app_ids: Collection[str]) -> dict[str, list[dict]]:
    """{application: ses événements sur le compte}, sans les connexions."""
    out: dict[str, list[dict]] = {a: [] for a in app_ids}
    logins = session_trail.logins()
    for r in _rows(case) if out else ():
        text = (r["audit_data"] or "").lower()
        if r["operation"] in logins or not any(a in text for a in out):
            continue
        for app_id in set(app_events.authors(json.loads(r["audit_data"]))) & out.keys():
            out[app_id].append(r)
    return {a: sorted(rows, key=lambda r: (r["ts_utc"] or "", r["id"] or "")) for a, rows in out.items()}


def added(case: Case, names: dict[str, str]) -> list[dict]:
    """Événements des applications malveillantes que seule leur recherche a trouvés : ils entrent dans les autres pages."""
    if not names:
        return []
    seen, out = {r["id"] or r["raw_ref"] for r in activity._query(case, "SELECT id, raw_ref FROM activity_ual")}, []
    for r in activity._query(case, f"SELECT * FROM {RAW} ORDER BY ts_utc, id"):
        if r["app"] in names and (key := r["id"] or r["raw_ref"]) not in seen:
            seen.add(key)
            out.append(r)
    return out


def others(case: Case, app_id: str | None) -> list[dict]:
    """Autres boîtes et sites touchés : [{"kind", "address", "count", "first_utc", "last_utc"}], le plus touché d'abord."""
    found = (_report(case).get("others") or {}).get(app_id or "") or []
    return sorted(found, key=lambda o: (-o["count"], o["address"] or "\uffff"))


# --- Après la réaction du client ---------------------------------------------------------------------------------------------------------------------------------

def _done_to(case: Case, app: App, trails: session_trail.Trails) -> list[session_trail.Reaction]:
    """Désactivation, retrait et suppression de l'application, sans ce que l'attaquant a fait. Le même reçu deux fois, à la même minute, compte une
    fois : la session et l'IP de l'un ou de l'autre disent qui l'a fait."""
    attackers, same, out = activity.attacker_ips(activity.load_sessions(case)), {}, []
    later = identity.of(case).newcomers  # un autre compte, qui a reçu l'adresse après le renommage
    for e in (e for e in app.of_kind(DISABLED, REMOVED, DELETED) if e.actor_id not in later):
        same.setdefault((e.kind, e.ts[:16]), []).append(e)
    for (kind, _), found in same.items():
        mine = [e for e in found if known(case).by_the_account(e)]
        others = [e for e in found if e not in mine and (normalize_ip(e.ip) or e.ip) not in attackers]
        who, why = (session_trail.CLIENT, None) if others else (session_trail.ATTACKER, None) if not mine else trails.author(
            next((e.ip for e in mine if e.ip), None), trails.sessions_of([(e.ts, e.sessions, e.corr) for e in mine]))
        if who != session_trail.ATTACKER:
            out.append(session_trail.Reaction({DISABLED: "app_disabled", REMOVED: "app_removed", DELETED: "app_deleted"}[kind], found[0].ts, why))
    return out


def after_reactions(case: Case, app: App, rows: list[dict], trails: session_trail.Trails) -> list[Dated | str]:
    """Une phrase pour toutes les réactions antérieures à la première autorisation connue, puis une par autre réaction, d'après la dernière
    utilisation. Jamais autorisée, c'est sa première utilisation qui compte."""
    uses = sorted([r["ts_utc"] for r in rows if r["ts_utc"]] + [ts for ts in (app.first_signin, app.used_signin) if ts])
    last, whole = uses[-1] if uses else None, [i for i in intervals(case, app.app_id) if i["status"] in DATA_STATUSES and i["status"] != "incomplete"]
    granted = app.of_kind(GRANTED)
    undated = not granted and (app.authorized or any(str(g.get("consentType") or "").casefold() == "allprincipals" for g in (app.read["grants"][2] if "grants" in app.read else ())))
    start = granted[0].ts if granted else uses[0] if uses and not undated else None
    older = [r for r in trails.reactions if start and r.why is None and r.at <= parse_utc(start)]

    def gap(since: datetime) -> list:
        return [said] if not granted and (said := trails.maybe_older(since, start)) else []
    out = [dated_join(" ", [session_trail.after_all("Autorisée" if granted else "Application utilisée pour la première fois", start, older), *gap(older[0].at)])] if older else []
    done = _done_to(case, app, trails)
    for r in sorted((r for r in [*trails.reactions, *done] if r not in older), key=lambda r: r.ts):
        if r.why and start and r.at <= parse_utc(start) and r not in done:
            then = dated("Autorisée ensuite, le " if granted else "Application utilisée pour la première fois ensuite, le ", when(start), ".")
            out.append(session_trail.unsure(r, dated_join(" ", [then, *gap(r.at)]))[1])
        else:
            out.append(session_trail.said_after(r, last, any(i["to_utc"] > r.ts for i in whole), "Application").said)
    return [*out, UNKNOWN_DATE] if undated and trails.reactions else out


# --- Pages ------------------------------------------------------------------------------------------------------------------------------------------------------------------

def _publisher(app: App) -> str:
    if not app.publisher or app.publisher["verified"] is None:
        return NA
    return f"vérifié ({app.publisher['publisher'] or NA})" if app.publisher["verified"] else "non vérifié"


def _row(case: Case, app: App, verdicts: dict[str, bool], apis: dict[str, dict]) -> dict:
    judged_as, scope = verdicts.get(app.key), wanted_scope(case, app.app_id)
    return {"app_id": app.app_id, "item_key": app.key, "name": app.name, "publisher": _publisher(app), "permissions": app.permissions,
            "authorized_utc": app.authorized_utc, "authorized_text": None if app.authorized_utc else "date inconnue" if app.authorized else "aucune autorisation du compte",
            "signins": app.signins, "said": authorization(app, apis), "others": app.others, "search": search_state(case, app), "malicious": judged_as,
            "disabled": None if app.app_id else NO_IDENTIFIER, "checked": bool(app.app_id and judged_as is True and todo(case, app.app_id, scope))}


def rows(case: Case) -> list[dict]:
    """Lignes de la carte « Applications » de 3 Extraction."""
    verdicts, apis = account.verdicts(case), known(case).apis
    return [_row(case, app, verdicts, apis) for app in listed(case)]


def brief(case: Case, now: datetime | None = None) -> list[dict]:
    """Les mêmes lignes, dont la recherche est dite dans les mots de 1 Collecte."""
    from . import periods  # periods lit ce module

    found = rows(case)
    said = periods.apps_said(case, now or utcnow(), {"applications"} if _searching(case) else ()) if any(r["search"]["state"] != "never" for r in found) else {}
    return [{**r, "search": {**r["search"], "text": said[r["app_id"]]}} if said.get(r["app_id"]) else r for r in found]


def incomplete(case: Case) -> list[str]:
    """Sources de la liste qui n'ont pas été lues."""
    entries = {e["source_id"]: e for e in (case.read_collection() or {}).get("sources") or []}
    read = {"signins": case.signins_read(), **{s: finished_entry(entries.get(s)) is not None for s in ("entra_audit", "account_oauth")}}
    return [readings.LABELS[s] for s in ("account_oauth", "entra_audit", "signins") if not read[s]]


def _notes(case: Case, app_id: str | None, found: list[dict], touched: list[dict]) -> list[Dated | str]:
    """Jusqu'où la page a lu, quoi qu'ait donné la dernière recherche. Une absence n'est dite sans dates que si toute la période a été lue."""
    gaps = unread(case, app_id) if app_id else []
    if not covered(case, app_id, ACCOUNT):
        return gaps or [NEVER_SEARCHED]
    reads, period = set(exfiltration.spec()["sections"]["mails_read"]), _period(case)

    def none(what: str, scope: str) -> list[Dated]:
        read = _really_read(case, app_id, scope)
        return [dated(what, *((" ", _between(read)) if parts.outside(period, read) else ()), ".")] if read else []
    out = none(NO_OTHER, ALL) if not touched else []
    if not any(r["operation"] in reads for r in found):
        out += [dated(said, f" {PROVES_NOTHING}") for said in none(NO_MAIL_READ, ACCOUNT)]
    return [*gaps, *out]


# Tableaux de la page. Un événement que deux applications ont fait a une ligne dans chacune : row_key les distingue, item_key porte le verdict.
EVENTS, OTHERS = "applications_events", "applications_others"
EVENT_COLUMNS = ["application", "ts_utc", "operation", "detail", "ip", "actor", "range", "attribution", "malicious", "item_key", "raw_ref"]
OTHER_COLUMNS = ["application", "address", "count", "first_ts_utc", "last_ts_utc"]


def _event_row(r: dict, name: str, app_id: str, ctx: account.Context, marks: dict) -> dict:
    audit, key = json.loads(r["audit_data"] or "{}"), f"event:{r['id'] or r['raw_ref']}"
    event = {"kind": "activity", "item_key": key, "ts_utc": r["ts_utc"], "ip": r["client_ip"], "record": audit}
    return {"application": name, "ts_utc": r["ts_utc"], "operation": r["operation"], "detail": identity.mentioned(activity.folder_referral(op_detail(r["operation"], audit), r["operation"], audit), ctx.who.mention(audit, r["upn"])),
            "ip": r["client_ip"], "actor": r["upn"], "range": ctx.range_text(event), "attribution": ctx.attribution_of(event), "malicious": marks.get(key),
            "item_key": key, "row_key": f"{app_id}|{key}", "raw_ref": r["raw_ref"], "session_id": r["session_id"]}


UNPLACED = "boîte ou site inconnu"


def view(case: Case, cfg: Config, only: Collection[str] | None = None) -> dict:
    """4 Applications : {"apps": [ligne de rows, avec "reactions", "notes", "events", "touched"], "notice", "incomplete", "empty"}. only : ces
    identifiants seulement."""
    lines = [r for r in rows(case) if only is None or r["app_id"] in only]
    found = events(case, [r["app_id"] for r in lines if r["app_id"]])
    ctx = account.context_of(case, cfg)
    marks, trails, apps = account.verdicts(case), session_trail.Trails(case, cfg), {a.key: a for a in known(case).apps}
    for r in lines:
        mine, app = found.get(r["app_id"]) or [], apps[r["item_key"]]
        r["reactions"] = after_reactions(case, app, mine, trails)
        r["events"] = [_event_row(e, r["name"], r["app_id"], ctx, marks) for e in mine]
        r["touched"] = [{"application": r["name"], "address": o["address"] or UNPLACED, "count": o["count"], "first_ts_utc": o["first_utc"], "last_ts_utc": o["last_utc"],
                         "kind": o["kind"], **dict.fromkeys(("item_key", "row_key"), f"{r['app_id']}|other:{o['address'] or ''}")} for o in others(case, r["app_id"])]
        r["notes"] = _notes(case, r["app_id"], mine, r["touched"])
        r["reason"] = _doubt(case, r["app_id"])
    return {"apps": lines, **listing(case, lines), "notice": journals.notice(case, "searches", "applications", cfg) if lines else None}


def listing(case: Case, lines: list[dict]) -> dict:
    """Ce que vaut la liste : ses sources pas lues, et la phrase d'une liste vide."""
    unread = incomplete(case)
    return {"incomplete": unread, "incomplete_text": f"La liste peut être incomplète, pas lu : {', '.join(unread)}." if unread else None, "empty": None if lines or known(case).partial else NONE}


VERDICTS = {True: "malveillant", False: "légitime", None: "pas encore jugé"}


def card(r: dict) -> list[Dated | str]:
    """Fiche d'une application en phrases, pour une copie, un fichier ou le terminal : r est une ligne de view."""
    since = dated("Autorisée le : ", when(r["authorized_utc"])) if r["authorized_utc"] else f"Autorisée le : {r['authorized_text']}"
    return [f"Verdict : {VERDICTS[r['malicious']]}", f"Identifiant : {r['app_id'] or NA}", f"Éditeur : {r['publisher']}", f"Permissions : {', '.join(r['permissions']) or NA}",
            since, f"Connexions : {r['signins']}", dated("Recherche : ", r["search"]["text"]), *([r["disabled"]] if r["disabled"] else [])]


def sentences(r: dict) -> list[Dated | str]:
    """Ce que la page affirme de l'application, et ce qu'elle n'a pas lu."""
    return [*r["said"], *r["reactions"], *r["notes"], *([r["reason"]] if r["reason"] else [])]


def proven(lines: Iterable[Dated | str]) -> list[Dated | str]:
    """Applications autorisées par le compte, et ce que chacune a fait."""
    return [t for t in lines if t not in (NOT_READ, NOT_IN_ENTRA, JOURNAL_UNREAD, ROLES_UNREAD) and not t.endswith("non lu.")]


def touched_text(o: dict) -> Dated:
    """« 4 événements, du … au … » : ce qui est écrit d'une autre boîte ou d'un site."""
    span = (" du ", when(o["first_ts_utc"]), " au ", when(o["last_ts_utc"])) if o["first_ts_utc"] != o["last_ts_utc"] else (" le ", when(o["first_ts_utc"]))
    return dated(f"{o['count']} {'événement' if o['count'] == 1 else 'événements'},", *span)


def report_rows(case: Case, cfg: Config, whole: bool) -> list[dict]:
    """Tableau « Applications » du rapport : [{"application", "field", "value"}] des malveillantes ; address : boîte ou site que value nomme,
    pour le masquer. whole : dit aussi comment elles ont été cherchées."""
    names, out = malicious(case), []
    for r in view(case, cfg, names)["apps"] if names else ():
        def add(label: str, value: str, name: str = r["name"], **more) -> None:
            out.append({"application": name, "field": label, "value": value, **more})
        for line in card(r):
            label, _, value = journals.minutes(line).partition(" : ")
            if label != "Verdict" and (whole or label != "Recherche"):
                add(label, value)
        for line in proven([*r["said"], *r["reactions"]]):
            add("Constat", journals.minutes(line))
        for o in r["touched"]:
            add("Autre boîte ou site", f"{o['address']} : {journals.minutes(touched_text(o))}", address=o["address"])
    return out


def gap_lines(case: Case, shown: Collection[str]) -> tuple[list[str], list[str]]:
    """(ce qui manque au rapport, ce que Microsoft n'avait plus). shown : identifiants des événements qu'il a."""
    from . import periods  # periods lit ce module

    marks, out, kept = account.verdicts(case), [], []
    for app in (a for a in listed(case) if a.app_id):
        if marks.get(app.key) is True:
            gone = lost(case, app.app_id)
            said = [t for t in unread(case, app.app_id) if t not in gone] or ([] if covered(case, app.app_id, ACCOUNT) else ["Jamais cherchée."])
            head = f"{app.name} : application jugée malveillante, "
            for texts, where in ((said, out), (gone, kept)):
                where += [periods.Said(f"{head}{t[0].lower()}{t[1:]}", [(len(head) + a, len(head) + b, at) for a, b, at in t.dates]) for t in map(periods.filed, texts)]
        elif n := sum((r["id"] or r["raw_ref"]) not in shown for r in added(case, {app.app_id: app.name})):
            out.append(f"{app.name} : {n} {'événement trouvé' if n == 1 else 'événements trouvés'}, application pas jugée malveillante, {'absent' if n == 1 else 'absents'} du rapport.")
    return out, kept


def copy_lines(found: dict, keys: Collection[str] | None = None) -> list[str]:
    """Tête de la copie d'un tableau : la fiche de chaque application dont il a des lignes, de toutes s'il n'en a aucune. Sans elle, le LLM
    conclurait à une absence. found : view ; keys : row_key ou item_key des lignes."""
    named = {k.partition("|")[0] for k in keys or ()}
    out = [t for t in (found["incomplete_text"], found["empty"]) if t]
    for r in found["apps"]:
        if not named or r["app_id"] in named:
            out.append(f"Application {r['name']} : " + " ; ".join(journals.minutes(t) for t in card(r)) + ". " + " ".join(journals.minutes(t) for t in sentences(r)))
    return out


def table_rows(found: dict, table: str) -> list[dict]:
    """Lignes d'un des deux tableaux, toutes applications ensemble. found : view."""
    return [r for a in found["apps"] for r in a["events" if table == EVENTS else "touched"]]


def masked_address(ps, address: str) -> str:
    """Boîte ou site d'un autre, masqué : du site, le nom aussi, par le jeton qu'il a dans toute autre adresse."""
    if m := re.fullmatch(r"(https?://[^/]+/(?:sites|teams|personal)/)([^/]+)", address):
        return m[1] + (ps.onedrive_owner(m[2]) if m[1].endswith("/personal/") else ps.site(m[2]))
    return ps.value("email", address)


def waiting(case: Case) -> list[App]:
    """Applications cherchées et pas jugées."""
    marks = account.verdicts(case)
    return [a for a in listed(case) if a.app_id and a.key not in marks and any(covered(case, a.app_id, s) for s in SCOPES)]


def to_judge(case: Case) -> int:
    return len(waiting(case))


def plan(case: Case, wanted: Iterable[tuple[str, str]], asked: list[str] | None = None) -> list[dict]:
    """Recherches qui restent à faire : [{"app", "name_shown", "scope", "from_utc", "to_utc"}], avec « names » quand le compte y est cherché sous
    d'autres noms que l'adresse du dossier. asked : noms du lancement."""
    names = {a.app_id: a.name for a in listed(case) if a.app_id}
    return [{"app": app_id, "name_shown": names[app_id], "scope": scope, "from_utc": a, "to_utc": b,
             **({"names": who} if who and who != [case.info.upn] else {})} for app_id, scope in wanted for a, b, who in todo(case, app_id, scope, asked)]
