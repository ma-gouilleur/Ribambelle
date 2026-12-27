"""Collecte initiale (licences, sign-ins, audit Entra) et extraction de l'activité.

Ordre : licences d'abord (elles décident principal ou repli) et fiche du compte,
puis sign-ins par Graph, trois lectures à la fois, UAL restreinte aux connexions
si besoin, repli des sign-ins sur l'UAL, et audit Entra. Ensuite l'état du compte
(méthodes MFA, appareils, consentements, rôles). Dès la fiche lue, et à côté de
tout cela : l'état de la boîte par Exchange, et la création des recherches faites
sur demande, chacune lue dès qu'elle finit.
Puis le constat des créations dans le tenant (tenant_changes).
Chaque source est isolée : son échec est consigné dans collection.json et
n'arrête jamais les suivantes. collection.json est réécrit après chaque source,
ce qui sert aussi d'avancement au web : un arrêt ne perd rien de ce qui est fini. Une
source en échec garde sa dernière lecture finie (last_read), et une source coupée garde
son entrée d'avant.

L'UAL complète n'est jamais collectée ici : elle est extraite plus tard, sur
les plages des sessions malveillantes (ActivityExtractor, activity.json).
"""

from __future__ import annotations

import email.utils
import json
import re
import threading
import time
import urllib.parse
from collections.abc import Callable, Collection, Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, NamedTuple

from . import account_search, calls, exo_bridge, parts, tenant_search
from .auth import AuthError
from . import sources as sources_mod
from .case import FINISHED, Case, CaseError, CaseInfo, collection_chain, collection_runs, finished_entry, signins_finished
from .graph import TOO_MANY, AuditQueryUncertain, GraphClient, GraphError, SearchFailed, classify_error, is_license_error
from .normalize import guid_of, iter_page_records, ual_keys, ual_record
from .parallel import Aside, Brake, read_together
from .raw_records import tolerant_json
from .search_queue import CreationRefused, SearchQueue, Waiter, alone
from .stopping import StopSignal, TaskStopped
from .timeutil import day, iso_or_none, parse_utc, run_ts, to_iso, utcnow

if TYPE_CHECKING:
    from .identity import Identity

ProgressFn = Callable[[dict], None]
QUERIES = "/v1.0/security/auditLog/queries"


class Launch:
    """Ce que partagent les lectures simultanées d'un lancement : la session Exchange, une seule et une commande à la fois, les réglages d'audit,
    lus une fois, et la file des recherches Purview."""

    def __init__(self, exo_runner: Callable[[dict], Iterator[dict]] | None = None):
        self.exo_runner = exo_runner or exo_bridge.PowerShellSession()
        self.exchange, self.settings = threading.RLock(), threading.RLock()
        self.announced = False  # la fenêtre Exchange a été annoncée
        self.queue = SearchQueue()

    def close(self) -> None:
        if close := getattr(self.exo_runner, "close", None):
            close()


class _Own:
    """Ce qu'un Collector tient pour la source en cours : chaque thread lit la sienne."""

    def __init__(self, first: Callable[[Collector], object]):
        self.first = first

    def __set_name__(self, owner, name: str) -> None:
        self.name = name

    def __get__(self, of, owner=None):
        if of is None:
            return self
        mine = of._mine.__dict__
        if self.name not in mine:
            mine[self.name] = self.first(of)
        return mine[self.name]

    def __set__(self, of, value) -> None:
        of._mine.__dict__[self.name] = value


class _Found(NamedTuple):
    """Résultat d'une recherche. cut : Microsoft l'a coupé ; cela ne dit rien d'une autre recherche."""
    records: list[dict]
    cut: bool = False


class StateRefused(AuditQueryUncertain):
    """Microsoft n'a jamais dit où en était une recherche créée : elle échoue, sans repli par Exchange."""

    def __init__(self, name: str, seconds: float):
        Exception.__init__(self, f"Microsoft refuse encore, après {seconds:.0f} s d'attente, de dire où en est la recherche « {name} » "
                                 "(trop de requêtes).")
        self.cause = "HTTP 429"


@dataclass(kw_only=True)
class _Wait:
    """Attente d'une recherche Purview créée."""
    query: dict | None = None
    status: str | None = None
    waited: float = 0.0
    cut: bool = False
    refused: bool = False  # Microsoft a refusé de dire son état : dit une fois
    error: Exception | None = None


@dataclass
class _Search(_Wait):
    """Une recherche pendant que d'autres attendent la leur. plan : son entrée de plan_searches ; source, part : source
    faite sur demande, et rang de sa partie."""
    plan: dict
    session: str | None = None
    source: str | None = None
    part: int = 0
    over: bool = False  # finie chez Microsoft, ou en échec : elle ne prend plus de place
    announced: bool = False


@dataclass
class _Reading:
    """Parties à lire d'une recherche faite sur demande : ce que Collector tient pour la source en cours."""
    spans: list[tuple[str, str]]
    names: dict[tuple[str, str], str]
    read: list[dict] = field(default_factory=list)
    asked: list[str] = field(default_factory=list)
    failed: bool = False


@dataclass
class Capabilities:
    known: bool
    plans: set[str] = field(default_factory=set)

    def has(self, key: str) -> bool | None:
        """True/False si les licences sont connues, None sinon."""
        if not self.known:
            return None
        plan = sources_mod.load_sources()["service_plans"].get(key)
        return plan in self.plans


def capabilities_from_skus(data: dict) -> Capabilities:
    """Plans de service actifs du tenant.

    On ne retient que les SKU actifs (capabilityStatus Enabled ou Warning) et,
    dans chacun, les plans dont le provisionnement n'est pas désactivé.
    """
    plans: set[str] = set()
    for sku in data.get("value", []):
        if str(sku.get("capabilityStatus") or "").strip().lower() not in ("enabled", "warning"):
            continue
        for plan in sku.get("servicePlans", []):
            if str(plan.get("provisioningStatus") or "").strip().lower() != "disabled" and plan.get("servicePlanName"):
                plans.add(plan["servicePlanName"])
    return Capabilities(known=True, plans=plans)


def retention_days(source_id: str, caps: Capabilities) -> tuple[int | None, str]:
    """Rétention applicable au tenant, et la licence qui la donne.

    Si les licences sont inconnues, on prend la rétention la plus courte : c'est
    la seule qu'on peut garantir.
    """
    source_id = sources_mod.source(source_id).get("retention_as") or source_id
    retention = sources_mod.source(source_id).get("retention_days")
    if not isinstance(retention, dict):
        return None, ""
    if source_id == "ual":
        order = [("audit_premium", "audit_premium"), ("audit_standard", None)]
    else:
        order = [("entra_p2", "entra_p2"), ("entra_p1", "entra_p1"), ("free", None)]
    if caps.known:
        for key, plan_key in order:
            if key in retention and (plan_key is None or caps.has(plan_key)):
                return retention[key], key
    key = order[-1][0]
    return retention[key], f"{key} (licences inconnues)"


def graph_signins_reach(caps: Capabilities) -> tuple[int | None, str]:
    """Portée de Graph pour les sign-ins (R) et sa base : la rétention des licences connues ; licences
    inconnues, la plus longue rétention possible (un tenant P1 non lu garde ses détails Graph)."""
    if caps.known:
        return retention_days("signins", caps)
    retention = sources_mod.source("signins").get("retention_days")
    if not isinstance(retention, dict):
        return None, ""
    return max(retention.values()), "licences inconnues"


def has_audit_premium(user: dict) -> bool:
    """Le compte a un plan Audit Premium actif (servicePlanId comparé sans la casse)."""
    plan_id = sources_mod.load_sources()["service_plans"]["audit_premium_id"].lower()
    active = {s.lower() for s in sources_mod.source(sources_mod.USER_SOURCE)["active_statuses"]}
    return any(str(p.get("servicePlanId") or "").strip().lower() == plan_id
               and str(p.get("capabilityStatus") or "").strip().lower() in active
               for p in user.get("assignedPlans") or [])


def ual_retention(caps: Capabilities, user: dict | None) -> tuple[int | None, str]:
    """Rétention de l'UAL pour les enregistrements du compte enquêté, et sa base.

    La rétention longue ne vaut que pour un compte qui porte lui-même Audit
    Premium ; un tenant sans Audit Premium garde la règle du tenant.
    """
    if caps.has("audit_premium") is not True:
        return retention_days("ual", caps)
    retention = sources_mod.source("ual")["retention_days"]
    if user is None or "assignedPlans" not in user:
        return retention["audit_standard"], "plans du compte non lus"
    if has_audit_premium(user):
        return retention["audit_premium"], "Audit Premium du compte"
    return retention["audit_standard"], "compte sans Audit Premium"


CUSTOM_POLICY = "sauf politique de rétention personnalisée, non lue par l'outil"


def _short_retention() -> int:
    """Rétention des services et des comptes hors Audit Premium (Teams, invités, comptes sans E5)."""
    return sources_mod.source("ual")["retention_days"]["audit_standard"]


def other_services_notes(start: datetime, now: datetime, days: int | None) -> list[str]:
    """Avec une rétention longue, les autres services ne remontent pas aussi loin : dit depuis quand."""
    short = _short_retention()
    if days is None or days <= short or start >= now - timedelta(days=short):
        return []
    return [f"{short} jours pour les autres services que Exchange, SharePoint, OneDrive et Entra (Teams…) : "
            f"leurs données ne sont disponibles que depuis {to_iso(now - timedelta(days=short))}"]


def with_custom_policy(parts: list[str | None]) -> str | None:
    """Raison de rétention de l'UAL, terminée par la mention de la politique personnalisée ; None sans raison."""
    parts = [p for p in parts if p]
    return " ; ".join([*parts, CUSTOM_POLICY]) if parts else None


def _then(reason: str | None, extra: str) -> str:
    """Ajoute une phrase à une raison, en fermant la précédente par un point s'il manque."""
    if not reason:
        return extra
    return f"{reason} {extra}" if reason.endswith(".") else f"{reason}. {extra}"


NOT_REQUESTED_REASON = ("L'UAL n'est extraite que sur les plages des sessions malveillantes "
                        "(extraction de l'activité).")
DERIVED_PENDING_REASON = "calculés à l'extraction de l'activité"
# Annonce de la seconde connexion Exchange, reprise par exo_session.ps1 (message auth_prompt).
EXO_WINDOW_NOTICE = (
    "Seconde connexion. Une fenêtre de connexion Microsoft s'ouvre sur ce poste, une seule fois pour cette "
    "collecte ; elle peut être cachée derrière d'autres fenêtres. Connectez-vous sans tarder avec le compte "
    "d'investigation : la fenêtre expire si la saisie traîne. Si Windows propose « Rester connecté à toutes vos "
    "applications », répondez « Non, cette application uniquement » : « Oui » enregistre ce poste dans l'Entra "
    "du client.")
# Raison d'une source Exchange quand la fenêtre a expiré pendant la saisie ; le
# message d'origine de Microsoft la suit, après « — ».
AADSTS70008_REASON = ("Fenêtre de connexion Exchange expirée avant la fin de la saisie (AADSTS70008) : "
                      "relancer cette lecture.")
# Raisons de la source Compte Entra (account_user) et de ce qui en dépend.
DELETED_UNREAD, UNKNOWN_UNREAD = "non lue, compte supprimé", "non lue, compte inconnu"
# Ce que Microsoft ne donne que d'un compte actif : pas demandé d'un compte supprimé ou inconnu.
ACTIVE_ONLY = ("account_mfa", "account_devices", "account_oauth")
USER_FIELDS = ("id,userPrincipalName,assignedLicenses,assignedPlans,onPremisesSyncEnabled,createdDateTime,accountEnabled,lastPasswordChangeDateTime,"
               "mail,mailNickname,proxyAddresses,displayName")
NO_USER_ID_REASON = "identifiant du compte non lu (source Compte Entra en échec)"
# Réponses de Graph à une version qu'il ne sert pas. Un refus de droits ou un excès de demandes n'en sont pas.
VERSION_REFUSED = (400, 404, 501)
# Statuts d'une source qui a rendu des données, ou constaté leur absence.
DATA_STATUSES = ("collected", "empty", "partial_retention", "fallback_used", "incomplete")
CUT_REASON = "Microsoft a coupé les résultats de la recherche : des événements manquent."
# Statuts d'une source en échec, que sa ligne redemande.
# no_mailbox n'en est pas : une boîte absente est un résultat ; onprem_mailbox non plus,
# une boîte sur un Exchange local donnerait le même résultat.
RETRY_STATUSES = ("error", "denied_role", "unavailable_license")
# Sources d'une collecte complète, dans l'ordre des étapes.
ALL_SOURCES = ("licenses", sources_mod.USER_SOURCE, "signins", "ual", "entra_audit", *sources_mod.ACCOUNT_SOURCES,
               "ual_persistence", tenant_search.SOURCE, *sources_mod.MAILBOX_SOURCES)
# Recherches Purview de 2,5 à 11 min, faites seulement sur demande, et lancées ensemble.
PERSISTENCE_SOURCE = "ual_persistence"
TENANT_SOURCE = tenant_search.SOURCE
ON_DEMAND = (PERSISTENCE_SOURCE, TENANT_SOURCE)
# Ce qui suit le dossier dans leur nom, chez le client.
SEARCH_NAMES = {PERSISTENCE_SOURCE: "persistance", TENANT_SOURCE: "administration"}
SETTINGS_SOURCE = "mailbox_audit"  # réglages d'audit de la boîte et du tenant (journals.settings)
LINE_NOT_REQUESTED_REASON = "Non demandé à la collecte : cocher « {} » dans 1 Collecte."

# Sources qui ont une période ; les autres disent l'état à l'instant de la collecte.
DATED_SOURCES = ("signins", "ual", "entra_audit", *ON_DEMAND)
STATE_SOURCES = tuple(sid for sid in ALL_SOURCES if sid not in DATED_SOURCES)
# Lues avec les connexions : elles disent jusqu'où remonter.
NEEDED_FIRST = ("licenses", sources_mod.USER_SOURCE)


def chain_extends(report: dict | None) -> bool:
    """La dernière collecte, reprises comprises, change les dates du dossier."""
    return any(r.get("mode") == "extend" for r in collection_chain(report)[:1])


def chain_bounds(report: dict | None) -> dict | None:
    """Bornes du dossier que la collecte arrêtée, qui changeait ses dates, doit encore lui donner."""
    return next((r.get("bounds") for r in collection_chain(report)[:1]), None)


def whole_sources(report: dict | None) -> set[str]:
    """Sources datées que la dernière collecte relisait en entier. Un lancement d'avant l'étape de collecte ne le dit pas : seule une
    prolongation ne demandait que ce qui manque."""
    chain = collection_chain(report)
    if chain and "whole" in chain[-1]:
        return set(chain[-1]["whole"])
    return set() if chain_extends(report) else set(DATED_SOURCES)


def gone_from_entra(caps: Capabilities, now: datetime) -> datetime | None:
    """Avant cette heure, Entra n'a plus aucune connexion ; None sans licence P1, où tout vient de l'audit unifié. À la seconde
    supérieure : une seconde de trop demanderait une recherche Purview."""
    if caps.has("entra_p1") is False and caps.has("entra_p2") is False:
        return None
    days, _ = graph_signins_reach(caps)
    if days is None:
        return None
    oldest = now - timedelta(days=days)
    return oldest.replace(microsecond=0) + timedelta(seconds=bool(oldest.microsecond))


def to_read(report: dict | None, sid: str, period: dict, whole: Collection[str], caps: Capabilities, now: datetime) -> list[tuple[str, str]]:
    """Périodes à demander pour une source datée. whole : sources relues en entier, tout ce que Microsoft a encore ; les autres ne
    demandent que ce qui manque. La confirmation, la collecte et la reprise lisent toutes cette fonction."""
    if sid not in whole:
        return parts.missing(report, sid, period)
    return parts.again(report, sid, period, gone_from_entra(caps, now) if sid == "signins" else None)


def _part_period(period: dict, span: tuple[str, str]) -> dict:
    """Une partie se lit comme une période fixe : « maximale » ne vaut que pour une période entière."""
    whole = span == (period["from_utc"], period["to_utc"])
    return {"mode": period["mode"] if whole else "fixed", "from_utc": span[0], "to_utc": span[1]}


def search_names(case: Case, queries: list[dict], what: str, spans: list[tuple[str, str]]) -> dict[tuple[str, str], str]:
    """Nom de la recherche Purview de chaque partie : celui d'une collecte quand il n'y en a qu'une, numéroté sinon."""
    base = f"m365-investigator {case.info.case_id}"
    if len(spans) < 2:
        return {span: f"{base} {what}" if what in SEARCH_NAMES.values() else base for span in spans}
    first = next_number(queries, f"{base} {what}", 0)
    return {span: f"{base} {what} {first + i}" for i, span in enumerate(spans)}


def signins_search_spans(period: dict, spans: list[tuple[str, str]], caps: Capabilities, now: datetime) -> list[tuple[str, str]]:
    """Recherches de l'audit unifié que la lecture des connexions demande, d'après les licences : toute une partie sans P1 ou plus
    ancienne qu'Entra, sinon ce qu'Entra n'a plus."""
    if caps.has("entra_p1") is False and caps.has("entra_p2") is False:
        return spans
    ends = [(span, signins_boundary(_part_period(period, span), caps, now)) for span in spans]
    return [(start, end) for (start, _), end in ends if end]


# Une seule lecture : l'audit unifié complète ou remplace les connexions Entra.
SIGNINS_PAIR = ("signins", "ual")


def unread_sources(case: Case) -> list[str]:
    """Sources sans lecture finie dans la collecte arrêtée et ses reprises : jamais demandées, coupées ou en échec
   . Une reprise redemande tout ce qui reste voulu : la dernière dit donc quoi."""
    report = case.read_collection() or {}
    chain = collection_chain(report)
    wanted = set((chain[-1] if chain else {}).get("requested") or set(ALL_SOURCES) - set(ON_DEMAND))
    runs = {r["run"] for r in chain}
    entries = {e["source_id"]: e for e in report.get("sources") or [] if e.get("run") in runs and not e.get("before_search")}

    def done(sid: str) -> bool:
        if sid in SIGNINS_PAIR:
            return (set(SIGNINS_PAIR) <= set(entries) and not any(entries[s].get("last_read") for s in SIGNINS_PAIR)
                    and signins_finished(entries))
        return sid in entries and entries[sid]["status"] in FINISHED

    return [sid for sid in ALL_SOURCES if sid in wanted and not done(sid)]


# --- Recherches Purview du dossier -----------------------------------------------
# Résultat d'une recherche créée : non lu, lu, ou en échec. Seule une recherche coupée reste « unread », donc relue.
UNREAD, READ, FAILED = "unread", "read", "failed"


def search_request(info: CaseInfo, start: str, end: str, operations: list[str] | None = None,
                   object_ids: list[str] | None = None, everyone: bool = False, session: str | None = None, app: str | None = None,
                   names: list[str] | None = None) -> dict:
    """Ce qu'une recherche demande : deux recherches de même demande ont le même résultat. everyone : sur tout le tenant ; session, app :
    identifiant cherché, absent des autres demandes. names : noms du compte, écrits seulement quand ce n'est pas l'adresse du dossier seule."""
    who = ({"paths": sorted(object_ids)} if object_ids is not None else
           {**({"everyone": True} if everyone else {"upn": info.upn, **({"names": sorted(names)} if names and names != [info.upn] else {})}),
            "operations": sorted(operations or [])})
    return {"from_utc": start, "to_utc": end, **who, **({"session": session} if session else {}), **({"app": app} if app else {})}


def reusable(queries: list[dict], request: dict) -> dict | None:
    """Recherche déjà créée pour exactement cette demande, dont une tâche arrêtée n'a pas lu le résultat."""
    return next((q for q in reversed(queries) if q.get("result") == UNREAD and q.get("request") == request), None)


def collection_queries(report: dict | None) -> list[dict]:
    return [q for r in collection_runs(report) for q in r.get("audit_queries") or []]


def next_number(queries: list[dict], prefix: str, count: int) -> int:
    """Numéro d'une nouvelle recherche : après les intervalles déjà lus, et après toute recherche créée sous ce nom."""
    used = [int(m.group(1)) for q in queries if (m := re.fullmatch(re.escape(prefix) + r" (\d+)", q.get("displayName") or ""))]
    return max([count, *used]) + 1


def plan_searches(case: Case, what: str, queries: list[dict], count: int, intervals: list[tuple[str, str]],
                  operations: list[str] | None = None, object_ids: list[str] | None = None, session: str | None = None, app: str | None = None,
                  everyone: bool = False) -> list[dict]:
    """[{"n", "name", "from_utc", "to_utc", "query"}] des recherches d'une extraction ; query : celle qui est relue, sinon None. Une période peut être
    suivie de ses noms : (début, fin, noms), que la recherche garde sous « names »."""
    prefix = f"m365-investigator {case.info.case_id} {what}"
    out, n = [], next_number(queries, prefix, count)
    for start, end, *rest in intervals:
        names = {"names": rest[0]} if rest and rest[0] and not everyone and rest[0] != [case.info.upn] else {}
        found = reusable(queries, search_request(case.info, start, end, operations, object_ids, everyone, session, app, names.get("names")))
        if found:
            name = found["displayName"]
            out.append({"n": _number(name) or n, "name": name, "from_utc": start, "to_utc": end, "query": found, **names})
        else:
            out.append({"n": n, "name": f"{prefix} {n}", "from_utc": start, "to_utc": end, "query": None, **names})
            n += 1
    return out


def _number(name: str) -> int | None:
    m = re.search(r" (\d+)$", name)
    return int(m.group(1)) if m else None


def search_operations(sid: str) -> list[str]:
    """Opérations d'une recherche faite sur demande : la même liste pour la demande et pour ce que la confirmation annonce."""
    return tenant_search.operations() if sid == TENANT_SOURCE else sources_mod.persistence_search()


def certain_searches(case: Case, period: dict, now: datetime, wanted: Collection[str], whole: Collection[str], reread: bool,
                     names: Collection[str] | None = None) -> list[dict]:
    """Recherches Purview que la tâche créera à coup sûr, d'après les licences du dossier : {"name", "from_utc", "to_utc"}.
    wanted : sources demandées ; whole : celles relues en entier ; reread : la tâche relit les recherches d'une tâche arrêtée."""
    report, mine = case.read_collection(), collection_names(case, names)
    queries, known = collection_queries(report) if reread else [], collection_queries(report)
    out = []

    def add(what: str, spans: list[tuple[str, str]], ops: list[str], everyone: bool = False) -> None:
        for span, name in search_names(case, known, what, spans).items():
            if not reusable(queries, search_request(case.info, *span, ops, everyone=everyone, names=mine)):
                out.append({"name": name, "from_utc": span[0], "to_utc": span[1]})

    caps = capabilities_from_case(case)
    for sid in (s for s in ON_DEMAND if s in wanted):
        add(SEARCH_NAMES[sid], to_read(report, sid, period, whole, caps, now), search_operations(sid), sid == TENANT_SOURCE)
    if caps.known and set(SIGNINS_PAIR) & set(wanted):
        free = caps.has("entra_p1") is False and caps.has("entra_p2") is False
        if free or "ual" in wanted:
            spans = signins_search_spans(period, to_read(report, "signins", period, whole, caps, now), caps, now)
            add("connexions", spans, sources_mod.source("signins")["fallback"]["operations"])
    return out


def collection_names(case: Case, names: Collection[str] | None, who: Identity | None = None) -> list[str]:
    """Noms sous lesquels une collecte cherche le compte dans l'audit unifié : avant la première lecture de sa fiche, le compte de base seul."""
    from . import names as names_mod  # names lit db, qui importe ce module

    return names_mod.chosen(case, names, who=who)


def signins_boundary(period: dict, caps: Capabilities, now: datetime) -> str | None:
    """Début de la rétention des sign-ins Entra, si la période fixe commence avant.

    Cas (b) : l'UAL couvre alors [from_utc, ce début], Graph le reste.
    """
    if period["mode"] != "fixed":
        return None
    days, _ = retention_days("signins", caps)
    if days is None:
        return None
    oldest = now - timedelta(days=days)
    if parse_utc(period["from_utc"]) >= oldest:
        return None
    return to_iso(min(oldest, parse_utc(period["to_utc"])))


def span_text(span: tuple[str, str]) -> str:
    """« du 20/11/2026 00:00 UTC au 01/12/2026 00:00 UTC » : l'heure est toujours en UTC, « Heure locale » ne la change pas."""
    return "du {} UTC au {} UTC".format(*(f"{parse_utc(t):%d/%m/%Y %H:%M}" for t in span))


def time_slices(from_utc: str, to_utc: str, days: int) -> list[tuple[str, str]]:
    """Tranches consécutives de days jours de [from_utc, to_utc] ; la dernière peut être plus courte.

    Chaque tranche commence à la fin de la précédente : les bornes sont communes.
    """
    start, end = parse_utc(from_utc), parse_utc(to_utc)
    out, cursor = [], start
    while cursor < end:
        piece_end = min(cursor + timedelta(days=days), end)
        out.append((to_iso(cursor), to_iso(piece_end)))
        cursor = piece_end
    return out or [(to_iso(start), to_iso(end))]


def resolve_period(info: CaseInfo, now: datetime) -> dict:
    """Période réellement demandée pendant une collecte (clé period de collection.json).

    Sans from_utc, période maximale : les N derniers jours, N lu dans sources.yaml.
    Sans to_utc, la fin est l'heure de la collecte.
    """
    end = parse_utc(info.to_utc) if info.to_utc else now
    if info.from_utc is None:
        mode, start = "max", now - timedelta(days=sources_mod.max_period_days())
    else:
        mode, start = "fixed", parse_utc(info.from_utc)
    if start >= end:
        raise CaseError(f"période vide : début {to_iso(start)}, fin {to_iso(end)}. Aucune collecte lancée.")
    return {"mode": mode, "from_utc": to_iso(start), "to_utc": to_iso(end)}


class Collector:
    part: dict = _Own(lambda c: c.period)  # partie en cours de lecture ; toute la période pour ce qui se lit d'un seul coup
    _names: dict[tuple[str, str], str] = _Own(lambda c: {})  # recherche Purview de chaque partie de la source en cours
    _read: list[dict[str, dict]] = _Own(lambda c: [])  # parties de la source en cours : {source: entrée}
    _asked: list[str] = _Own(lambda c: [])  # début demandé de chacune, que la rétention ne change pas
    _more: bool = _Own(lambda c: False)  # d'autres parties de cette source suivent
    ual_operations: list[str] | None = _Own(lambda c: None)  # opérations demandées à l'UAL, None = toutes
    query: dict | None = _Own(lambda c: None)  # dernière recherche lue : son nom est celui de l'intervalle

    def __init__(
        self,
        case: Case,
        graph: GraphClient,
        on_progress: ProgressFn | None = None,
        exo_runner: Callable[[dict], Iterator[dict]] | None = None,
        exo_token: Callable[[], str | None] | None = None,
        analyst: Callable[[], str | None] | None = None,
        auth=None,
        sleep: Callable[[float], None] = time.sleep,
        now: datetime | None = None,
        poll_interval: float = 30.0,
        max_poll_seconds: float = 6 * 3600,
        period: dict | None = None,
        retry: list[str] | None = None,
        persistence: bool = False,
        tampering: bool = False,
        mode: str = "full",
        lines: Collection[str] | None = None,
        whole: Collection[str] = DATED_SOURCES,
        bounds: dict | None = None,
        stop: StopSignal | None = None,
        refresh: Callable[[str], None] | None = None,
        launch: Launch | None = None,
        names: Collection[str] | None = None,
    ):
        self._mine = threading.local()  # _Own
        self._guard = threading.RLock()  # rapport, pages et base : une écriture à la fois
        self.case = case
        self.refresh = refresh or (lambda what: None)  # met la base à jour en cours de collecte (runner.run_collection)
        self.stop = stop or StopSignal()
        # Rattrapage : sources redemandées ; None = collecte complète.
        self.retry = None if retry is None else list(retry)
        # Collecte complète : recherches faites seulement sur demande. En rattrapage, elles suivent la liste retry.
        self.on_demand = {PERSISTENCE_SOURCE: persistence, TENANT_SOURCE: tampering}
        self.graph = graph
        self.calls = graph.calls  # détail des appels du lancement
        self.on_progress = on_progress or (lambda event: None)
        # Une seule session Exchange par lancement : repli UAL et état de la boîte
        # partagent la connexion, donc au plus une fenêtre.
        self._closes_exchange = launch is None  # sinon, celui qui a donné launch
        self.launch = launch or Launch(exo_runner)
        if kill := getattr(self.launch.exo_runner, "kill", None):
            self.stop.on_request(kill)
        self._aside: list[Aside] = []  # lectures menées à côté de la tâche
        self._mailbox: Aside | None = None
        self._searching: Aside | None = None  # recherches faites sur demande
        self._settled = threading.Event()  # _mailbox est connu
        self._on_demand: dict[str, _Reading] = {}
        self._brake = Brake(self.stop, lambda text: self.message(text))
        self.exo_token = exo_token or (lambda: None)
        self.analyst = analyst or (lambda: None)
        self.auth = auth  # Authenticator, ou None quand le jeton est fourni par un test
        self.sleep = sleep
        self.now = now or utcnow()
        self.poll_interval = poll_interval
        self.max_poll_seconds = max_poll_seconds
        self.run = self._free_run(run_ts(self.now))
        self.period = period or resolve_period(case.info, self.now)
        self.mode, self.lines = mode, lines  # nom du lancement, et lignes cochées quand il vient du bloc
        self.whole = set(whole)  # sources datées relues en entier ; les autres ne demandent que ce qui manque
        self.bounds = bounds  # changement de dates : bornes que le dossier prendra une fois ses connexions lues
        self.known = False  # le dossier avait déjà une lecture : ses recherches disent leur période
        self._before: dict = {}  # rapport d'avant ce lancement
        self.report: dict = {
            "case_id": case.info.case_id,
            "run": self.run,
            "started_utc": to_iso(self.now),
            "finished_utc": None,
            "period": dict(self.period),
            "auth": None,
            "tenant_changes": None,
            "sources": [],
            "derived": [],
        }
        self.caps = Capabilities(known=False)
        self.ual_records: list[dict] | None = None  # enregistrements UAL lus, pour les dérivés
        self.ual_api: str | None = None
        self.ual_cut = False  # la recherche des connexions a dépassé la limite de Microsoft
        self.audit_queries: list[dict] = []  # recherches Purview créées pendant cette collecte
        self._leaving: set[str] = set()  # noms de celles dont le journal a dit la création
        self.user: dict | None = None  # réponse de /users (source account_user), None si non lue
        # Début du lancement qui a lu self.user quand ce n'est pas celui-ci (rattrapage), None sinon.
        self.user_read_utc: str | None = None
        self._why_unread: str | None = None  # compte supprimé ou inconnu : pourquoi ce qui ne se lit que d'un compte actif n'est pas demandé
        self._signed: dict[tuple[str, str | None], tuple[str, str]] = {}  # (identifiant, adresse) des connexions reçues → première, dernière
        self._files_read = 0  # fiches lues par ce lancement
        self._owner: tuple | None = None  # (ce dont elle dépend, identité) : _who
        # Noms cochés pour ce lancement ; None : ceux du départ, d'après ce que le dossier savait du compte à ce moment.
        self._names_asked = names if names is not None or self._who().user is not None else ()
        # Sources réémises par un rattrapage sans y être en échec : en échec, elles gardent leur entrée.
        self._keep_on_failure: set[str] = set()
        self._page_no: dict[str, int] = {}
        self._previous: dict[str, dict] = {}  # entrées avant ce lancement
        # Connexions en cours de lecture : leurs entrées d'avant, écrites à la place des leurs tant que la paire n'est pas finie.
        self._pair_before: list[dict] | None = None

    # --- outils -----------------------------------------------------------
    def message(self, text: str) -> None:
        self.on_progress({"type": "message", "text": text})

    def _free_run(self, run: str) -> str:
        """Une reprise lancée dans la même seconde aurait le même dossier brut : raw/ n'est jamais écrasé. Une collecte retirée (_withdraw) n'a
        laissé que la page des licences."""
        known = {r.get("run") for r in collection_runs(self.case.read_collection())} | {p.name for p in (self.case.raw_dir / "licenses").glob("*")}
        base, k = run, 2
        while run in known:
            run, k = f"{base}-{k}", k + 1
        return run

    def _save_page(self, source_id: str, body: bytes, url: str) -> str:
        with self._guard:
            n = self._page_no.get(source_id, 0) + 1
            self._page_no[source_id] = n
            return self.case.write_raw(source_id, self.run, n, body, url, unfinished=source_id != "tenant_changes")

    def _entry(self, source_id: str, **kw) -> dict:
        entry = {
            "source_id": source_id,
            "status": kw.get("status", "error"),
            "api_used": kw.get("api_used"),
            "endpoint": kw.get("endpoint"),
            "from_utc": kw.get("from_utc", self.part["from_utc"]),
            "to_utc": kw.get("to_utc", self.part["to_utc"]),
            "event_count": kw.get("event_count"),
            "reason": kw.get("reason"),
            "run": self.run,
        }
        if source_id == "signins":
            entry["period"] = dict(self.period)
        return entry

    def _record(self, entry: dict) -> dict:
        """Issue d'une source. En échec, elle garde sa dernière lecture finie, et ses pages ne comptent pas ; sans lecture
        finie, elle se présente comme avant ce changement. Les connexions attendent _close_pair."""
        with self._guard:
            return self._record_one(entry)

    def _record_one(self, entry: dict) -> dict:
        sid = entry["source_id"]
        if sid not in SIGNINS_PAIR:
            self._keep(entry)
            self._read.append({sid: entry})
            self._asked.append(self.part["from_utc"])
            if entry["status"] not in (*FINISHED, "not_requested"):
                if read := finished_entry(self._previous.get(sid)):
                    entry["last_read"] = read
                else:
                    self.case.close_pages(sid, self.run)
            elif self._more:  # lue avec les suivantes, ou pas du tout
                self.on_progress({"type": "source_done", "entry": entry})
                return entry
            else:
                self.case.close_pages(sid, self.run)
                if sid in DATED_SOURCES and entry["status"] != "not_requested":
                    found = self._new_parts(sid)
                    self._put(parts.together(found, entry, lambda: self._distinct(sid, found)))
                    self._save()
                    self.on_progress({"type": "source_done", "entry": entry})
                    return entry
        self._put(entry)
        self._save()
        self.on_progress({"type": "source_done", "entry": entry})
        return entry

    def _keep(self, entry: dict) -> None:
        """Résultat de cette source dans son lancement, qu'une collecte suivante ne change pas."""
        if entry["status"] != "not_requested" and entry["run"] == self.run:
            kept = self.report["runs"][-1]["sources"]
            same = (entry["source_id"], entry["to_utc"])  # une ligne par partie
            kept[:] = [e for e in kept if (e["source_id"], e["to_utc"]) != same]
            kept.append({k: v for k, v in entry.items() if k != "last_read"})

    def _new_parts(self, sid: str) -> list[dict]:
        """Toutes les parties d'une source : celles d'avant, puis celles que ce lancement vient de lire."""
        return parts.of(self._before, sid) + [parts.part(p[sid], start) for p, start in zip(self._read, self._asked)
                                              if p.get(sid, {}).get("status") in DATA_STATUSES]

    def _distinct(self, sid: str, found: list[dict], ual: list[dict] | None = None) -> int:
        from . import db  # db importe ce module

        return db.distinct(self.case, sid, found, ual)

    def _put(self, entry: dict) -> None:
        self.report["sources"] = [e for e in self.report["sources"] if e["source_id"] != entry["source_id"]]
        self.report["sources"].append(entry)

    def _save(self) -> None:
        """Écrit le rapport ; une lecture des connexions en cours n'y est pas encore."""
        with self._guard:
            report = self.report
            if self._pair_before is not None:
                rest = [e for e in report["sources"] if e["source_id"] not in SIGNINS_PAIR]
                report = {**report, "sources": [*rest, *self._pair_before]}
            self.case.write_collection(report)

    def _open_pair(self) -> None:
        if self._pair_before is None:
            self._pair_before = [self._previous[sid] for sid in SIGNINS_PAIR if sid in self._previous]

    def _close_pair(self) -> None:
        """Les connexions et leur partie de l'audit unifié sont lues : une seule lecture, finie si les deux le sont. La base les
        reçoit aussitôt."""
        with self._guard:
            self._close_read_pair()

    def _close_read_pair(self) -> None:
        if self._pair_before is None:
            return
        before = {e["source_id"]: e for e in self._pair_before}
        done = all(signins_finished(p) for p in self._read)
        pair = self._read[-1]
        for entry in (e for p in self._read for e in p.values()):
            self._keep(entry)
        if not done and signins_finished(before):
            for sid, entry in pair.items():
                old = before.get(sid) or self._entry(sid, status="not_requested")
                entry["last_read"] = old.get("last_read") or old
        else:
            for sid, entry in ((s, e) for p in self._read for s, e in p.items()):
                self.case.close_pages(sid, entry["run"])
            if done:
                pair = self._whole_pair()
        for entry in pair.values():
            self._put(entry)
        self._pair_before = None
        self._save()
        if done and self.bounds:
            try:
                self.case.set_bounds(self.bounds)
            except CaseError:  # case.json tenu : l'ouverture suivante l'écrira (Case.settle_period)
                pass
        self._refresh("signins")

    def _whole_pair(self) -> dict[str, dict]:
        """Entrées des connexions et de l'audit unifié après une lecture finie : elles parlent de toutes les parties."""
        found = {sid: self._new_parts(sid) for sid in SIGNINS_PAIR}
        out = {"signins": parts.together(found["signins"], self._read[-1]["signins"], lambda: self._distinct("signins", found["signins"], found["ual"]))}
        out["signins"]["period"] = dict(self.period)
        if bounds := self.bounds or self._previous.get("signins", {}).get("case_bounds"):
            out["signins"]["case_bounds"] = bounds
        if ual := self._read[-1].get("ual"):
            asked = [p["ual"] for p in self._read if p.get("ual", {}).get("status") in DATA_STATUSES]
            # Rien demandé à l'audit unifié cette fois : ce qu'une lecture passée en a tiré reste, et reste dit.
            base = asked[-1] if asked else {**(finished_entry(self._previous.get("ual")) or ual), "run": self.run} if found["ual"] else ual
            out["ual"] = parts.together(found["ual"], base, lambda: self._distinct("ual", found["ual"])) if found["ual"] else ual
        return out

    def _refresh(self, what: str) -> None:
        """Mise à jour de la base en cours de route : rien d'autre ne s'écrit pendant ce temps ; un arrêt demandé pendant qu'elle se fait n'est
        suivi d'aucune requête."""
        with self._guard:
            self.refresh(what)
        self.stop.check()

    def _retention_status(self, source_id: str, count: int, base_status: str | None = None) -> dict:
        """Statut collected / empty / partial_retention, et période réellement couverte.

        Jamais partial_retention en période maximale, dont la profondeur vient de la
        rétention des sign-ins elle-même ; sauf pour l'audit Entra, que Microsoft garde moins
        longtemps sans P1 ni P2.
        """
        is_ual = (sources_mod.source(source_id).get("retention_as") or source_id) == "ual"
        if is_ual:  # recherche filtrée sur l'UPN du dossier : rétention propre au compte
            days, basis = ual_retention(self.caps, self._retention_user())
        else:
            days, basis = retention_days(source_id, self.caps)
        requested = self.part["from_utc"]
        start = parse_utc(requested)
        out = {"from_utc": requested, "event_count": count, "reason": None}
        if days is not None and (self.part["mode"] == "fixed" or source_id == "entra_audit"):
            oldest = parse_utc(to_iso(self.now - timedelta(days=days)))  # à la seconde, comme la période
            partial = start < oldest
            first = (f"Rétention de {days} jours ({basis}) : période demandée depuis "
                     f"{requested}, données disponibles depuis {to_iso(oldest)}") if partial else None
            if is_ual:
                out["reason"] = with_custom_policy([first, *other_services_notes(start, self.now, days)])
            elif partial:
                out["reason"] = f"{first}."
            if partial:
                # Une partie que la source n'a plus du tout ne commence pas après sa fin.
                out["from_utc"] = to_iso(min(oldest, parse_utc(self.part["to_utc"])) if self.known else oldest)
                out["status"] = "partial_retention"
                return out
        out["status"] = base_status or ("collected" if count else "empty")
        return out

    @staticmethod
    def _say_cut(cut: bool, entry: dict) -> None:
        """« incomplète » l'emporte sur tout autre statut, dont la raison reste."""
        if cut:
            entry.update(status="incomplete", reason=_then(entry.get("reason"), CUT_REASON))

    def _connection(self) -> dict:
        """Connexion et journal d'une extraction, dans son rapport."""
        return {"auth": self.auth.auth_info() if self.auth else None, "log": self.calls.log}

    def _retention_user(self) -> dict | None:
        """Compte Entra pour la rétention de l'UAL : celui de ce lancement, sinon celui du dossier (extracteurs)."""
        return self.user if self.user is not None else user_from_case(self.case)

    def _who(self) -> Identity:
        """Le compte, d'après le dossier, où la fiche de ce lancement est déjà, et les connexions qu'il vient de recevoir. Relu quand l'une ou l'autre
        change, jamais à chaque page écrite : la base resterait ouverte pendant toute la tâche."""
        from . import identity  # identity lit db, qui importe ce module

        with self._guard:
            seen = [(ident, upn, first, last) for (ident, upn), (first, last) in self._signed.items()]
            key = self._files_read, seen
            if self._owner is None or self._owner[0] != key:
                self._owner = key, identity.of(self.case, seen)
            return self._owner[1]

    def _account_names(self) -> list[str]:
        return collection_names(self.case, self._names_asked, self._who())

    def _name_sorter(self, names: list[str] | None):
        """Tri de ce qu'un alias ou l'identifiant peut rendre d'un autre compte ; None quand rien n'est à trier."""
        from .names import Sorter

        who = self._who()
        return Sorter(who) if set(names or ()) - who.primary else None

    def _signed_by(self, ident: str | None, upn: str | None, ts: str | None) -> None:
        if ident and ts:
            key = ident, (upn or "").lower() or None
            first, last = self._signed.get(key, (ts, ts))
            self._signed[key] = min(first, ts), max(last, ts)

    # --- sources ----------------------------------------------------------
    STEPS = ("licenses", sources_mod.USER_SOURCE, "signins", "ual", "signins_fallback", "entra_audit",
             *sources_mod.ACCOUNT_SOURCES, "mailbox", "searches")

    def run_all(self) -> dict:
        try:
            return self._run_all()
        except TaskStopped:
            self._end_aside()
            self._stopped()
            raise
        except account_search.ChoiceNeeded:
            self._withdraw()
            raise
        finally:
            self._end_aside()
            if self._closes_exchange:
                self.launch.close()

    def _start_aside(self) -> None:
        """Une fois les licences et la fiche du compte lues, ou en échec : la boîte et les recherches faites sur demande se lisent pendant que les
        connexions se lisent."""
        requested = set(self._full_sources() if self.retry is None else self.retry)
        for sid in (s for s in ON_DEMAND if s in requested):
            spans = self._spans(sid)
            self._on_demand[sid] = _Reading(spans, search_names(self.case, collection_queries(self._before), SEARCH_NAMES[sid], spans))
        mailbox = self._wanted("mailbox", None)
        if (mailbox or self._on_demand) and self.auth is not None and not requested & set(NEEDED_FIRST) and requested - set(sources_mod.MAILBOX_SOURCES):
            try:
                self.graph.sign_in()  # sa fenêtre, s'il en faut une, avant celle d'Exchange
            except Exception:  # chaque source dira ce qui l'empêche
                pass
        self.stop.check()
        if self._on_demand:
            self._searching = Aside(self._search_on_demand)
            self._aside.append(self._searching)
        if mailbox:
            self._mailbox = Aside(self._whole_mailbox)
            self._aside.append(self._mailbox)
        self._settled.set()

    def _end_aside(self) -> None:
        """La tâche s'arrête, ou échoue : ce qui se lit à côté n'envoie plus rien."""
        if any(a.is_alive() for a in self._aside):
            self.stop.request()
        for a in self._aside:
            a.join()

    def _withdraw(self) -> None:
        """Le compte reste à choisir : ce lancement n'a rien lu de lui, et le dossier redevient ce qu'il était."""
        if self._before:
            self.case.write_collection(self._before)
        else:
            self.case.forget_collection()

    def _stopped(self) -> None:
        """Arrêt demandé : le lancement le dit, avec la connexion qu'il a faite."""
        current = self.report["runs"][-1]
        current["stopped"] = True
        self.report["auth"] = current["auth"] = self.auth.auth_info() if self.auth else None
        self._save()

    def _start_run(self) -> dict:
        """Ajoute ce lancement à runs et l'écrit, avant toute requête ; chaque source garde l'entrée de sa dernière
        tentative jusqu'à la suivante.

        runs n'est jamais réécrit, seulement complété. En rattrapage, une seule
        source s'ajoute aux sources en échec : le transfert quand les permissions
        sont relues (même Get-Mailbox). Le Compte Entra n'est redemandé que s'il
        est lui-même en échec.
        """
        previous = self.case.read_collection() or {}
        self._before = previous
        self.known = bool(parts.of(previous, "signins"))
        runs = collection_runs(previous)
        if self.case.stopped_by_an_old_version():
            self.report["stopped_by_an_old_version"] = True  # jusqu'à la fin de ce lancement
        entries = [dict(e) for e in previous.get("sources") or []]
        for e in entries:
            if e["source_id"] == "signins":  # un rapport d'avant n'a la période qu'à sa racine
                e.setdefault("period", previous.get("period"))
        self._previous = {e["source_id"]: e for e in entries}
        self.report["sources"] = entries if self.retry is not None else [e for e in entries if e["source_id"] in ALL_SOURCES]
        self.report["derived"] = previous.get("derived") or []
        if self.retry is not None:
            if "mailbox_permissions" in self.retry and "mailbox_forwarding" not in self.retry:
                self.retry.append("mailbox_forwarding")
                self._keep_on_failure.add("mailbox_forwarding")
            # Get-User tourne dans toute tâche « mailbox » : son entrée est réémise, ou garde la précédente.
            recipient = sources_mod.RECIPIENT_SOURCE
            if any(sid in self.retry for sid in sources_mod.MAILBOX_SOURCES) and recipient not in self.retry:
                self.retry.append(recipient)
                self._keep_on_failure.add(recipient)
        requested = self._full_sources() if self.retry is None else list(self.retry)
        # Sources jamais demandées, celles d'une ligne décochée comprises : « non demandée », et jamais un échec qui s'efface.
        # Celles des connexions n'en sont pas : la première collecte les demande toujours.
        for sid in (s for s in ALL_SOURCES if s not in (*NEEDED_FIRST, *SIGNINS_PAIR, *requested, *self._previous)):
            self._put(self._not_requested(sid))
        current = {"run": self.run, "format": 2, "started_utc": to_iso(self.now), "finished_utc": None, "mode": self.mode,
                   **({"bounds": self.bounds} if self.mode == "extend" else {}),
                   **({"lines": list(self.lines)} if self.lines is not None else {}),
                   "requested": requested, "whole": sorted(self.whole & set(requested)),
                   "auth": None, "tenant_changes": None, "audit_queries": self.audit_queries, "log": self.calls.log, "sources": []}
        # Recherches qu'une tâche arrêtée a laissées, et que celle-ci relit au lieu de les recréer.
        self.earlier_queries = [] if self.retry is None else collection_queries(previous)
        if self.earlier_queries:
            self._left_behind([q for r in self._foreseen(requested) if (q := reusable(self.earlier_queries, r))])
        runs.append(current)
        self.report["runs"] = runs
        self._save()
        return current

    def _foreseen(self, requested: list[str]) -> Iterator[dict]:
        """Demandes des recherches que ce lancement fera, autant que les licences du dossier le disent."""
        caps = capabilities_from_case(self.case)
        for sid in (s for s in ON_DEMAND if s in requested):
            for span in self._spans(sid):
                yield search_request(self.case.info, *span, search_operations(sid), everyone=sid == TENANT_SOURCE, names=self._account_names())
        if set(SIGNINS_PAIR) & set(requested):
            operations = sources_mod.source("signins")["fallback"]["operations"]
            spans = to_read(self._before, "signins", self.period, self.whole, caps, self.now)
            for span in {*signins_search_spans(self.period, spans, caps, self.now), *spans}:
                yield search_request(self.case.info, *span, operations, names=self._account_names())

    def _left_behind(self, queries: list[dict]) -> None:
        """Recherches qu'un arrêt a laissées chez le client et que ce lancement relira : un second arrêt les nomme toutes."""
        for query in queries:
            self.stop.opened(query["displayName"])

    def _not_requested(self, sid: str) -> dict:
        from .lines import LABELS, line_of  # lines importe ce module

        return self._entry(sid, status="not_requested", reason=LINE_NOT_REQUESTED_REASON.format(LABELS[line_of(sid)]))

    def _full_sources(self) -> list[str]:
        """Sources demandées par une collecte complète : les recherches sur demande, avec leur option seulement."""
        return [sid for sid in ALL_SOURCES if self.on_demand.get(sid, True)]

    def _wanted(self, step: str, signins_pending_fallback) -> bool:
        """En rattrapage, une étape ne tourne que pour une source en échec.

        L'UAL tourne aussi quand les connexions redemandées basculent sur elle
        (chemins de repli existants) ; sinon aucune recherche Purview n'est créée.
        """
        if self.retry is None or step == "signins_fallback":
            return True
        if step == "ual":
            return "ual" in self.retry or signins_pending_fallback is not None
        if step == "mailbox":
            return any(sid in self.retry for sid in sources_mod.MAILBOX_SOURCES)
        if step == "searches":
            return any(sid in self.retry for sid in ON_DEMAND)
        return step in self.retry

    def _spans(self, sid: str) -> list[tuple[str, str]]:
        return to_read(self._before, sid, self.period, self.whole, self.caps, self.now)

    def _steps(self) -> Iterator[str]:
        """Étapes de la collecte. Une source datée en a une par partie à lire, self.part dit laquelle ; une partie en échec arrête les
        suivantes : la source est lue en entier, ou pas du tout."""
        for step in self.STEPS:
            self.part, self._more, self._read, self._asked, self._names = self.period, False, [], [], {}
            if step in ("ual", "signins_fallback"):
                continue
            if step == "signins" and (self.retry is None or set(SIGNINS_PAIR) & set(self.retry)):
                spans = self._spans("signins")
                self._names = search_names(self.case, collection_queries(self._before), "connexions",
                                           signins_search_spans(self.period, spans, self.caps, self.now))
                for i, span in enumerate(spans):
                    self.part, self.ual_records = _part_period(self.period, span), None
                    yield from ("signins", "ual", "signins_fallback")
                    now = {e["source_id"]: {k: v for k, v in e.items() if k != "last_read"}
                           for e in self.report["sources"] if e["source_id"] in SIGNINS_PAIR}
                    self._read.append(now)
                    self._asked.append(span[0])
                    if not signins_finished(now):
                        break
                self._close_pair()
            elif step == "entra_audit" and self._wanted(step, None):
                spans = self._spans(step)
                for i, span in enumerate(spans):
                    self.part, self._more = _part_period(self.period, span), i + 1 < len(spans)
                    yield step
                    if self._read and self._read[-1][step]["status"] not in FINISHED:
                        break
            else:
                yield step

    def _run_all(self) -> dict:
        current = self._start_run()
        if self.retry is not None and "licenses" not in self.retry:
            self.caps = capabilities_from_case(self.case)  # licences de la collecte précédente
        if self.retry is not None and sources_mod.USER_SOURCE not in self.retry:
            self.user = user_from_case(self.case)  # Compte Entra de la collecte précédente
            self.user_read_utc = user_read_utc(self.case) if self.user is not None else None
            self._why_unread = unread_reason(self.case, self._who())
        signins_pending_fallback: tuple[str, bool] | None = None
        ual_done = aside = False
        for step in self._steps():
            if not aside and step not in NEEDED_FIRST:
                aside = True
                self._start_aside()
            pair = step in (*SIGNINS_PAIR, "signins_fallback")
            if step == "signins":
                signins_pending_fallback = None
            if step == "signins_fallback" and signins_pending_fallback is None:
                continue
            if not self._wanted(step, signins_pending_fallback):
                continue
            self.stop.check()
            if pair:
                self._open_pair()
            if step == "ual" and (signins_pending_fallback is not None or self.signins_boundary() is not None):
                self.audit_settings()
            if step == "ual":
                ual_done = True
                if "ual" not in current["requested"]:
                    current["requested"].append("ual")
            if step == "mailbox":
                self._mailbox.wait()
                continue
            if step == "searches":
                self.collect_searches()
                continue
            self.on_progress({"type": "source_start", "source_id": step.replace("_fallback", "")})
            if self._why_unread and step in ACTIVE_ONLY:
                self._record(self._unread(step))
                continue
            try:
                if step == "licenses":
                    self.collect_licenses()
                elif step == sources_mod.USER_SOURCE:
                    self.collect_account_user()
                elif step == "signins":
                    signins_pending_fallback = self.collect_signins()
                elif step == "ual":
                    self.collect_initial_ual(signins_pending_fallback)
                elif step == "signins_fallback":
                    self.signins_from_ual(*signins_pending_fallback)
                elif step == "entra_audit":
                    self.collect_entra_audit()
                else:
                    getattr(self, f"collect_{step}")()
            except Exception as exc:  # une source en échec n'arrête pas les autres
                source_id = step.replace("_fallback", "")
                status, reason = classify_error(exc, sources_mod.source(source_id))
                before = (self._previous.get(source_id) or shown_of(self.case, source_id) or {}) if source_id == sources_mod.USER_SOURCE else {}
                self._record(self._entry(source_id, status=status, reason=reason, endpoint=sources_mod.source(source_id)["endpoint"])
                             | {k: before[k] for k in ("gone", "deleted_utc") if k in before})  # le compte reste supprimé
                self._use_what_is_known(step)
        if self.retry is None or ual_done:  # sans UAL refaite, les décomptes gardés tels quels
            self.report["derived"] = self.derived_counts()
        self.report["auth"] = current["auth"] = self.auth.auth_info() if self.auth else None
        self.report["tenant_changes"] = current["tenant_changes"] = self.collect_tenant_changes()
        self.report["finished_utc"] = current["finished_utc"] = to_iso(utcnow())
        self.report.pop("stopped_by_an_old_version", None)
        self._save()
        self.on_progress({"type": "done", "report": self.report})
        return self.report

    def _whole_mailbox(self) -> None:
        """Les sources de la boîte que cette collecte demande, isolées dans collect_mailbox."""
        self.collect_mailbox(None if self.retry is None else [sid for sid in sources_mod.MAILBOX_SOURCES if sid in self.retry])

    def _use_what_is_known(self, step: str) -> None:
        """Licences ou fiche du compte non relues : leur dernière lecture sert à la suite, la source reste en échec
       ."""
        if step == "licenses":
            self.caps = capabilities_from_case(self.case)
        elif step == sources_mod.USER_SOURCE and self.user is None:
            self.user = user_from_case(self.case)
            self.user_read_utc = user_read_utc(self.case) if self.user is not None else None

    def collect_licenses(self) -> None:
        url = "/v1.0/subscribedSkus"
        page = self.graph.get(url)
        self._save_page("licenses", page.body, page.url)
        self.caps = capabilities_from_skus(page.data)
        n = len(page.data.get("value", []))
        self._record(self._entry(
            "licenses", status="collected" if n else "empty", api_used="primary",
            endpoint=f"GET {url}", event_count=n,
            reason=None if n else "Aucun abonnement renvoyé par subscribedSkus.",
            from_utc=to_iso(self.now), to_utc=to_iso(self.now),
        ))

    def collect_signins(self) -> tuple[str, bool] | None:
        """Sign-ins par Graph beta.

        Retourne (raison, faute de licence) si les connexions doivent être tirées
        de l'UAL, ou None. Période fixe : les tranches couvrent
        [max(from_utc, maintenant − R), to_utc] (R : graph_signins_reach), sans
        marge ; une période entièrement antérieure n'envoie aucune requête.
        Trois lectures à la fois, une par une dès que Microsoft freine
       .
        """
        spec = sources_mod.source("signins")
        if self.caps.has("entra_p1") is False and self.caps.has("entra_p2") is False:
            return "Aucun plan Entra ID P1/P2 dans subscribedSkus.", True
        graph_start = self.part["from_utc"]
        reach = None
        if self.part["mode"] == "fixed":
            reach, basis = graph_signins_reach(self.caps)
            if reach is not None:
                oldest = self.now - timedelta(days=reach)
                if parse_utc(self.part["to_utc"]) <= oldest:
                    return (f"Période entièrement antérieure à la rétention des connexions Entra ({reach} jours, "
                            f"{basis}) : aucune requête Graph."), False
                graph_start = to_iso(max(parse_utc(graph_start), oldest))
        who, quoted = self._who(), lambda text: text.replace("'", "''")  # échappement OData d'une apostrophe
        by_id = f"userId eq '{who.account_id}'" if who.account_id else None
        by_address = [f"userPrincipalName eq '{quoted(a)}'" for a in (who.base, *who.former)]  # l'identifiant seul perdrait un compte recréé
        together = " or ".join([*([by_id] if by_id else []), *by_address])
        url = "/beta/auditLogs/signIns"
        count = 0
        seen: set[str] = set()  # une connexion renvoyée par deux tranches (borne commune) compte une fois
        passes = (("interactiveUser", "interactives"), ("nonInteractiveUser", "non interactives"))
        # Deux passes par tranche : sans filtre signInEventTypes, Graph ne renvoie que les interactives.
        def slices(names: list[str]) -> list[tuple[str, str, str, str, str]]:
            return [(start, end, *p, name) for name in names for start, end in time_slices(graph_start, self.part["to_utc"], spec["slice_days"]) for p in passes]

        def reading(start: str, end: str, event_type: str, label: str, name: str) -> Callable:
            flt = (
                f"createdDateTime ge {start} and createdDateTime le {end}"
                f" and {name}"
                f" and signInEventTypes/any(t: t eq '{event_type}')"
            )
            return lambda turn: self.graph.iter_pages(url, params={"$filter": flt, "$top": spec["page_size"]}, turn=turn)

        def keep(page) -> None:
            nonlocal count
            self._save_page("signins", page.body, page.url)
            for item in page.data.get("value", []):
                if item.get("id") not in seen:
                    seen.add(item.get("id"))
                    count += 1
                    self._signed_by(guid_of(item.get("userId")), item.get("userPrincipalName"), iso_or_none(item.get("createdDateTime")))

        def read(names: list[str]) -> dict[int, Exception]:
            nonlocal wanted
            wanted = slices(names)
            return read_together([reading(*w) for w in wanted], self._brake, keep)

        def refused(found: dict[int, Exception]) -> GraphError | None:
            """Microsoft n'accepte pas la forme de ce filtre : aucune page n'est venue. Tout autre échec suit la règle commune."""
            return None if self._page_no.get("signins", 0) != before else next((e for e in found.values() if isinstance(e, GraphError) and e.status == 400 and not is_license_error(e, spec)), None)
        wanted, without_id, before = [], None, self._page_no.get("signins", 0)
        failed = read([f"({together})" if " or " in together else together])
        if " or " in together and refused(failed):  # filtre jamais essayé : une lecture par nom
            failed = read([by_id]) if by_id else {}
            if without_id := refused(failed):
                failed = {}
            failed = failed or read(by_address)
        if failed:  # un refus de licence l'emporte : l'audit unifié a ces connexions ; sinon la première tranche
            rank, err = min(failed.items(), key=lambda f: (not (isinstance(f[1], GraphError) and is_license_error(f[1], spec)), f[0]))
            if isinstance(err, GraphError) and is_license_error(err, spec):
                return f"Erreur de licence sur {url} : {err}", True
            if isinstance(err, AuthError):
                return f"API Graph inaccessible : {err}", False
            start, end, _, label, _ = wanted[rank]
            self._slice_failed(start, end, label, err, spec)
            return None
        st = self._retention_status("signins", count)
        if not self.caps.known and reach is not None and st["status"] == "partial_retention":
            # Période finie avant le début de la couverture garantie : l'UAL la couvre en entier
            # (signins_boundary s'arrête alors à la fin de la période).
            after = parse_utc(self.part["to_utc"]) <= parse_utc(st["from_utc"])
            st["reason"] = (f"Tranches Graph depuis {graph_start} (licences inconnues : plus longue rétention "
                            f"possible, {reach} jours) ; couverture garantie depuis {st['from_utc']} seulement"
                            + (", après la fin de la période : l'UAL est lue sur toute la période." if after else "."))
        if without_id:
            st["reason"] = _then(st["reason"], f"Microsoft a refusé de chercher par l'identifiant du compte ({without_id}) : connexions cherchées par son adresse seule.")
        self._record(self._entry("signins", api_used="primary", endpoint=f"GET {url}", **st))
        return None

    def _slice_failed(self, start: str, end: str, label: str, err: Exception, spec: dict) -> None:
        """Une tranche en échec fait échouer la source (règle commune) ; les pages lues restent dans raw/."""
        status, why = classify_error(err, spec)
        self._record(self._entry("signins", status=status, endpoint=spec["endpoint"],
                                 reason=f"tranche {start} → {end} ({label}) non lue : {why}"))

    def signins_boundary(self) -> str | None:
        return signins_boundary(self.part, self.caps, self.now)

    def collect_initial_ual(self, signins_pending_fallback: tuple[str, bool] | None) -> None:
        """UAL restreinte aux connexions dans deux cas, not_requested sinon.

        Cas (a) : connexions Graph impossibles, l'UAL couvre toute la période.
        Cas (b) : période fixe commençant avant la rétention des sign-ins ; l'UAL
        ne couvre que la partie antérieure, Graph le reste.
        """
        operations = sources_mod.source("signins")["fallback"]["operations"]
        if signins_pending_fallback is not None:
            self.collect_ual(operations=operations)
            return
        boundary = self.signins_boundary()
        if boundary is None:
            self._record(self._entry("ual", status="not_requested", reason=NOT_REQUESTED_REASON))
            return
        try:
            self.collect_ual(operations=operations, end=boundary)
        finally:
            self._note_earlier_signins(boundary, operations)

    def _note_earlier_signins(self, boundary: str, operations: list[str]) -> None:
        """Cas (b) : la raison des sign-ins dit d'où viennent les connexions antérieures."""
        entries = {e["source_id"]: e for e in self.report["sources"]}
        signins, ual = entries.get("signins"), entries.get("ual")
        if signins is None:
            return
        if ual is not None and ual["status"] in DATA_STATUSES:
            note = f"Connexions antérieures à {boundary} tirées de l'UAL ({' / '.join(operations)})."
        else:
            note = f"Connexions antérieures à {boundary} non disponibles : l'UAL est en échec (voir ual)."
        self._record(dict(signins, reason=f"{signins['reason']} {note}" if signins.get("reason") else note))

    def collect_ual(self, operations: list[str] | None = None, end: str | None = None) -> None:
        """UAL de la collecte initiale, restreinte à operations, jusqu'à end (fin de période sinon)."""
        spec = sources_mod.source("ual")
        self.ual_operations = list(operations) if operations else None
        start, end = self.part["from_utc"], end or self.part["to_utc"]
        plan = {"names": self._account_names()}
        sorter = self._name_sorter(plan["names"])
        try:
            found = self._ual_graph(start, end, display_name=self._name(start, end, "connexions"), plan=plan, sorter=sorter)
            self.ual_api = "primary"
            endpoint = spec["endpoint"]
            primary_error = None
        except AuditQueryUncertain as exc:  # recherche peut-être créée, ou refusée, ou dont l'état l'est : la source échoue, sans repli
            self._record(self._entry("ual", status="error", api_used="primary", endpoint=spec["endpoint"],
                                     reason=str(exc), to_utc=end) | self._searched_names(plan))
            return
        except Exception as exc:
            primary_error = exc
            retired = self._fallback_retired(spec)
            if retired:  # repli non tenté : la source prend le statut de l'API principale
                status, why = classify_error(exc, spec)
                self.message(f"UAL : l'API Graph a échoué ({exc}). {retired[0].upper()}{retired[1:]}.")
                self._record(self._entry("ual", status=status, api_used="primary", endpoint=spec["endpoint"],
                                         reason=f"API principale : {why} — {retired}", to_utc=end) | self._searched_names(plan))
                return
            self.message(f"UAL : l'API Graph a échoué ({exc}). Repli sur Search-UnifiedAuditLog.")
            try:
                found = _Found(self._ual_exo(start, end, sorter=sorter, names=plan["names"]))
            except Exception as exo_exc:
                # Les deux API ont échoué : le statut reprend celui de l'API principale
                # (rôle ou licence) quand il est plus précis qu'une simple erreur.
                status, why = classify_error(exc, spec)
                self._record(self._entry(
                    "ual", status=status, api_used="fallback", endpoint=spec["fallback"]["method"],
                    reason=f"API principale : {why} — Repli : {_exo_text(exo_exc)}",
                    to_utc=end,
                ) | self._searched_names(plan))
                return
            self.ual_api = "fallback"
            endpoint = spec["fallback"]["method"]
        self.ual_records = found.records
        st = self._retention_status("ual", len(found.records))
        if self.ual_operations:
            restriction = (f"Seules les opérations {' / '.join(self.ual_operations)} ont été demandées : "
                           "l'UAL ne sert ici qu'aux connexions.")
            st["reason"] = _then(st["reason"], restriction)
        if primary_error is not None:
            _, why = classify_error(primary_error, spec)
            st["reason"] = _then(st["reason"], f"API principale en échec : {why}")
            st["status"] = "fallback_used"
        self.ual_cut = found.cut
        self._say_cut(self.ual_cut, st)
        entry = self._entry("ual", api_used=self.ual_api, endpoint=endpoint, to_utc=end, **st)
        if self.ual_operations:
            entry["operations"] = self.ual_operations  # lu par db._signins_plan
        self._record(self._with_names(entry, "ual", plan, sorter, (start, end)))

    def _searched_names(self, plan: dict) -> dict:
        """Noms d'une recherche en échec : le tableau des noms dit lesquels n'ont rien eu."""
        from . import names as names_mod

        return names_mod.recorded(plan["names"], self.case.info.upn) if plan.get("names") else {}

    def _with_names(self, entry: dict, sid: str, plan: dict, sorter, span: tuple[str, str]) -> dict:
        """L'entrée d'une source, avec les noms cherchés, ceux que Microsoft a refusés et le nombre d'événements d'un autre compte écartés."""
        from . import names as names_mod

        part = self._read[-1].get(sid) if self._read else None
        entry |= names_mod.added(self._before, sid, plan["names"], span, self._who(), self.case.info.upn, part)
        if refused := plan.get("refused_names"):
            entry["refused_names"] = refused
        if sorter and sorter.discarded:
            entry["other_accounts"] = sorter.discarded
            self.message(f"{names_mod.discarded_text(sorter.discarded)}.")
        return entry

    def _fallback_retired(self, spec: dict) -> str | None:
        """Raison d'un repli Search-UnifiedAuditLog retiré à l'heure de la collecte (now), sinon None.

        Date et source dans sources.yaml (fallback.retired_utc, retired_source) ; avant la date, rien ne change.
        """
        fb = spec.get("fallback") or {}
        retired = fb.get("retired_utc")
        if not retired or self.now < parse_utc(retired):
            return None
        notice = str(fb.get("retired_source") or "").rstrip("/").rpartition("/")[2]
        return (f"repli Search-UnifiedAuditLog retiré par Microsoft le {parse_utc(retired):%d/%m/%Y}"
                + (f" ({notice})" if notice else ""))

    def _ual_graph(self, start: str, end: str, display_name: str | None = None, raw_source: str = "ual",
                   operations: list[str] | None = None, object_ids: list[str] | None = None, plan: dict | None = None,
                   sorter=None) -> _Found:
        """operations : filtre de la requête ; None reprend self.ual_operations.

        object_ids : recherche par chemins (fichiers partagés), sans filtre de compte ni d'opération. plan : ses noms, sous « names » (_under_fewer).
        """
        waiter, plan = Waiter(), {} if plan is None else plan
        while (query := self._create_in_turn(waiter, lambda: self._under_fewer(plan, lambda: self._open_search(
                start, end, display_name, operations, object_ids, names=plan.get("names"))))) is None:
            if waiter.busy:
                self._say_waiting([display_name])
            self.launch.queue.pause(self.poll_interval, self.stop, self.sleep)
        return self._finish_search(query, raw_source, sorter)

    def _under_fewer(self, plan: dict, make: Callable[[], dict]) -> dict:
        """Crée une recherche ; si Microsoft refuse sa liste de noms (400), la refait sans les alias ni l'identifiant, puis sous le compte de base
        seul. plan garde les noms cherchés, et ceux qui ne l'ont pas été avec la raison."""
        from .names import fewer, label

        while True:
            try:
                return make()
            except GraphError as err:
                kept = fewer(self._who(), plan["names"]) if err.status == 400 and plan.get("names") else None
                if kept is None:
                    raise
                lost = [n for n in plan["names"] if n not in kept]
                refused = plan.setdefault("refused_names", {"names": [], "reason": str(err)})
                refused["names"] = [*refused["names"], *lost]
                plan["names"] = kept
                self.message(f"Microsoft a refusé cette liste de noms ({err}) : la recherche est refaite sans {', '.join(map(label, lost))}.")

    def _create_in_turn(self, waiter: Waiter, make: Callable[[], dict]) -> dict | None:
        """Recherche créée ou relue par make, quand vient son tour dans la file du lancement ; None s'il faut attendre."""
        return self.launch.queue.create(waiter, make, self.stop, self.message)

    def _say_waiting(self, names: list[str]) -> None:
        n = len(names)
        self.message(f"Microsoft refuse une recherche de plus tant que les autres sont en cours : « {names[0]} » "
                     + (f"et {n - 1} {'autre attendent' if n == 2 else 'autres attendent'}" if n > 1 else "attend") + " qu'une autre finisse.")

    def _open_search(self, start: str, end: str, display_name: str | None = None, operations: list[str] | None = None,
                     object_ids: list[str] | None = None, everyone: bool = False, session: str | None = None, app: str | None = None,
                     names: list[str] | None = None) -> dict:
        """Recherche créée, ou retrouvée d'une tâche arrêtée ; son résultat n'est pas attendu. everyone : sans filtre de compte ; session, app :
        identifiant cherché. À appeler par la file (_create_in_turn)."""
        info = self.case.info
        operations = operations if operations is not None else self.ual_operations
        body = {
            "@odata.type": "#microsoft.graph.security.auditLogQuery",
            "displayName": display_name or f"m365-investigator {info.case_id}",
            "filterStartDateTime": start,
            "filterEndDateTime": end,
        }
        if object_ids is not None:
            body["objectIdFilters"] = list(object_ids)
        else:
            if not everyone:
                body["userPrincipalNameFilters"] = self._filters(names)
            if operations:
                body["operationFilters"] = list(operations)
        if session or app:  # un seul identifiant par recherche
            body["keywordFilter"] = session or app
        request = search_request(info, start, end, operations, object_ids, everyone, session, app, names)
        query = self._reread(request) or self._create(body, request)
        self.stop.opened(query["displayName"])  # d'ici sa lecture, un arrêt la laisse à relire
        return query

    def _filters(self, names: list[str] | None) -> list[str]:
        from .names import filters

        return filters(self._who(), names) if names else [self.case.info.upn]

    def _finish_search(self, query: dict, raw_source: str, sorter: tenant_search.Sorter | None = None, over: _Wait | None = None) -> _Found:
        """Attend une recherche et lit son résultat, depuis la première page. sorter : trie chaque page avant qu'elle soit écrite ; over : attente
        déjà finie, ou en échec."""
        self.query = query
        wait = over or _Wait(query=query)
        try:
            if wait.error:
                raise wait.error
            try:
                while not over and not self._finished(wait):
                    self.stop.wait(self.poll_interval, self.sleep)
                    wait.waited += self.poll_interval
            finally:
                self.launch.queue.over(query["id"])
            records = self._search_records(query["id"], raw_source, sorter)
        except TaskStopped:  # la recherche coupée reste à relire
            raise
        except Exception:  # la source prend son repli, ou échoue
            query["result"] = FAILED
            self.stop.closed(query["displayName"])
            raise
        query["result"] = READ
        self.stop.closed(query["displayName"])
        return _Found(records, wait.cut)

    def _name(self, start: str, end: str, what: str) -> str:
        """Nom de la recherche d'une partie ; une recherche que les licences n'annonçaient pas prend le nom suivant."""
        if (start, end) not in self._names:
            base, taken = f"m365-investigator {self.case.info.case_id}", self._names
            number = next_number([*collection_queries(self._before), *self.audit_queries, *({"displayName": n} for n in taken.values())],
                                 f"{base} {what}", 0)
            self._names[(start, end)] = f"{base} {what} {number}" if taken else f"{base} {what}" if what in SEARCH_NAMES.values() else base
        return self._names[(start, end)]

    def _create(self, body: dict, request: dict) -> dict:
        """Crée une recherche ; son identifiant est écrit dans le dossier avant toute autre requête."""
        prefix, _, number = body["displayName"].rpartition(" ")
        if number.isdigit() and any(q.get("displayName") == body["displayName"] for q in self.audit_queries):
            # Ce nom est déjà celui d'une recherche que l'on n'a pas pu relire.
            body = {**body, "displayName": f"{prefix} {next_number(self.audit_queries, prefix, 0)}"}
        if body["displayName"] not in self._leaving:  # refusée, elle est redemandée sans être redite
            self._leaving.add(body["displayName"])
            if self.known:  # avant qu'elle parte : la confirmation n'a pu dire que les recherches certaines
                self.message(f"Recherche d'audit Purview « {body['displayName']} » : {span_text((body['filterStartDateTime'], body['filterEndDateTime']))}.")
            self.message(f"UAL : création de la requête d'audit « {body['displayName']} » (visible des admins dans Purview).")
        created = self.graph.post_audit_query(QUERIES, body)
        query = {"id": created.data["id"], "displayName": created.data.get("displayName") or body["displayName"],
                 "created_utc": _created_utc(created), "request": request, "result": UNREAD, "log": self.calls.log}
        with self._guard:
            self.audit_queries.append(query)
            self._save_queries()
        return query

    def _save_queries(self) -> None:
        self._save()

    def _reread(self, request: dict) -> dict | None:
        """Recherche qu'une tâche arrêtée a créée pour cette demande, si elle existe toujours ; sinon une autre sera créée. Un refus d'en dire
        l'état ne dit pas qu'elle n'existe plus : son attente le redemandera."""
        while query := reusable(self.earlier_queries, request):
            name = query["displayName"]
            self.calls.waiting(name, query["id"])
            try:
                status = self.graph.get(f"{QUERIES}/{query['id']}").data.get("status")
            except TaskStopped:
                self.stop.opened(name)
                raise
            except GraphError as err:
                if err.status not in (404, TOO_MANY):
                    raise
                status = "introuvable" if err.status == 404 else None
            if status not in ("failed", "cancelled", "introuvable"):
                self.message(f"UAL : la recherche « {name} », déjà créée, est relue.")
                return query
            query["result"] = FAILED
            self.stop.closed(name)
            self.message(f"UAL : la recherche « {name} », déjà créée, ne peut pas être relue ({status}) : une autre est créée.")
        return None

    def _finished(self, wait: _Wait) -> bool:
        """Demande où en est une recherche ; vrai si elle est finie. Lève si elle a échoué, ou n'a pas fini dans le délai. Un refus pour trop de
        requêtes ne dit rien d'elle : son état est redemandé à la vérification suivante."""
        name, query_id = wait.query["displayName"], wait.query["id"]
        self.calls.waiting(name, query_id)
        try:
            found = self.graph.get(f"{QUERIES}/{query_id}").data
        except GraphError as err:
            if err.status != TOO_MANY:
                raise
            wait.waited += err.waited
            if not wait.refused:
                wait.refused = True
                self.message(f"UAL : Microsoft refuse pour l'instant de dire où en est « {name} » (trop de requêtes). La recherche continue ; "
                             "l'outil le redemande.")
            if wait.waited >= self.max_poll_seconds:
                raise StateRefused(name, wait.waited) from None
            return False
        status = found.get("status")
        if status != wait.status:
            self.message(f"UAL : « {name} », requête {status}.")
            wait.status = status
        if status == "succeeded":
            wait.cut = found.get("isRecordCountLimitExceeded") is True
            return True
        if status in ("failed", "cancelled"):
            raise SearchFailed(f"la recherche « {name} » a {'échoué' if status == 'failed' else 'été annulée'} chez Microsoft ({status})")
        if wait.waited >= self.max_poll_seconds:
            raise SearchFailed(f"la recherche « {name} » n'a pas fini chez Microsoft après {wait.waited:.0f} s d'attente ({status})")
        return False

    def _search_records(self, query_id: str, raw_source: str, sorter: tenant_search.Sorter | None = None) -> list[dict]:
        """Résultat d'une recherche finie, depuis sa première page."""
        records: list[dict] = []
        for page in self.graph.iter_pages(f"{QUERIES}/{query_id}/records"):
            body = sorter.page(page.body) if sorter else page.body
            ref = self._save_page(raw_source, body, page.url)
            records.extend(_with_ref(body, ref))
        return records

    def _ual_interval(self, n: int, start: str, end: str, name: str, raw_source: str, label: str,
                      operations: list[str] | None = None, object_ids: list[str] | None = None, read: Callable[[], _Found] | None = None,
                      exchange: bool = True, names: list[str] | None = None, sorter=None) -> dict:
        """Une recherche UAL sur [start, end], avec repli Exchange ; entrée d'intervalle de activity.json,
        entry.json ou shared.json. object_ids : recherche par chemins, sans filtre de compte ; read : résultat d'une recherche déjà
        créée ; exchange : faux, sans repli."""
        spec = sources_mod.source("ual")
        entry = {"n": n, "display_name": name, "from_utc": start, "to_utc": end, "status": "error",
                 "api_used": None, "event_count": None, "reason": None, "run": self.run}
        self.ual_operations = None
        primary_error = None
        try:
            found = read() if read else self._ual_graph(start, end, display_name=name, raw_source=raw_source, operations=operations,
                                                        object_ids=object_ids)
            name = self.query["displayName"]
            entry.update(api_used="primary", display_name=name, n=_number(name) or n)
        except AuditQueryUncertain as exc:  # recherche peut-être créée, ou refusée, ou dont l'état l'est : l'intervalle échoue, sans repli
            entry.update(api_used="primary", reason=str(exc))
            return entry
        except Exception as exc:
            primary_error = exc
            if not exchange:
                status, why = classify_error(exc, spec)
                self.message(f"{label} : l'API Graph a échoué ({exc}). Pas de repli par Exchange.")
                entry.update(status=status, api_used="primary", reason=why)
                return entry
            retired = self._fallback_retired(spec)
            if retired:  # repli non tenté : l'intervalle prend le statut de l'API principale
                status, why = classify_error(exc, spec)
                self.message(f"{label} : l'API Graph a échoué ({exc}). {retired[0].upper()}{retired[1:]}.")
                entry.update(status=status, api_used="primary", reason=f"API principale : {why} — {retired}")
                return entry
            self.message(f"{label} : l'API Graph a échoué ({exc}). Repli sur Search-UnifiedAuditLog.")
            try:
                found = _Found(self._ual_exo(start, end, raw_source=raw_source, operations=operations, object_ids=object_ids, sorter=sorter, names=names))
            except Exception as exo_exc:
                status, why = classify_error(exc, spec)
                entry.update(status=status, api_used="fallback",
                             reason=f"API principale : {why} — Repli : {_exo_text(exo_exc)}")
                return entry
            entry["api_used"] = "fallback"
        entry["event_count"] = len(found.records)
        entry["status"] = "collected" if found.records else "empty"
        if object_ids is None:  # filtrée sur l'UPN : rétention propre au compte ; fichiers partagés : leur extracteur
            days, basis = ual_retention(self.caps, self._retention_user())
            begin = parse_utc(start)
            first = None
            if days is not None and begin < self.now - timedelta(days=days):
                oldest = to_iso(self.now - timedelta(days=days))
                entry["status"] = "partial_retention"
                first = f"Rétention de {days} jours ({basis}) : données disponibles depuis {oldest}"
            entry["reason"] = with_custom_policy([first, *other_services_notes(begin, self.now, days)])
        if primary_error is not None:
            _, why = classify_error(primary_error, spec)
            entry["status"] = "fallback_used"
            entry["reason"] = _then(entry["reason"], f"API principale en échec : {why}")
        self._say_cut(found.cut, entry)
        return entry

    def _exo_token_announced(self) -> str | None:
        """Jeton Exchange obtenu en silence ; sans lui, la seconde connexion est annoncée une fois."""
        self.stop.check()
        token = self.exo_token()
        if token is None and not self.launch.announced:
            self.launch.announced = True
            self.message(f"Exchange Online : aucun jeton sans nouvelle autorisation. {EXO_WINDOW_NOTICE}")
        return token

    def _exo(self, params: dict) -> Iterator[dict]:
        """Messages de la session Exchange. À l'arrêt, son processus est terminé : la fin qu'il annonce n'est pas un échec. Chaque
        commande va dans le détail des appels, et nulle part ailleurs. Une autre lecture qui s'en sert finit d'abord."""
        with alone(self.launch.exchange, self.stop):
            try:
                for msg in self.launch.exo_runner(params):
                    if self.calls.exchange(msg):
                        continue
                    if msg.get("type") == "error":
                        self.stop.check()
                    yield msg
                    self.stop.check()
            finally:
                self.calls.unanswered()

    def _ual_exo(self, start: str, end: str, raw_source: str = "ual", operations: list[str] | None = None,
                 object_ids: list[str] | None = None, sorter=None, names: list[str] | None = None) -> list[dict]:
        """sorter : trie chaque page avant toute écriture ; celle du tenant n'a pas de filtre de compte. names : noms du compte."""
        token = self._exo_token_announced()
        operations = operations if operations is not None else self.ual_operations
        if object_ids is not None:
            params = exo_bridge.build_params(None, self.analyst(), start, end, token, object_ids=object_ids)
            command = f"Search-UnifiedAuditLog -ObjectIds {', '.join(object_ids)}"
        elif isinstance(sorter, tenant_search.Sorter):
            params = exo_bridge.build_params(None, self.analyst(), start, end, token, operations=operations)
            command = "Search-UnifiedAuditLog -Operations (effacement des traces)"
        else:
            wanted = self._filters(names)
            params = exo_bridge.build_params(wanted if len(wanted) > 1 else wanted[0], self.analyst(), start, end, token, operations=operations)
            command = f"Search-UnifiedAuditLog -UserIds {', '.join(wanted)}"
        records: list[dict] = []
        say = (lambda text: self.message(tenant_search.safe_message(text))) if isinstance(sorter, tenant_search.Sorter) else self.message
        for window, body in exo_bridge.search_ual(params, say, runner=self._exo):
            if sorter:
                body = sorter.page(body)
            ref = self._save_page(raw_source, body, f"{command} {window}")
            records.extend(_with_ref(body, ref))
        return records

    def signins_from_ual(self, why: str, license_issue: bool = True) -> None:
        spec = sources_mod.source("signins")
        fb = spec["fallback"]
        if self.ual_records is None:
            raise RuntimeError(f"repli impossible : l'UAL n'a pas été collectée. {why}")
        ops = set(fb["operations"])
        found = [u for r in self.ual_records if (u := ual_record(r["record"]))["operation"] in ops]
        count = len(found)
        for u in found:
            for ident in ual_keys(u["audit"])[0]:
                self._signed_by(ident, u["upn"], u["ts_utc"])
        st = self._retention_status("ual", count)
        if license_issue:
            reasons = [why, fb["reason"].strip()]
        else:
            reasons = [why, f"Connexions tirées de l'UAL ({' / '.join(fb['operations'])})."]
        if st["status"] == "partial_retention":
            reasons.append(st["reason"])
        said = {"status": "fallback_used", "reason": " ".join(reasons)}
        self._say_cut(self.ual_cut, said)
        self._record(self._entry("signins", api_used="fallback", endpoint=f"UAL ({', '.join(fb['operations'])})",
                                 from_utc=st["from_utc"], event_count=count, **said))

    def collect_account_user(self) -> None:
        """Compte Entra : identifiant objet, licences, plans de service, synchronisation AD et état du
        compte (création, activation, dernier changement de mot de passe), en un appel. L'identifiant connu le suit quand il est renommé,
        supprimé ou recréé ; inconnu, l'outil cherche à qui est l'adresse."""
        who = self._who()
        as_typed = bool(who.chosen.get("as_typed")) and who.user is None
        # Une erreur de Microsoft n'y change rien ; seule une fiche lue fait foi.
        self._why_unread = unread_reason(self.case, who, self._previous.get(sources_mod.USER_SOURCE))
        if who.account_id is None and as_typed:
            self._why_unread = UNKNOWN_UNREAD
            self._record(self._unread(sources_mod.USER_SOURCE))
            return
        # Recréé avec la même adresse, le compte a un autre identifiant : c'est la même personne.
        for path in dict.fromkeys(filter(None, (who.account_id, None if as_typed and who.account_id else who.base))):
            url = f"{account_search.user_path(path)}?$select={USER_FIELDS}"
            try:
                page = self.graph.get(url)
            except GraphError as err:
                if err.status != 404:
                    raise  # règle commune (rôle, licence, erreur)
                continue
            self._why_unread = None
            self._user_read(who, page, self._state_entry(sources_mod.USER_SOURCE, 1, f"GET {url}"))
            return
        if who.account_id is None:
            raise account_search.search(self.graph, who.typed)
        self._why_unread = UNKNOWN_UNREAD if as_typed else DELETED_UNREAD
        url = f"/v1.0/directory/deletedItems/{who.account_id}?$select={USER_FIELDS},deletedDateTime"
        try:
            page = self.graph.get(url)
        except GraphError as err:
            self._gone(url, err)
            return
        deleted = iso_or_none(page.data.get("deletedDateTime"))
        entry = self._state_entry(sources_mod.USER_SOURCE, 1, f"GET {url}", f"compte supprimé le {day(deleted)}" if deleted else "compte supprimé")
        self._user_read(who, page, entry | {"gone": "deleted", "deleted_utc": deleted})

    def _user_read(self, who: Identity, page, entry: dict) -> None:
        self._save_page(sources_mod.USER_SOURCE, page.body, page.url)
        self.user = page.data
        self._record(entry)
        self._files_read += 1
        now = self._who()
        if who.user is not None and now.account_id == who.account_id and now.base != who.base:
            self.message(f"Compte renommé : `{who.base}` est devenu `{now.base}`.")

    def _gone(self, url: str, err: GraphError) -> None:
        """Ni actif, ni parmi les comptes supprimés ; ou Microsoft refuse de lire ceux-ci : la source est alors en échec, et le reste se lit de même."""
        from .identity import GONE_TEXT

        self.user = user_from_case(self.case)
        self.user_read_utc = user_read_utc(self.case) if self.user is not None else None
        if err.status == 404:
            entry = self._unread(sources_mod.USER_SOURCE) | {"reason": GONE_TEXT}
        else:
            status, why = classify_error(err, sources_mod.source(sources_mod.USER_SOURCE))
            entry = self._entry(sources_mod.USER_SOURCE, status=status, api_used="primary", endpoint=f"GET {url}", from_utc=to_iso(self.now), to_utc=to_iso(self.now),
                                reason=f"Compte introuvable parmi les comptes actifs ; comptes supprimés non lus : {why}")
        self._record(entry | {"gone": "gone"})

    def _unread(self, sid: str) -> dict:
        """Source que Microsoft ne donne pas d'un compte supprimé ou inconnu : pas demandée, et pas en échec. Sa dernière lecture reste."""
        entry = self._entry(sid, status="no_account", endpoint=sources_mod.source(sid)["endpoint"], reason=self._why_unread,
                            from_utc=to_iso(self.now), to_utc=to_iso(self.now))
        kept = finished_entry(self._previous.get(sid) or shown_of(self.case, sid))
        return entry | ({"last_read": kept} if kept and kept["status"] != "no_account" else {})

    def _user_id(self) -> str | None:
        return (self.user or {}).get("id") or self._who().account_id

    def _no_user_reason(self) -> str:
        """Raison d'une source sans identifiant du compte, suivie de la cause de l'échec du Compte Entra."""
        entry = next((e for e in self.report["sources"] if e["source_id"] == sources_mod.USER_SOURCE), None)
        cause = (entry or {}).get("reason")
        return f"{NO_USER_ID_REASON} — {cause}" if cause else NO_USER_ID_REASON

    def collect_entra_audit(self) -> None:
        """Audit Entra par et sur le compte, filtré par son identifiant objet (jamais par l'UPN).

        Lu en beta, seule version qui donne le navigateur (userAgent) ; version refusée, la même lecture est refaite en v1.0. Un
        refus après une page écrite est un échec : la source ne mêle jamais deux lectures.
        """
        urls = [f"/{version}/auditLogs/directoryAudits" for version in ("beta", "v1.0")]
        user_id = self._user_id()
        if user_id is None:  # aucune requête : un filtre par UPN n'est pas un repli
            self._record(self._entry("entra_audit", status="error", api_used="primary", endpoint=f"GET {urls[0]}",
                                     reason=self._no_user_reason()))
            return
        seen: set[str] = set()
        before = self._page_no.get("entra_audit", 0)
        # Celui d'un compte supprimé puis recréé, trouvé dans les connexions, aussi.
        ids = [user_id, *(i for i in sorted(self._who().previous) if guid_of(i) and i != user_id)]
        for url in urls:
            try:
                for ident in ids:
                    self._read_entra_audit(url, ident, seen)
                break
            except GraphError as err:
                if url == urls[-1] or err.status not in VERSION_REFUSED or self._page_no.get("entra_audit", 0) != before:
                    raise
                self.message(f"Audit Entra : Microsoft refuse la version beta ({err}). Même lecture en v1.0, sans le navigateur.")
        st = self._retention_status("entra_audit", len(seen))
        self._record(self._entry("entra_audit", api_used="primary", endpoint=f"GET {url}", **st))

    def _read_entra_audit(self, url: str, user_id: str, seen: set[str]) -> None:
        oid = user_id.replace("'", "''")
        period = f"activityDateTime ge {self.part['from_utc']} and activityDateTime le {self.part['to_utc']}"
        for who in (f"initiatedBy/user/id eq '{oid}'", f"targetResources/any(t: t/id eq '{oid}')"):
            for page in self.graph.iter_pages(url, params={"$filter": f"{period} and {who}"}):
                self._save_page("entra_audit", page.body, page.url)
                for item in page.data.get("value", []):
                    seen.add(item.get("id"))

    def _user_path(self) -> str:
        """L'identifiant, dès qu'il est connu : l'adresse du dossier a pu être donnée à un collègue."""
        return account_search.user_path(self._user_id() or self._who().base)

    def _graph_pages(self, source_id: str, url: str, params: dict | None = None) -> list[dict]:
        """Toutes les pages d'une liste Graph, écrites dans raw/<source_id>/<run>/ ; renvoie les éléments."""
        items: list[dict] = []
        for page in self.graph.iter_pages(url, params=params):
            self._save_page(source_id, page.body, page.url)
            items.extend(page.data.get("value", []))
        return items

    def _state_entry(self, source_id: str, count: int, endpoint: str, reason: str | None = None) -> dict:
        """Entrée d'une photo d'état : elle vaut pour l'heure de la collecte, pas pour la période."""
        return self._entry(source_id, status="collected" if count else "empty", api_used="primary",
                           endpoint=endpoint, event_count=count, reason=reason,
                           from_utc=to_iso(self.now), to_utc=to_iso(self.now))

    def collect_account_mfa(self) -> None:
        url = f"{self._user_path()}/authentication/methods"
        items = self._graph_pages("account_mfa", url)
        self._record(self._state_entry("account_mfa", len(items), f"GET {url}"))

    def collect_account_devices(self) -> None:
        base = self._user_path()
        seen = {d.get("id") for rel in ("registeredDevices", "ownedDevices")
                for d in self._graph_pages("account_devices", f"{base}/{rel}")}
        self._record(self._state_entry("account_devices", len(seen - {None}),
                                       f"GET {base}/registeredDevices, /ownedDevices"))

    def collect_account_oauth(self) -> None:
        base = self._user_path()
        grants = self._graph_pages("account_oauth", f"{base}/oauth2PermissionGrants")
        assignments = self._graph_pages("account_oauth", f"{base}/appRoleAssignments")
        # Fiche de chaque service principal, une fois par identifiant : client d'un
        # consentement (nom, éditeur, tenant propriétaire), ressource d'une
        # attribution (appRoles).
        ids = {g.get("clientId") for g in grants} | {a.get("resourceId") for a in assignments}
        missing = []
        for sp_id in sorted(ids - {None}):
            url = (f"/v1.0/servicePrincipals/{urllib.parse.quote(sp_id)}"
                   "?$select=id,appId,displayName,appRoles,appOwnerOrganizationId,verifiedPublisher")
            try:
                page = self.graph.get(url)
            except Exception as exc:  # nom et éditeur restent « non disponible », la source n'échoue pas
                missing.append(f"{sp_id} ({exc})")
                continue
            self._save_page("account_oauth", page.body, page.url)
        reason = ("Fiches de service principal non lues pour : " + "; ".join(missing)) if missing else None
        self._record(self._state_entry("account_oauth", len(grants) + len(assignments),
                                       f"GET {base}/oauth2PermissionGrants, /appRoleAssignments", reason))

    def collect_account_apps(self) -> None:
        """Fiche, autorisations et journal de chaque application du compte, triés avant écriture : des autres employés,
        seul le nombre est gardé. D'une application de Microsoft que le compte n'a pas autorisée, la fiche seule, quand rien ne dit à qui elle est."""
        from . import app_events, applications  # applications lit la base, qui importe ce module

        spec, user_id = sources_mod.source("account_apps"), self._user_id()
        if not user_id:  # sans lui, les autorisations des autres ne se distinguent pas
            self._record(self._entry("account_apps", status="error", api_used="primary", endpoint=spec["endpoint"], reason=self._no_user_reason(),
                                     from_utc=to_iso(self.now), to_utc=to_iso(self.now)))
            return
        missing, failures, read, objects, whole = [], [], 0, {}, []

        def attempt(name: str, what: str, ask: Callable[[], None]) -> bool:
            try:
                ask()
            except Exception as exc:  # les autres applications se lisent quand même
                failures.append(exc)
                missing.append(f"{name}, {what} ({exc})")
                return False
            return True

        def write(app_id: str | None, what: str, url: str, items: list[dict], kept: list[dict], others: int = 0, **more) -> None:
            self._save_page("account_apps", app_events.sorted_page(app_id, what, items, kept, others, **more), url)

        def listed(url: str, params: dict | None = None) -> list[dict]:
            return [i for page in self.graph.iter_pages(url, params=params) for i in page.data.get("value") or []]

        for app in applications.to_read(self.case):
            where = f"/v1.0/servicePrincipals(appId='{app.app_id}')" if app.app_id else f"/v1.0/servicePrincipals/{urllib.parse.quote(app.object_id)}"
            found: dict = {}

            def read_file() -> None:
                url = f"{where}?$select=id,appId,displayName,accountEnabled,disabledByMicrosoftStatus,appOwnerOrganizationId,verifiedPublisher"
                try:
                    found.update(self.graph.get(url).data)
                except GraphError as err:
                    if err.status != 404:
                        raise
                    write(app.app_id, "fiche", url, [], [], missing=True, object_id=app.object_id)
                    return
                write(app.app_id or str(found.get("appId") or "").lower() or None, "fiche", url, [found], [found])

            if not attempt(app.name, "fiche", read_file):
                continue
            read += 1
            if not found or not (app.authorized or not applications.by_microsoft(found.get("appOwnerOrganizationId"))):
                continue
            app_id, base = str(found.get("appId") or app.app_id or "").lower(), f"/v1.0/servicePrincipals/{urllib.parse.quote(found['id'])}"
            objects[found["id"]] = app_id

            def read_grants() -> None:
                items = listed(f"{base}/oauth2PermissionGrants")
                kept, others = app_events.kept_grants(items, user_id)
                write(app_id, "grants", f"{base}/oauth2PermissionGrants", items, kept, others)

            def read_roles() -> None:
                items = [r for r in listed(f"{base}/appRoleAssignments") if r.get("principalId") == found["id"]]
                write(app_id, "roles", f"{base}/appRoleAssignments", items, items)
                for resource in sorted({r.get("resourceId") for r in items} - {None, *whole}):
                    url = f"/v1.0/servicePrincipals/{urllib.parse.quote(resource)}?$select=id,displayName,appRoles"
                    api = self.graph.get(url).data
                    whole.append(resource)
                    write(None, "api", url, [api], [api])

            def read_journal() -> None:
                flt = spec["journal_filter"].replace("{id}", found["id"])
                items = listed("/v1.0/auditLogs/directoryAudits", {"$filter": flt})
                write(app_id, "journal", f"/v1.0/auditLogs/directoryAudits?$filter={flt}", items, app_events.kept_events(items, [found["id"]], user_id))

            attempt(app.name, "autorisations", read_grants)
            attempt(app.name, "permissions d'application", read_roles)
            attempt(app.name, "journal", read_journal)
        if objects:
            def read_permissions() -> None:
                flt = " or ".join(f"activityDisplayName eq '{a}'" for a in app_events.PERMISSION_ACTIVITIES)
                items = listed("/v1.0/auditLogs/directoryAudits", {"$filter": flt})
                write(None, "journal", f"/v1.0/auditLogs/directoryAudits?$filter={flt}", items, app_events.kept_events(items, objects, user_id), apps=sorted(objects.values()))
            attempt("toutes", "journal des permissions", read_permissions)
        if failures and not read:
            raise failures[0]
        self._record(self._state_entry("account_apps", read, spec["endpoint"], "Applications non lues en entier : " + " ; ".join(missing) if missing else None))

    def collect_account_roles(self) -> None:
        user_id = self._user_id()  # lu par la source Compte Entra : /users n'est pas relu
        if not user_id:  # aucune requête
            self._record(self._entry("account_roles", status="error", api_used="primary",
                                     endpoint=sources_mod.source("account_roles")["endpoint"],
                                     reason=self._no_user_reason(), from_utc=to_iso(self.now), to_utc=to_iso(self.now)))
            return
        url = "/v1.0/roleManagement/directory/roleAssignments"
        flt = f"principalId eq '{user_id.replace(chr(39), chr(39) * 2)}'"
        assignments = self._graph_pages("account_roles", url, params={"$filter": flt})
        missing = []
        for definition in sorted({a.get("roleDefinitionId") for a in assignments} - {None}):
            try:
                page = self.graph.get(f"/v1.0/roleManagement/directory/roleDefinitions/{urllib.parse.quote(definition)}")
            except Exception as exc:
                missing.append(f"{definition} ({exc})")
                continue
            self._save_page("account_roles", page.body, page.url)
        reason = ("Noms de rôles non lus pour : " + "; ".join(missing)) if missing else None
        self._record(self._state_entry("account_roles", len(assignments), f"GET {url}", reason))

    def collect_tenant_domains(self) -> None:
        """Identifiant, nom et domaines vérifiés du tenant, pour external_forwarding, la 6e règle
        et le nom du client dans la copie LLM."""
        url = "/v1.0/organization"
        select = "id,displayName,verifiedDomains"
        orgs = self._graph_pages("tenant_domains", url, params={"$select": select})
        names = {d.get("name") for o in orgs for d in o.get("verifiedDomains") or []} - {None, ""}
        self._record(self._state_entry("tenant_domains", len(names), f"GET {url}?$select={select}"))

    # --- recherches faites sur demande ------------------------------------------------------
    def collect_searches(self) -> None:
        """Attend l'historique de persistance et l'effacement des traces, cherchés à côté du reste sur la période du dossier (_search_on_demand)."""
        if self._searching is None:
            return
        self._refresh("sources")  # plusieurs minutes d'attente : ce qui est lu s'affiche avant
        self._searching.wait()

    def _search_on_demand(self) -> None:
        """Première partie de chaque recherche faite sur demande, toutes à la fois ; la suivante d'une source attend son résultat, et une partie en
        échec les arrête : elle est lue en entier, ou pas du tout. L'échec de l'une ne touche pas l'autre.

        Distinctes de celle des connexions : db._signins_plan lit l'entrée ual et sa clé operations, qu'une recherche commune changerait.
        """
        self.audit_settings()
        waiting = [self._on_demand_search(sid, 0) for sid in self._on_demand]

        def keep(s: _Search) -> None:
            reading = self._on_demand[s.source]
            self._read_on_demand(s, reading)
            if not reading.failed and s.part + 1 < len(reading.spans):
                waiting.append(self._on_demand_search(s.source, s.part + 1))
        self._together(waiting, keep)

    def _on_demand_search(self, sid: str, i: int) -> _Search:
        reading = self._on_demand[sid]
        with self._reading(reading, i):
            start, end = self.part["from_utc"], self.part["to_utc"]
            return _Search(plan={"name": self._name(start, end, SEARCH_NAMES[sid]), "from_utc": start, "to_utc": end,
                                 **({"names": self._account_names()} if sid == PERSISTENCE_SOURCE else {})}, source=sid, part=i)

    def _read_on_demand(self, s: _Search, reading: _Reading) -> None:
        with self._reading(reading, s.part):
            try:
                self._collect_on_demand(s)
            except Exception as exc:  # une source en échec n'arrête pas les autres
                status, reason = classify_error(exc, sources_mod.source(s.source))
                self._record(self._entry(s.source, status=status, reason=reason, endpoint=sources_mod.source(s.source)["endpoint"]) | self._searched_names(s.plan))
            reading.failed = self._read[-1][s.source]["status"] not in FINISHED

    # --- plusieurs recherches à la fois ------------------------------------------------------------------------------------------
    def _announce(self, s: _Search) -> None:
        self.on_progress({"type": "source_start", "source_id": s.source})

    def _announce_all(self, found: list[_Search]) -> None:
        for s in found:
            if not s.announced:
                s.announced = True
                self._announce(s)

    def _opened(self, s: _Search) -> dict:
        return self._open_search(s.plan["from_utc"], s.plan["to_utc"], s.plan["name"], search_operations(s.source), everyone=s.source == TENANT_SOURCE,
                                 names=s.plan.get("names"))

    def _may_read(self, s: _Search, left: list[_Search]) -> bool:
        """Le tri de la recherche du tenant prend le nom de la boîte."""
        return s.source != TENANT_SOURCE or self._settled.is_set() and (self._mailbox is None or not self._mailbox.is_alive())

    def _wait_to_read(self) -> None:
        """Toutes sont finies chez Microsoft : il ne manque que la boîte."""
        self._settled.wait(0.2)
        if self._mailbox is not None:
            self._mailbox.join(0.2)
        self.stop.check()

    def _together(self, waiting: list[_Search], keep: Callable[[_Search], None]) -> None:
        """Crée toutes les recherches, dans l'ordre et chacune à son tour dans la file du lancement, puis lit chacune dès qu'elle finit (keep, qui
        peut en ajouter à waiting). Quoi qu'il arrive, leurs places sont rendues."""
        waiter, queue = Waiter(), self.launch.queue
        started: list[_Search] = []
        try:
            while waiting or started:
                while waiting and self._start(waiting, started, waiter):
                    pass
                left = [*waiting, *started]
                if ready := next((s for s in started if s.over and self._may_read(s, left)), None):
                    started.remove(ready)
                    keep(ready)
                    continue
                pending = [s for s in started if not s.over]
                if any([self._ended(s) for s in pending]):  # une liste : l'état de chacune est demandé
                    continue
                if not pending and not waiting:
                    self._wait_to_read()
                    continue
                waited = queue.pause(self.poll_interval, self.stop, self.sleep)
                for s in pending:
                    s.waited += waited
        finally:
            for s in started:
                if s.query:
                    queue.over(s.query["id"])

    def _start(self, waiting: list[_Search], started: list[_Search], waiter: Waiter) -> bool:
        """Crée la première qui attend ; faux si elle attend encore. Refusées jusqu'au bout, toutes celles qui attendent sont en échec."""
        s = waiting[0]
        self._announce_all(waiting[:1])
        self.ual_operations = None
        try:
            s.query = self._create_in_turn(waiter, lambda: self._under_fewer(s.plan, lambda: self._opened(s)))
        except CreationRefused as exc:
            self._announce_all(waiting)
            for left in waiting:
                left.error, left.over = exc, True
            started += waiting
            waiting.clear()
            return True
        except Exception as exc:
            s.error, s.over = exc, True
        else:
            if s.query is None:
                if waiter.busy:
                    self._say_waiting([w.plan["name"] for w in waiting])
                return False
        started.append(waiting.pop(0))
        return True

    def _ended(self, s: _Search) -> bool:
        """Demande son état ; vrai si elle vient de finir, ou d'échouer."""
        try:
            s.over = self._finished(s)
        except Exception as exc:
            s.error, s.over = exc, True
        if s.over:
            self.launch.queue.over(s.query["id"])
        return s.over

    @contextmanager
    def _reading(self, reading: _Reading, i: int) -> Iterator[None]:
        """Partie en cours de lecture d'une source, pendant que l'autre recherche attend la sienne."""
        kept = self.part, self._more, self._read, self._asked, self._names
        self.part, self._more = _part_period(self.period, reading.spans[i]), i + 1 < len(reading.spans)
        self._read, self._asked, self._names = reading.read, reading.asked, reading.names
        try:
            yield
        finally:
            self.part, self._more, self._read, self._asked, self._names = kept

    def _collect_on_demand(self, s: _Search) -> None:
        """Résultat d'une recherche finie : par Graph, sinon par Exchange."""
        from .lines import LABELS, line_of  # lines importe ce module

        sid = s.source
        spec, ops, label = sources_mod.source(sid), search_operations(sid), "Persistance" if sid == PERSISTENCE_SOURCE else LABELS[line_of(sid)]
        start, end = self.part["from_utc"], self.part["to_utc"]
        make = self._sorter if sid == TENANT_SOURCE else lambda: self._name_sorter(s.plan["names"])
        sorter = make()
        primary_error = None
        try:
            if s.query is None:
                raise s.error
            found = self._finish_search(s.query, sid, sorter, over=s)
            api, endpoint = "primary", spec["endpoint"]
        except AuditQueryUncertain as exc:  # recherche peut-être créée, ou refusée, ou dont l'état l'est : la source échoue, sans repli
            self._record(self._entry(sid, status="error", api_used="primary", endpoint=spec["endpoint"], reason=str(exc)) | self._searched_names(s.plan))
            return
        except Exception as exc:
            primary_error = exc
            retired = self._fallback_retired(spec)
            if retired:  # repli non tenté : la source prend le statut de l'API principale
                status, why = classify_error(exc, spec)
                self.message(f"{label} : l'API Graph a échoué ({exc}). {retired[0].upper()}{retired[1:]}.")
                self._record(self._entry(sid, status=status, api_used="primary", endpoint=spec["endpoint"], reason=f"API principale : {why} — {retired}") | self._searched_names(s.plan))
                return
            self.message(f"{label} : l'API Graph a échoué ({exc}). Repli sur Search-UnifiedAuditLog.")
            sorter = make()  # les pages déjà lues par Graph ne comptent plus
            try:
                found = _Found(self._ual_exo(start, end, raw_source=sid, operations=ops, sorter=sorter, names=s.plan.get("names")))
            except Exception as exo_exc:
                status, why = classify_error(exc, spec)
                self._record(self._entry(sid, status=status, api_used="fallback", endpoint=spec["fallback"]["method"],
                                         reason=f"API principale : {why} — Repli : {_exo_text(exo_exc)}") | self._searched_names(s.plan))
                return
            api, endpoint = "fallback", spec["fallback"]["method"]
        st = self._tenant_retention(len(found.records)) if sid == TENANT_SOURCE else self._retention_status(sid, len(found.records))
        if primary_error is not None:
            _, why = classify_error(primary_error, spec)
            st["reason"] = _then(st["reason"], f"API principale en échec : {why}")
            st["status"] = "fallback_used"
        self._say_cut(found.cut, st)
        entry = self._entry(sid, api_used=api, endpoint=endpoint, **st)
        entry["operations"] = ops
        if sid == TENANT_SOURCE:
            entry.update(discarded=sorter.discarded, unidentified=sorter.unidentified)
            self.message(f"{label} : {tenant_search.discarded_text(sorter.discarded, sorter.unidentified)}")
        else:
            entry = self._with_names(entry, sid, s.plan, sorter, (start, end))
        self._record(entry)

    def _sorter(self) -> tenant_search.Sorter:
        """Tri d'une recherche du tenant. La dernière fiche lue sert même quand Entra ne trouve plus le compte : sans ses alias, un transfert
        posé sur sa boîte serait écarté."""
        who = self._who().copy()
        if name := tenant_search.mailbox_name(self.case):  # lu à côté, par ce lancement
            who.names.add(name.casefold())
        return tenant_search.Sorter(who)

    def _tenant_retention(self, count: int) -> dict:
        """Une commande se garde selon la licence de celui qui l'a faite : seule la durée la plus courte est garantie, quelle que soit la
        licence du compte."""
        days, requested = _short_retention(), self.part["from_utc"]
        out = {"from_utc": requested, "event_count": count, "reason": None, "status": "collected" if count else "empty"}
        oldest = self.now - timedelta(days=days)
        if parse_utc(requested) < oldest:
            since = to_iso(min(oldest, parse_utc(self.part["to_utc"])))
            out.update(status="partial_retention", from_utc=since, reason=with_custom_policy([
                f"Rétention de {days} jours (commandes d'un auteur sans Audit Premium) : période demandée depuis {requested}, couverture garantie depuis {to_iso(oldest)}"]))
        return out

    def audit_settings(self) -> None:
        """Réglages d'audit jamais demandés dans ce dossier, lus avant une recherche dans l'audit unifié : ils disent ce que son
        silence prouve. Une collecte qui lit la boîte les lit avec elle. Un échec n'arrête rien, et un
        arrêt pendant leur lecture ne laisse pas d'issue : la recherche suivante les demandera."""
        from .lines import SETTINGS_TEXT, settings_asked  # lines importe ce module

        if "runs" in self.report and (self.retry is None or SETTINGS_SOURCE in self.retry):
            return
        with alone(self.launch.settings, self.stop):  # une autre recherche du lancement les lit peut-être
            if settings_asked(self.case):
                return
            self.message(SETTINGS_TEXT)
            self.collect_mailbox([SETTINGS_SOURCE], self._record_settings)

    def _record_settings(self, entry: dict) -> None:
        """Issue de cette lecture, sans lancement de collecte : « Boîte aux lettres » reste une ligne non demandée."""
        entry["before_search"] = True
        self.case.close_pages(SETTINGS_SOURCE, self.run)
        if "runs" in self.report:  # pendant une collecte
            with self._guard:
                self._keep(entry)
                self._put(entry)
                self._save()
        else:
            report = self.case.read_collection()
            report["sources"] = [e for e in report["sources"] if e["source_id"] != SETTINGS_SOURCE] + [entry]
            self.case.write_collection(report)
        self.on_progress({"type": "source_done", "entry": entry})

    def collect_mailbox(self, only: list[str] | None = None, record: Callable[[dict], object] | None = None) -> None:
        """Type de destinataire, règles, transfert, permissions et réglages d'audit de la boîte,
        par la session Exchange.

        Sans module Exchange, ces sources ne sont pas extraites ; les autres ne
        sont pas touchées. only : sources de boîte à lire (rattrapage) ; une
        source non listée n'est pas interrogée. record : où va l'issue de chacune.
        """
        record = record or self._record
        wanted = list(only) if only is not None else list(sources_mod.MAILBOX_SOURCES)
        endpoints = {sid: sources_mod.source(sid)["endpoint"] for sid in wanted}
        for sid in wanted:
            self.on_progress({"type": "source_start", "source_id": sid})
        if "runs" not in self.report:  # réglages lus avant une extraction
            self._why_unread = unread_reason(self.case, self._who())
        if self._why_unread:
            for sid in wanted:
                record(self._unread(sid))
            return
        address = self._who().base  # jamais une adresse que le compte n'a plus : elle est peut-être à un collègue
        counts: dict[str, int] = {}
        errors: dict[str, str] = {}
        # Échecs qui ne disent rien de la boîte (Get-User, réglages du tenant) : la règle des plans n'y joue pas.
        no_plans_rule: set[str] = set()
        recipient_type = None  # RecipientTypeDetails lu à ce lancement, None sinon
        failure = None
        try:
            params = exo_bridge.mailbox_params(address, self.analyst(), self._exo_token_announced(),
                                               sources=None if only is None else wanted)
            with closing(self._exo(params)) as messages:  # rend la session à la lecture suivante
                for msg in messages:
                    kind = msg.get("type")
                    sid = msg.get("source")
                    if kind in ("info", "auth_prompt"):
                        self.message(msg.get("message", ""))
                    elif kind == "page" and sid in endpoints:
                        body = msg.get("_raw") or json.dumps(msg, ensure_ascii=False).encode("utf-8")
                        self._save_page(sid, body, endpoints[sid].replace("<upn>", address))
                        counts[sid] = counts.get(sid, 0) + len(msg.get("records") or [])
                        if sid == sources_mod.RECIPIENT_SOURCE:
                            first = next((r for r in msg.get("records") or [] if isinstance(r, dict)), {})
                            recipient_type = first.get("RecipientTypeDetails")
                    elif kind == "source_error" and sid in endpoints:
                        errors[sid] = msg.get("message") or "erreur inconnue"
                        if sid == sources_mod.RECIPIENT_SOURCE or msg.get("plans_rule") is False:
                            no_plans_rule.add(sid)
                    elif kind == "error":
                        if msg.get("code") == exo_bridge.MODULE_MISSING:
                            failure = f"Non extrait (module EXO absent) : {msg.get('message')}"
                        elif "AADSTS70008" in (msg.get("message") or ""):
                            failure = f"{AADSTS70008_REASON} — {msg.get('message')}"
                        else:
                            failure = f"Exchange Online : {msg.get('message', 'erreur inconnue')}"
                        break
                    elif kind == "done":
                        break
        except Exception as exc:  # session interrompue : les trois sources en échec, pas la collecte
            failure = (f"{AADSTS70008_REASON} — {exc}" if "AADSTS70008" in str(exc)
                       else f"Exchange Online : {type(exc).__name__}: {exc}")
        for sid in wanted:
            if sid in counts and sid not in errors:
                record(self._state_entry(sid, counts[sid], endpoints[sid]))
                continue
            if sid in self._keep_on_failure:  # réémise par le rattrapage : l'entrée précédente reste
                continue
            status, reason = "error", errors.get(sid) or failure or "aucune réponse d'Exchange pour cette source"
            if sid in errors and sid not in no_plans_rule:
                # La commande a échoué, la connexion non : le type de destinataire, puis les plans, décident.
                status, reason = mailbox_failure(self.user, errors[sid], self.user_read_utc, recipient_type)
            record(self._entry(sid, status=status, api_used="primary", endpoint=endpoints[sid],
                               reason=reason, from_utc=to_iso(self.now), to_utc=to_iso(self.now)))

    def derived_counts(self) -> list[dict]:
        """Décomptes de collection.json : jamais calculés à la collecte initiale.

        Son UAL est absente ou restreinte aux connexions : un 0 dirait « aucun
        accès » pour des opérations qui n'ont pas été demandées.
        """
        return derived_counts(None, DERIVED_PENDING_REASON)


    def collect_tenant_changes(self) -> dict:
        """Constat des créations dans le tenant : recherches Purview et consentement.

        Le statut vaut verified si au moins un événement de consentement est
        trouvé, unverified sinon, avec la raison. Aucune valeur ne signifie que
        rien n'a été créé : le journal d'audit Entra peut être en retard.
        """
        out = {"status": "unverified", "reason": None, "audit_queries": self.audit_queries, "items": []}
        info = self.auth.auth_info() if self.auth else {}
        login, oid = info.get("interactive_login_utc"), info.get("account_object_id")
        if self.auth is not None and self.auth.login_error:
            out["reason"] = ("Connexion interactive en échec : un consentement a pu être donné avant l'échec, "
                             "mais sans jeton le journal d'audit Entra n'est pas lisible.")
            return out
        if not login:
            out["reason"] = ("Aucune connexion interactive pendant cette collecte (jeton déjà en cache) : "
                             "aucun consentement n'a pu y être donné.")
            return out
        if not oid:
            out["reason"] = "Identifiant du compte connecté (oid) non disponible : journal d'audit Entra non interrogé."
            return out
        self.message("Constat : recherche des créations dans le journal d'audit Entra.")
        spec = sources_mod.load_sources()["tenant_changes"]
        activities, notes = set(spec["activities"]), spec.get("notes") or {}
        start = parse_utc(login)
        flt = f"initiatedBy/user/id eq '{oid.replace(chr(39), chr(39) * 2)}' and activityDateTime ge {login}"
        error = None
        try:
            for page in self.graph.iter_pages("/v1.0/auditLogs/directoryAudits", params={"$filter": flt}):
                self._save_page("tenant_changes", page.body, page.url)
                for item in page.data.get("value", []):
                    # Filtre revérifié ici : jamais l'action d'un autre compte, ni une
                    # action antérieure à la connexion.
                    ts = item.get("activityDateTime")
                    initiator = ((item.get("initiatedBy") or {}).get("user") or {}).get("id")
                    if item.get("activityDisplayName") not in activities or initiator != oid:
                        continue
                    if not ts or parse_utc(ts) < start:
                        continue
                    target = next((t.get("displayName") or t.get("id") for t in item.get("targetResources") or []
                                   if t.get("displayName") or t.get("id")), None)
                    change = {"activity": item["activityDisplayName"], "activity_utc": to_iso(parse_utc(ts)),
                              "target": target, "audit_event_id": item.get("id")}
                    if item["activityDisplayName"] in notes:
                        change["note"] = notes[item["activityDisplayName"]]
                    out["items"].append(change)
        except Exception as exc:  # le constat n'arrête jamais la collecte
            error = f"{type(exc).__name__}: {exc}"
        if out["items"]:
            out["status"] = "verified"
            if error:
                out["reason"] = f"Lecture du journal d'audit Entra interrompue, liste peut-être incomplète : {error}"
        elif error:
            out["reason"] = f"Lecture du journal d'audit Entra en échec : {error}"
        else:
            out["reason"] = (f"Aucun événement de consentement trouvé dans le journal d'audit Entra depuis {login}. "
                             "Le journal peut avoir plusieurs minutes de retard : relancer une collecte plus tard "
                             "ou vérifier dans Entra › Journaux d'audit.")
        return out


UNCHECKED = "aucun événement trouvé, recherche non contrôlée"
# Services dont l'audit unifié garde les événements selon la licence du compte ; les autres (Teams…), selon la règle courte.
KEPT_LONGER = ("exchange", "sharepoint", "onedrive", "azureactivedirectory")


class SimultaneousSearches(Collector):
    """Recherches Purview lancées toutes à la fois.
    Une classe fille dit comment ouvrir chacune (_opened), et ce qu'est son résultat."""
    _known: list | None = None  # événements du dossier, auxquels une recherche par identifiant est comparée

    def _opened(self, s: _Search) -> dict:
        raise NotImplementedError

    def _named(self, s: _Search) -> dict:
        """Ce que le journal dit de plus que sa période, au départ d'une recherche."""
        return {}

    def _announce(self, s: _Search) -> None:
        self.on_progress({"type": "interval_start", "n": s.plan["n"], "display_name": s.plan["name"], "from_utc": s.plan["from_utc"], "to_utc": s.plan["to_utc"],
                          **self._named(s)})

    def _may_read(self, s: _Search, left: list[_Search]) -> bool:
        """Une session n'est lue qu'une fois les plages lues : son résultat leur est comparé."""
        return s.session is None or all(o.session for o in left)

    def _result(self, s: _Search, raw_source: str, label: str, exchange: bool, sorter=None,
                operations: list[str] | None = None) -> tuple[dict, list[dict]]:
        """(entrée du rapport, enregistrements gardés) d'une recherche finie. sorter : trie chaque page avant qu'elle soit écrite ; operations : pour
        le repli par Exchange."""
        def read() -> _Found:
            nonlocal records
            if s.query is None:
                raise s.error
            found = self._finish_search(s.query, raw_source, sorter, over=s)
            records = found.records
            return found

        from .names import discarded_text

        records: list[dict] = []
        n, names = s.plan["n"], s.plan.get("names")
        mine = sorter is None and (sorter := self._name_sorter(names)) is not None
        entry = self._ual_interval(n, s.plan["from_utc"], s.plan["to_utc"], s.plan["name"], raw_source, f"{label} {n}", operations, read=read,
                                   exchange=exchange, names=names, sorter=sorter if mine else None)
        names = s.plan.get("names")  # moins, si Microsoft a refusé la liste
        if names and names != [self.case.info.upn]:
            entry["names"] = names
        if refused := s.plan.get("refused_names"):
            entry["refused_names"] = refused
        if mine and sorter.discarded:
            entry["other_accounts"] = sorter.discarded
            self.message(f"{discarded_text(sorter.discarded)}.")
        return entry, records

    def _homes(self, report: dict, entry: dict) -> list[dict]:
        """Où le rapport dit ce que chacun des noms de cette recherche a couvert."""
        from . import names as names_mod

        return [names_mod.home(report, n, self.case.info.upn) for n in names_mod.of(entry, self.case.info.upn)]

    def _compare(self, entry: dict, belongs: Callable[..., bool], records: list[dict], what: str, everyone: bool = False) -> None:
        """Une recherche qui ne retrouve pas ce que le dossier a déjà de cet identifiant, sous les noms qu'elle a cherchés, et que Microsoft garde encore,
        est incomplète. what : « cette session », « cette application » ; everyone : cherchée sur toutes les boîtes, sans nom."""
        from . import names as names_mod
        from . import session_trail  # session_trail lit db, qui importe ce module

        who = self._who()
        asked = None if everyone else {n.lower() for n in names_mod.filters(who, names_mod.of(entry, self.case.info.upn))}

        if self._known is None:
            self._known = session_trail.account_events(self.case)
        days, _ = ual_retention(self.caps, self._retention_user())
        start, end = parse_utc(entry["from_utc"]), parse_utc(entry["to_utc"])

        def expected(e: session_trail.Event) -> bool:
            kept = days if e.workload in KEPT_LONGER or days is None else min(days, _short_retention())
            return belongs(e) and (asked is None or not e.by or e.by in asked) and start <= e.at <= end and (kept is None or e.at >= self.now - timedelta(days=kept))
        known, got = {e.id for e in self._known if expected(e)}, {ual_record(r["record"])["id"] for r in records}
        self._known += session_trail.events_of(records, who)
        if n := len(known - got):
            entry.update(status="incomplete", reason=_then(entry["reason"], f"1 événement déjà connu de {what} n'a pas été retrouvé." if n == 1 else
                                                           f"{n} événements déjà connus de {what} n'ont pas été retrouvés."))
        elif not known and not records:
            entry["reason"] = _then(entry["reason"], UNCHECKED)


class ActivityExtractor(SimultaneousSearches):
    """UAL complète, sans filtre d'opération, sur les intervalles des plages malveillantes.

    Une requête par intervalle, nommée « m365-investigator <case_id> activité <n> »
    (n compté sur toutes les extractions du dossier). Pages brutes dans
    raw/activity_ual/<run>/. activity.json est réécrit après chaque intervalle.

    sessions : recherches par identifiant de session, [(identifiant, début, fin)], nommées « … session <n> ». Toutes les recherches partent
    à la fois, et leurs pages vont au même endroit.
    """

    def __init__(self, case: Case, graph: GraphClient, intervals: list[tuple[str, str]], sessions: list[tuple[str, str, str]] | None = None, **kw):
        super().__init__(case, graph, period={"mode": "activity", "from_utc": None, "to_utc": None}, **kw)
        self.intervals, self.sessions = intervals, sessions or []
        self.caps = capabilities_from_case(case)
        self.activity = case.read_activity() or {
            "case_id": case.info.case_id, "extractions": [], "covered": [], "audit_queries": [], "derived": []}
        self.audit_queries = self.earlier_queries = self.activity["audit_queries"]  # les nouvelles requêtes s'y ajoutent
        # Deux extractions dans la même seconde auraient le même dossier brut : raw/ n'est jamais écrasé.
        base, k = self.run, 2
        while (case.raw_dir / "activity_ual" / self.run).exists():
            self.run, k = f"{base}-{k}", k + 1

    def _save_queries(self) -> None:
        self.case.write_activity(self.activity)

    def _stopped(self) -> None:
        """Arrêt demandé : l'intervalle coupé n'est ni couvert ni en échec, il reste à extraire."""
        self._save_queries()

    def _run_all(self) -> dict:
        extraction = {"run": self.run, "started_utc": to_iso(self.now), "finished_utc": None, "intervals": []}
        # Celles des plages d'abord.
        waiting = [_Search(plan=s) for s in activity_searches(self.case, self.intervals, self.activity)]
        waiting += [_Search(plan=s, session=s["session"]) for s in session_searches(self.case, self.sessions, self.activity)]
        self._left_behind([s.plan["query"] for s in waiting if s.plan["query"]])
        self._announce_all(waiting)  # dès le lancement : aucune n'est plus « en échec », et un arrêt laisse la trace de toutes
        self.audit_settings()
        self._together(waiting, lambda s: self._keep_interval(extraction, self._outcome(s)))
        extraction["finished_utc"] = to_iso(utcnow())
        try:
            self.activity["derived"] = derived_counts(_all_records(self.case, "activity_ual"))
        finally:  # page illisible (UnreadableRawFile) : l'extraction reste enregistrée, ses comptes attendent
            self.case.write_activity(self.activity)
        self.on_progress({"type": "done", "report": self.activity})
        return self.activity

    def _keep_interval(self, extraction: dict, entry: dict) -> None:
        """Issue d'une recherche, écrite avant de lire la suivante."""
        if not extraction["intervals"]:  # une extraction arrêtée avant son premier intervalle n'a rien extrait
            extraction.update(self._connection())
            self.activity["extractions"].append(extraction)
        extraction["intervals"].append(entry)
        self.case.close_pages("activity_ual", self.run)
        if entry["status"] in DATA_STATUSES:  # un intervalle en échec ne compte pas comme couvert
            span = {"from_utc": entry["from_utc"], "to_utc": entry["to_utc"]}
            for place in self._homes(self.activity, entry):
                if session := entry.get("session"):  # jamais dans covered : une plage nouvelle ne serait pas extraite
                    from .activity import session_key_in  # activity lit db, qui importe ce module

                    known = place.setdefault("covered_sessions", {})
                    key = session_key_in(known, session) or session
                    known[key] = _merge_iso(known.get(key, []) + [span])
                else:
                    place["covered"] = _merge_iso(place.get("covered", []) + [span])
        self.case.write_activity(self.activity)
        self.on_progress({"type": "interval_done", "entry": entry})

    def _opened(self, s: _Search) -> dict:
        return self._open_search(s.plan["from_utc"], s.plan["to_utc"], s.plan["name"], session=s.session, names=s.plan.get("names"))

    def _named(self, s: _Search) -> dict:
        return {**({"session": s.session} if s.session else {}), **({"names": s.plan["names"]} if s.plan.get("names") else {})}

    def _outcome(self, s: _Search) -> dict:
        """Résultat d'une recherche finie. Une session n'a pas de repli par Exchange."""
        entry, records = self._result(s, "activity_ual", "Session" if s.session else "Activité", s.session is None)
        if s.session:
            entry["session"] = s.session
            if entry["status"] in DATA_STATUSES:
                self._compare(entry, lambda e: s.session.lower() in e.sessions, records, "cette session")
        return entry


class ApplicationExtractor(SimultaneousSearches):
    """Ce que chaque application a fait : une recherche par application, sur son identifiant et sans filtre
    d'opération, nommée « … application <n> ». Les résultats sont triés avant écriture ; pages dans raw/application_ual/<run>/, jamais avec
    l'activité des plages. applications.json est réécrit après chaque recherche. Il n'y a pas de repli par Exchange."""

    def __init__(self, case: Case, graph: GraphClient, todo: list[dict], **kw):
        super().__init__(case, graph, period={"mode": "applications", "from_utc": None, "to_utc": None}, **kw)
        self.todo = todo  # applications.plan
        self.caps = capabilities_from_case(case)
        self.found = case.read_applications() or {"case_id": case.info.case_id, "extractions": [], "covered_apps": {}, "audit_queries": [], "others": {}}
        self.audit_queries = self.earlier_queries = self.found["audit_queries"]  # les nouvelles requêtes s'y ajoutent
        base, k = self.run, 2
        while (case.raw_dir / "application_ual" / self.run).exists():
            self.run, k = f"{base}-{k}", k + 1

    def _save_queries(self) -> None:
        self.case.write_applications(self.found)

    def _stopped(self) -> None:
        self._save_queries()

    def _run_all(self) -> dict:
        extraction = {"run": self.run, "started_utc": to_iso(self.now), "finished_utc": None, "intervals": []}
        waiting = [_Search(plan=s) for s in application_searches(self.case, self.todo, self.found)]
        self._left_behind([s.plan["query"] for s in waiting if s.plan["query"]])
        self._announce_all(waiting)  # dès le lancement : aucune n'est plus « en échec », et un arrêt laisse la trace de toutes
        self.audit_settings()
        self._together(waiting, lambda s: self._keep_search(extraction, s))
        extraction["finished_utc"] = to_iso(utcnow())
        self.case.write_applications(self.found)
        self.on_progress({"type": "done", "report": self.found})
        return self.found

    def _opened(self, s: _Search) -> dict:
        return self._open_search(s.plan["from_utc"], s.plan["to_utc"], s.plan["name"], everyone=s.plan["scope"] == "all", app=s.plan["app"],
                                 names=s.plan.get("names"))

    def _named(self, s: _Search) -> dict:
        return {"app": s.plan["app"], "scope": s.plan["scope"], **({"names": s.plan["names"]} if s.plan.get("names") else {})}

    def _keep_search(self, extraction: dict, s: _Search) -> None:
        from . import app_events  # app_events lit des modules qui importent celui-ci

        app, scope = s.plan["app"], s.plan["scope"]
        covered = self.found["covered_apps"].get(app) or {}
        logins = set(sources_mod.source("signins")["fallback"]["operations"])
        named = None if scope == "all" else self._name_sorter(s.plan.get("names"))
        sorter = app_events.Sorter(app, self._who(), logins, [(c["from_utc"], c["to_utc"]) for c in covered.get("all") or []], named)
        entry, records = self._result(s, "application_ual", "Application", False, sorter)
        entry.update(app=app, scope=scope)
        if named and named.discarded:
            from .names import discarded_text

            entry["other_accounts"] = named.discarded
            self.message(f"{discarded_text(named.discarded)}.")
        if done := entry["status"] in DATA_STATUSES:
            self._compare(entry, lambda e: app in e.apps and e.operation not in logins, records, "cette application", scope == "all")
            if sorter.others and not records and (entry["reason"] or "").endswith(UNCHECKED):
                entry["reason"] = None if entry["reason"] == UNCHECKED else entry["reason"].removesuffix(UNCHECKED).rstrip(" ")
            self.message(f"« {entry['display_name']} » : {sorter.received} {'enregistrement reçu' if sorter.received == 1 else 'enregistrements reçus'}, "
                         f"{sorter.kept} {'gardé' if sorter.kept < 2 else 'gardés'}, {sum(n for n, _, _ in sorter.others.values())} comptés dans d'autres boîtes ou sites.")
        if not extraction["intervals"]:  # arrêtée avant sa première recherche, l'extraction n'a rien extrait
            extraction.update(self._connection())
            self.found["extractions"].append(extraction)
        extraction["intervals"].append(entry)
        self.case.close_pages("application_ual", self.run)
        if done:  # une recherche en échec ne couvre rien, et ne compte personne
            for place in self._homes(self.found, entry):
                known = place.setdefault("covered_apps", {}).setdefault(app, {})
                known[scope] = _merge_iso(known.get(scope, []) + [{"from_utc": entry["from_utc"], "to_utc": entry["to_utc"]}])
            self._count_others(app, sorter.others)
        self.case.write_applications(self.found)
        self.on_progress({"type": "interval_done", "entry": entry})

    def _count_others(self, app: str, others: dict) -> None:
        """Boîtes et sites des autres : leur nombre et leurs dates s'ajoutent à ceux des recherches d'avant."""
        known = {(o["kind"], o["address"]): o for o in self.found["others"].get(app) or []}
        for (kind, address), (n, first, last) in others.items():
            o = known.setdefault((kind, address), {"kind": kind, "address": address, "count": 0, "first_utc": first, "last_utc": last})
            o.update(count=o["count"] + n, first_utc=min(o["first_utc"], first), last_utc=max(o["last_utc"], last))
        if known:
            self.found["others"][app] = list(known.values())


def _intervals_done(report: dict | None, by_session: bool = False) -> int:
    return sum(bool(i.get("session")) is by_session for e in (report or {}).get("extractions") or [] for i in e["intervals"])


def activity_searches(case: Case, intervals: list[tuple[str, str]], report: dict | None) -> list[dict]:
    """Recherches de l'extraction d'activité, à créer ou à relire (plan_searches)."""
    return plan_searches(case, "activité", (report or {}).get("audit_queries") or [], _intervals_done(report), intervals)


def session_searches(case: Case, todo: list[tuple[str, str, str]], report: dict | None) -> list[dict]:
    """Recherches par session, à créer ou à relire : plan_searches, chacune avec sa session."""
    queries, count, out = (report or {}).get("audit_queries") or [], _intervals_done(report, by_session=True), []
    for session, *span in todo:
        [found] = plan_searches(case, "session", queries, count, [tuple(span)], session=session)
        out.append({**found, "session": session})
        count = max(count, 0 if found["query"] else found["n"])
    return out


def application_searches(case: Case, todo: list[dict], report: dict | None) -> list[dict]:
    """Recherches par application, à créer ou à relire : plan_searches, chacune avec ce qu'applications.plan en dit."""
    queries, count, out = (report or {}).get("audit_queries") or [], _intervals_done(report), []
    for t in todo:
        [found] = plan_searches(case, "application", queries, count, [(t["from_utc"], t["to_utc"], t.get("names"))], app=t["app"], everyone=t["scope"] == "all")
        out.append({**t, **found})
        count = max(count, 0 if found["query"] else found["n"])
    return out


def entry_searches(case: Case, intervals: list[tuple[str, str]], report: dict | None) -> list[dict]:
    """Recherches du point d'entrée, à créer ou à relire."""
    return plan_searches(case, "point d'entrée", (report or {}).get("audit_queries") or [], _intervals_done(report), intervals,
                         sources_mod.source("entry_ual")["operations"])


def shared_searches(case: Case, paths: list[str], start: str, end: str, report: dict | None) -> list[dict]:
    """Recherche des fichiers partagés. Celle qu'un arrêt a laissée est relue avec sa propre fin de période : la fin est
    l'heure du lancement, jamais deux fois la même."""
    queries = (report or {}).get("audit_queries") or []
    left = next((q for q in reversed(queries) if q.get("result") == UNREAD and (q.get("request") or {}).get("paths") == sorted(paths)
                 and q["request"]["from_utc"] == start), None)
    end = left["request"]["to_utc"] if left else end
    return plan_searches(case, "fichiers partagés", queries, len((report or {}).get("extractions") or []), [(start, end)],
                         object_ids=paths)


TRACE_COMMAND = "Get-MessageTraceV2"  # son nom dans le détail des appels
TRACE_MARGIN = timedelta(seconds=1)  # le détail des appels date les commandes à la seconde


class EntryExtractor(SimultaneousSearches):
    """MailItemsAccessed de la fenêtre du point d'entrée, puis message trace des messages lus. La fenêtre est celle du plan,
    annoncée au lancement : une autre, posée pendant l'extraction, attend la suivante.

    Une recherche par intervalle non couvert, filtrée sur MailItemsAccessed et
    nommée « m365-investigator <case_id> point d'entrée <n> » (n compté sur toutes
    les extractions du dossier). Ensuite Get-MessageTraceV2 : par identifiant pour
    les messages des Bind pas encore tracés, par destinataire sur la fenêtre s'il
    y a un Sync. Pages brutes dans raw/entry_ual/<run>/ et raw/entry_trace/<run>/ ;
    entry.json est réécrit après chaque étape. Le trace partage la session
    Exchange du repli UAL : au plus une fenêtre de connexion. Un trace en échec
    n'arrête pas l'extraction : son statut et sa raison sont dans entry.json.
    """

    def __init__(self, case: Case, graph: GraphClient, plan: dict, **kw):
        super().__init__(case, graph, period={"mode": "entry", "from_utc": None, "to_utc": None}, **kw)
        self.plan = plan
        self.caps = capabilities_from_case(case)
        self.entry = case.read_entry() or {
            "case_id": case.info.case_id, "extractions": [], "covered": [], "traced_ids": [],
            "recipient_traced": [], "audit_queries": []}
        self.audit_queries = self.earlier_queries = self.entry["audit_queries"]  # les nouvelles requêtes s'y ajoutent
        self._traced_at: list[datetime] | None = None  # fin des dernières commandes de message trace, lancement précédent compris
        self._waited_until: datetime | None = None
        base, k = self.run, 2
        while any((case.raw_dir / d / self.run).exists() for d in ("entry_ual", "entry_trace")):
            self.run, k = f"{base}-{k}", k + 1

    def _save_queries(self) -> None:
        self.case.write_entry(self.entry)

    def _stopped(self) -> None:
        for extraction in self.entry["extractions"][-1:]:
            if extraction["run"] == self.run and not extraction["finished_utc"]:
                extraction["trace"]["reason"] = "Arrêtée avant la fin : des messages restent à tracer."
        self._save_queries()

    def _run_all(self) -> dict:
        from . import entry as entry_mod  # entry lit db, qui importe ce module

        anchor, win = self.plan["anchor"], self.plan["window"]
        trace = {"status": "not_requested", "reason": None, "requests": 0, "records": 0,
                 "message_ids": 0, "found": 0, "recipient_intervals": []}
        extraction = {"run": self.run, "started_utc": to_iso(self.now), "finished_utc": None,
                      "anchor_utc": to_iso(anchor) if anchor else None, "window": entry_mod.bounds(win),
                      "intervals": [], "trace": trace}
        waiting = [_Search(plan=s) for s in entry_searches(self.case, [(to_iso(a), to_iso(b), *names) for a, b, *names in self.plan["searches"]], self.entry)]
        self._left_behind([s.plan["query"] for s in waiting if s.plan["query"]])
        self._announce_all(waiting)  # dès le lancement : aucune n'est plus « en échec », et un arrêt laisse la trace de toutes
        if waiting:
            self.audit_settings()
        self._together(waiting, lambda s: self._keep_interval(extraction, s))
        extraction.update(self._connection())
        if not extraction["intervals"]:
            self.entry["extractions"].append(extraction)
        todo = entry_mod.trace_todo(self.case, self.entry, win, win[1], self.now, self.plan.get("names"))
        if not todo["traceable"]:
            trace["reason"] = f"{entry_mod.OUT_OF_TRACE} : aucun appel au message trace."
        elif not (todo["ids"] or todo["recipients"]):
            trace["reason"] = "Aucun message à tracer : tous déjà tracés, ou aucun MailItemsAccessed dans la fenêtre."
        else:
            self.trace(todo, win[1], trace)
            self.case.close_pages("entry_trace", self.run)
            extraction.update(self._connection())  # sans recherche, la connexion ne vient qu'avec Exchange
        self.on_progress({"type": "trace_done", "trace": trace})
        extraction["finished_utc"] = to_iso(utcnow())
        self.case.write_entry(self.entry)
        self.on_progress({"type": "done", "report": self.entry})
        return self.entry

    def _opened(self, s: _Search) -> dict:
        return self._open_search(s.plan["from_utc"], s.plan["to_utc"], s.plan["name"], sources_mod.source("entry_ual")["operations"], names=s.plan.get("names"))

    def _keep_interval(self, extraction: dict, s: _Search) -> None:
        """Issue d'une recherche, écrite avant de lire la suivante."""
        item, _ = self._result(s, "entry_ual", "Point d'entrée", True, operations=sources_mod.source("entry_ual")["operations"])
        if not extraction["intervals"]:  # arrêtée avant son premier intervalle, l'extraction n'a rien extrait
            extraction.update(self._connection())
            self.entry["extractions"].append(extraction)
        extraction["intervals"].append(item)
        self.case.close_pages("entry_ual", self.run)
        if item["status"] in DATA_STATUSES:  # un intervalle en échec ne compte pas comme couvert
            for place in self._homes(self.entry, item):
                place["covered"] = _merge_iso(place.get("covered", []) + [{"from_utc": item["from_utc"], "to_utc": item["to_utc"]}])
        self.case.write_entry(self.entry)
        self.on_progress({"type": "interval_done", "entry": item})

    def trace(self, todo: dict, at: datetime, trace: dict) -> None:
        """Trace par identifiant et par paquets, en tranches de 10 jours remontant depuis at, la fin de la fenêtre, puis par destinataire."""
        from . import entry as entry_mod

        spec = sources_mod.source("message_trace")
        floor = entry_mod.trace_floor(self.now)
        step = timedelta(days=spec["days_per_query"])
        errors = []
        size = spec["ids_per_query"]
        trace["message_ids"] = len(todo["ids"])
        for packet in (todo["ids"][i:i + size] for i in range(0, len(todo["ids"]), size)):
            remaining = {entry_mod.norm_id(m): m for m in packet}
            found = set()
            end = at
            try:
                # Arrêt dès que tous sont trouvés, jamais au-delà de la rétention du trace.
                while remaining and end > floor:
                    start = max(end - step, floor)
                    for rec in self._trace_call(start, end, trace, message_ids=list(remaining.values())):
                        key = entry_mod.norm_id(rec.get("MessageId") or "")
                        if key in remaining:
                            found.add(key)
                            del remaining[key]
                    end = start
            except Exception as exc:
                errors.append(_exo_reason(exc))
                # Les trouvés avant l'erreur sont inscrits ; les autres restent à tracer : un
                # « non trouvé » ne vient jamais d'une recherche interrompue.
                self.entry["traced_ids"] += [{"message_id": m, "found": True, "run": self.run}
                                             for m in packet if entry_mod.norm_id(m) in found]
            else:
                self.entry["traced_ids"] += [{"message_id": m, "found": entry_mod.norm_id(m) in found, "run": self.run}
                                             for m in packet]
            trace["found"] += len(found)
            self._trace_kept()  # un paquet fini est acquis, quoi qu'il arrive au suivant
            if errors:
                break
        for address, a, b in todo["recipients"]:
            if errors:  # une connexion refusée vaut pour tout le reste
                break
            try:
                cursor = a
                while cursor < b:
                    piece_end = min(cursor + step, b)
                    for _ in self._trace_call(cursor, piece_end, trace, recipient=address):
                        pass  # les pages sont écrites au passage
                    cursor = piece_end
            except Exception as exc:
                errors.append(_exo_reason(exc))
                break
            done, typed = {"from_utc": to_iso(a), "to_utc": to_iso(b)}, self.case.info.upn
            trace["recipient_intervals"].append(done | ({} if address == typed else {"recipient": address}))
            [place] = self._homes(self.entry, {"names": [address]})
            place["recipient_traced"] = _merge_iso(place.get("recipient_traced", []) + [done])
            self._trace_kept()
        if errors:
            trace["status"], trace["reason"] = "error", " ; ".join(errors)
        else:
            trace["status"] = "collected" if trace["records"] else "empty"

    def _trace_kept(self) -> None:
        """Une recherche est finie : ce qu'elle a trouvé compte, même si la suivante est arrêtée. Une plage n'est acquise
        qu'après son dernier appel."""
        self.case.close_pages("entry_trace", self.run)
        self.case.write_entry(self.entry)

    def _trace_call(self, start: datetime, end: datetime, trace: dict, message_ids: list[str] | None = None,
                    recipient: str | None = None) -> Iterator[dict]:
        """Lignes d'une demande, rendues page par page : celles d'avant une suite en échec sont déjà là."""
        after = None
        while True:
            records, following = self._trace_command(to_iso(start), to_iso(end), trace, message_ids, recipient, after)
            yield from records
            # Même reprise que la précédente : aucune progression, on n'insiste pas.
            if following is None or after and all(following[k] == after[k] for k in ("end_utc", "recipient")):
                return
            after = following

    def _trace_command(self, s: str, e: str, trace: dict, message_ids: list[str] | None, recipient: str | None,
                       after: dict | None) -> tuple[list[dict], dict | None]:
        """Une commande : (lignes, reprise de la suite ou None)."""
        self._trace_turn()
        info = self.case.info
        params = exo_bridge.trace_params(info.upn, self.analyst(), self._exo_token_announced(), s, e,
                                         message_ids=message_ids, recipient=recipient,
                                         result_size=sources_mod.source("message_trace")["result_size"], after=after)
        what = f"-MessageId ({len(message_ids)} identifiant(s))" if message_ids else f"-RecipientAddress {recipient}"
        records: list[dict] = []
        following = None
        try:
            with closing(self._exo(params)) as messages:
                for msg in messages:
                    kind = msg.get("type")
                    if kind in ("info", "auth_prompt"):
                        self.message(msg.get("message", ""))
                    elif kind == "page":
                        body = msg.get("_raw") or json.dumps(msg, ensure_ascii=False).encode("utf-8")
                        self._save_page("entry_trace", body, f"{TRACE_COMMAND} {what} -StartDate {s} -EndDate {e}")
                        trace["requests"] += 1
                        page = [rec for _, rec in iter_page_records(body)]
                        trace["records"] += len(page)
                        records += page
                        following = msg.get("next")
                    elif kind == "error":
                        raise exo_bridge.ExoError(msg.get("message", "erreur inconnue"), msg.get("code"))
                    elif kind == "done":
                        break
        finally:
            # Sa fin, et non son départ : la première attend la connexion, et n'arrive chez Microsoft qu'après.
            self._traced_at.append(self._trace_clock())
        return records, following

    def _trace_clock(self) -> datetime:
        """Heure du poste, jamais avant la fin d'une attente : celles d'un test sont simulées."""
        return max(utcnow(), self._waited_until) if self._waited_until else utcnow()

    def _trace_turn(self) -> None:
        """Attend, s'il le faut, que la commande suivante tienne dans la limite de Microsoft."""
        spec = sources_mod.source("message_trace")
        most, span = spec["rate_limit_requests"], timedelta(minutes=spec["rate_limit_minutes"])
        now = self._trace_clock()
        if self._traced_at is None:
            # Un lancement commun a son journal, donc son détail, avec ceux de l'activité.
            self._traced_at = calls.ended_since(self.case, ("entry", "activity"), TRACE_COMMAND, now - span)
        if len(self._traced_at) < most or (free := self._traced_at[-most] + span + TRACE_MARGIN) <= now:
            return
        wait = (free - now).total_seconds()
        self.message(f"Message trace : limite de Microsoft atteinte ({most} commandes en {spec['rate_limit_minutes']} minutes). "
                     f"Attente de {wait:.0f} s, puis la suite.")
        self.stop.wait(wait, self.sleep)
        self._waited_until = free


def shared_retention(case: Case, start: datetime, now: datetime) -> tuple[bool, str | None]:
    """Étiquette de la recherche des fichiers partagés : (partial_retention ?, raison).

    partial_retention quand le plus ancien partage précède la rétention du
    tenant ; la raison dit aussi, au-delà de la rétention courte, que les accès
    d'invités, anonymes et de comptes sans E5 ne remontent pas aussi loin.
    """
    days, basis = retention_days("ual", capabilities_from_case(case))
    partial = days is not None and start < now - timedelta(days=days)
    parts = []
    if partial:
        parts.append(f"Rétention de {days} jours ({basis}) : plus ancien partage le {to_iso(start)}, "
                     f"couverture garantie depuis {to_iso(now - timedelta(days=days))}")
    short = _short_retention()
    if start < now - timedelta(days=short):
        parts.append(f"accès d'invités, anonymes et de comptes sans E5 : {short} jours seulement")
    return partial, with_custom_policy(parts)


def ual_floor(case: Case, start: datetime, now: datetime) -> tuple[datetime, str | None]:
    """Début de la recherche des fichiers partagés, et la raison de rétention s'il y en a une.

    Le début n'est plus ramené à la rétention : c'est le plus ancien partage, inchangé.
    """
    return start, shared_retention(case, start, now)[1]


class SharedFilesExtractor(Collector):
    """Accès aux fichiers partagés par le compte, par tout autre que lui.

    Une recherche par lancement, nommée « m365-investigator <case_id> fichiers partagés <n> »
    (n compté sur tous les lancements du dossier), filtrée sur les chemins (objectIdFilters,
    repli -ObjectIds) et la période, sans filtre de compte ni d'opération : les opérations se
    filtrent à la lecture (exfiltration.shared_records). Période : du plus ancien partage au
    lancement, sans plancher ; partial_retention quand ce début précède la rétention du tenant
    (shared_retention). Aucune période n'est
    réputée couverte. Pages brutes dans raw/shared_ual/<run>/ ; shared.json est réécrit
    après chaque étape.
    """

    def __init__(self, case: Case, graph: GraphClient, paths: list[str], start: datetime, **kw):
        super().__init__(case, graph, period={"mode": "shared", "from_utc": None, "to_utc": None}, **kw)
        self.paths = list(paths)
        self.start = start  # plus ancien partage : début de la recherche, sans plancher
        self.caps = capabilities_from_case(case)
        self.shared = case.read_shared() or {"case_id": case.info.case_id, "extractions": [], "audit_queries": []}
        self.audit_queries = self.earlier_queries = self.shared["audit_queries"]  # les nouvelles requêtes s'y ajoutent
        base, k = self.run, 2
        while (case.raw_dir / "shared_ual" / self.run).exists():
            self.run, k = f"{base}-{k}", k + 1

    def _save_queries(self) -> None:
        self.case.write_shared(self.shared)

    def _stopped(self) -> None:
        self._save_queries()

    def _run_all(self) -> dict:
        start = self.start  # plus ancien partage, sans plancher
        partial, retention = shared_retention(self.case, start, self.now)
        [s] = shared_searches(self.case, self.paths, to_iso(start), to_iso(self.now), self.shared)
        n = s["n"]
        self._left_behind([s["query"]] if s["query"] else [])
        self.audit_settings()
        extraction = {"run": self.run, "started_utc": to_iso(self.now), "finished_utc": None,
                      "from_utc": s["from_utc"], "to_utc": s["to_utc"], "paths": self.paths}
        self.on_progress({"type": "interval_start", "n": n, "display_name": s["name"], "from_utc": extraction["from_utc"],
                          "to_utc": extraction["to_utc"]})
        item = self._ual_interval(n, extraction["from_utc"], extraction["to_utc"], s["name"], "shared_ual",
                                  f"Fichiers partagés {n}", object_ids=self.paths)
        self.case.close_pages("shared_ual", self.run)
        if retention and item["status"] in DATA_STATUSES:
            if item["status"] in ("fallback_used", "incomplete"):
                item["reason"] = _then(retention, item["reason"])
            elif partial:
                item.update(status="partial_retention", reason=retention)
            else:
                item["reason"] = retention
        extraction.update({k: item[k] for k in ("status", "api_used", "event_count", "reason")} | self._connection())
        extraction["finished_utc"] = to_iso(utcnow())
        self.shared["extractions"].append(extraction)
        self.case.write_shared(self.shared)
        self.on_progress({"type": "interval_done", "entry": item})
        self.on_progress({"type": "done", "report": self.shared})
        return self.shared


def _exo_reason(exc: Exception) -> str:
    if isinstance(exc, exo_bridge.ExoError) and exc.code == exo_bridge.MODULE_MISSING:
        return f"Non extrait (module EXO absent) : {exc}"
    if "AADSTS70008" in str(exc):
        return f"{AADSTS70008_REASON} — {exc}"
    return f"Exchange Online : {exc}"


def _exo_text(exc: Exception) -> str:
    """Erreur du repli Exchange dans une raison : la fenêtre expirée est dite en clair, son message d'origine suit."""
    return f"{AADSTS70008_REASON} — {exc}" if "AADSTS70008" in str(exc) else f"{type(exc).__name__}: {exc}"


def exchange_plans(user: dict) -> list[dict]:
    """Plans de service Exchange du compte (service comparé sans la casse)."""
    service = sources_mod.source(sources_mod.USER_SOURCE)["exchange_service"].lower()
    return [p for p in user.get("assignedPlans") or [] if str(p.get("service") or "").lower() == service]


def _plan_status(plan: dict) -> str | None:
    """capabilityStatus d'un plan tel qu'enregistré, ou None s'il est absent, vide ou fait d'espaces."""
    value = plan.get("capabilityStatus")
    return value if isinstance(value, str) and value.strip() else None


NO_RECIPIENT_TYPE = "Type de destinataire non disponible : "


def _without_mailbox(plan: dict) -> bool:
    """Plan exchange qui ne donne pas de boîte (liste plans_without_mailbox, GUID comparé sans la casse)."""
    ids = {str(p["id"]).lower() for p in sources_mod.source(sources_mod.USER_SOURCE)["plans_without_mailbox"]}
    return str(plan.get("servicePlanId") or "").strip().lower() in ids


def mailbox_failure(user: dict | None, message: str, plans_read_utc: str | None = None,
                    recipient_type: str | None = None) -> tuple[str, str]:
    """Statut et raison d'une commande de boîte en échec, la connexion Exchange ayant réussi.

    Décidé d'abord sur le type de destinataire lu par Get-User à ce lancement
    (recipient_type, comparé sans la casse), puis, sans type reconnu, sur les
    plans du Compte Entra ; jamais sur le texte du message (rendu dans la
    langue du poste). Une valeur inconnue ne conclut jamais à l'absence.
    """
    value = recipient_type.strip() if isinstance(recipient_type, str) else ""
    kind = value.lower()
    if kind in ("user", "mailuser"):
        return "no_mailbox", f"Aucune boîte aux lettres Exchange Online (RecipientTypeDetails : {value}) — {message}"
    if kind.endswith("mailbox") and kind.startswith("remote"):
        return "onprem_mailbox", (f"Boîte sur un Exchange local (RecipientTypeDetails : {value}) : l'outil ne lit "
                                  f"qu'Exchange Online — {message}")
    if kind.endswith("mailbox"):
        return "error", f"Boîte Exchange Online présente (RecipientTypeDetails : {value}) — {message}"
    status, reason = _plans_failure(user, message, plans_read_utc)
    return status, NO_RECIPIENT_TYPE + reason


def _plans_failure(user: dict | None, message: str, plans_read_utc: str | None) -> tuple[str, str]:
    """Règle des plans : sans Compte Entra lu, erreur, message seul. Un plan exchange
    sans état empêche no_mailbox ; un plan actif l'emporte. Les plans de
    plans_without_mailbox ne comptent pas ; un plan exchange inconnu compte comme
    une boîte. plans_read_utc : début du lancement qui a lu les plans quand ce
    n'est pas le lancement en cours (rattrapage), None sinon.
    """
    if user is None:
        return "error", message
    tail = f", plans lus au lancement du {plans_read_utc}" if plans_read_utc else ""
    if user.get("onPremisesSyncEnabled") is True:
        tail += " ; compte synchronisé depuis un AD local"
    plans = [p for p in exchange_plans(user) if not _without_mailbox(p)]
    active = {s.lower() for s in sources_mod.source(sources_mod.USER_SOURCE)["active_statuses"]}
    statuses = [_plan_status(p) for p in plans]
    if any(s is not None and s.strip().lower() in active for s in statuses):
        return "error", f"Licence Exchange active{tail} — {message}"
    def assigned(p: dict) -> str:
        ts = iso_or_none(p.get("assignedDateTime"))
        return f"attribué le {ts}" if ts else "date d'attribution non disponible"
    detail = " ; ".join(f"plan exchange : {s or 'non disponible'}, {assigned(p)}" for p, s in zip(plans, statuses))
    if any(s is None for s in statuses):
        return "error", (f"État du plan exchange non disponible : absence de boîte non conclue ({detail})"
                         f"{tail} — {message}")
    names = {str(p["id"]).lower(): p["name"]
             for p in sources_mod.source(sources_mod.USER_SOURCE)["plans_without_mailbox"]}
    ignored = sorted({names[str(p.get("servicePlanId")).strip().lower()] for p in exchange_plans(user)
                      if _without_mailbox(p)})
    if ignored:  # dit pourquoi un plan exchange présent n'a pas compté
        detail = " ; ".join(x for x in (detail, f"plans sans boîte non comptés : {', '.join(ignored)}") if x)
    return "no_mailbox", (f"Aucune licence Exchange active pour ce compte ({detail or 'aucun plan exchange'})"
                          f"{tail} — {message}")


def unread_reason(case: Case, who: Identity, entry: dict | None = None) -> str | None:
    """Pourquoi ce qui ne se lit que d'un compte actif n'est pas demandé, d'après la dernière lecture de la fiche ; None pour un compte actif, ou
    jamais lu. entry : cette lecture, quand l'appelant l'a déjà."""
    entry = entry or shown_of(case, sources_mod.USER_SOURCE) or {}
    if who.chosen.get("as_typed") and who.user is None:
        return UNKNOWN_UNREAD
    return DELETED_UNREAD if entry.get("gone") else UNKNOWN_UNREAD if entry.get("status") == "no_account" else None


def shown_of(case: Case, sid: str) -> dict | None:
    return next((e for e in (case.read_collection() or {}).get("sources") or [] if e["source_id"] == sid), None)


def user_read_utc(case: Case) -> str | None:
    """Début du lancement qui a lu le Compte Entra que relit user_from_case.

    Pris dans runs ; à défaut, le from_utc de l'entrée, qui est l'heure de ce
    lancement (photo d'état).
    """
    report = case.read_collection() or {}
    entry = case.shown_sources().get(sources_mod.USER_SOURCE)
    if entry is None:
        return None
    run = next((r for r in collection_runs(report) if r.get("run") == entry.get("run")), None)
    return (run or {}).get("started_utc") or entry.get("from_utc")


def user_from_case(case: Case) -> dict | None:
    """Réponse de /users de la dernière lecture réussie du Compte Entra, ou None."""
    entry = case.shown_sources().get(sources_mod.USER_SOURCE)
    if entry is None or entry["status"] not in DATA_STATUSES:
        return None
    prefix = f"raw/{sources_mod.USER_SOURCE}/{entry.get('run')}/"
    files = [rel for rel in case.pages(sources_mod.USER_SOURCE) if rel.startswith(prefix)]
    if not files:
        return None
    return tolerant_json(case, files[-1])  # illisible : relevée pour le bandeau


def capabilities_from_case(case: Case) -> Capabilities:
    """Licences lues dans la dernière page brute de subscribedSkus du dossier."""
    files = case.pages("licenses")
    if not files:
        return Capabilities(known=False)
    skus = tolerant_json(case, files[-1])  # illisible : relevée pour le bandeau
    return Capabilities(known=False) if skus is None else capabilities_from_skus(skus)


def _all_records(case: Case, source_id: str) -> list[dict]:
    """Enregistrements de tous les runs, sans doublon (même Id renvoyé par deux requêtes). Une page perdue sans
    laquelle l'analyste a accepté de continuer donne les lignes que la base en garde."""
    from . import db  # db importe ce module

    files = case.pages(source_id)
    out, seen = [], set()
    lost: list[str] = []
    for rel, i, rec in db.readable_pages(case, files, lost):  # page illisible sans accord : UnreadableRawFile
        key = ual_record(rec)["id"] or f"{rel}#{i}"
        if key not in seen:
            seen.add(key)
            out.append({"record": rec, "raw_ref": f"{rel}#{i}"})
    for row in db.kept_rows(case, source_id, lost):
        key = row["id"] or row["raw_ref"]
        if key not in seen:
            seen.add(key)
            out.append({"record": {"id": row["id"], "createdDateTime": row["ts_utc"], "operation": row["operation"],
                                   "auditData": json.loads(row["audit_data"] or "{}")}, "raw_ref": row["raw_ref"]})
    return out


def refresh_activity_derived(case: Case) -> None:
    """Comptes dérivés de l'activité recalculés sur toutes ses pages ; UnreadableRawFile si l'une ne se lit pas."""
    report = case.read_activity()
    if report is not None:
        report["derived"] = derived_counts(_all_records(case, "activity_ual"))
        case.write_activity(report)


def _merge_iso(intervals: list[dict]) -> list[dict]:
    """Fusionne des intervalles {from_utc, to_utc} qui se recouvrent ou se touchent."""
    out: list[list[datetime]] = []
    for a, b in sorted((parse_utc(i["from_utc"]), parse_utc(i["to_utc"])) for i in intervals):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return [{"from_utc": to_iso(a), "to_utc": to_iso(b)} for a, b in out]


def derived_counts(records: list[dict] | None, reason: str | None = None) -> list[dict]:
    """Décomptes MailItemsAccessed et SharePoint/OneDrive d'enregistrements UAL.

    records None : décomptes à null, avec reason.
    """
    derived_spec = sources_mod.source("ual")["derived_counts"]
    groups = {
        "mail_items_accessed": ("MailItemsAccessed", derived_spec["mail_items_accessed"]),
        "sharepoint_onedrive": ("SharePoint / OneDrive", derived_spec["sharepoint_onedrive"]),
    }
    out = []
    for key, (label, ops) in groups.items():
        if records is None:
            out.append({"derived_id": key, "label": label, "from_source": "ual", "event_count": None,
                        "by_operation": {}, "reason": reason})
            continue
        by_op = {op: 0 for op in ops}
        for r in records:
            op = ual_record(r["record"])["operation"]
            if op in by_op:
                by_op[op] += 1
        out.append({"derived_id": key, "label": label, "from_source": "ual",
                    "event_count": sum(by_op.values()), "by_operation": by_op, "reason": None})
    return out


def _created_utc(page) -> str | None:
    """Heure de création d'une recherche d'audit, lue dans la réponse de création."""
    value = page.data.get("createdDateTime") or page.date
    if not value:
        return None
    try:
        return iso_or_none(value)
    except ValueError:
        try:
            return to_iso(email.utils.parsedate_to_datetime(value))
        except (TypeError, ValueError):
            return None


def _with_ref(body: bytes, ref: str) -> list[dict]:
    return [{"record": rec, "raw_ref": f"{ref}#{i}"} for i, rec in iter_page_records(body)]
