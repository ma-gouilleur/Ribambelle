"""Applications : ce que disent les journaux de leurs autorisations, et ce que l'outil en garde.

Lecture seulement : ce module ne connaît aucun dossier. L'audit Entra et l'audit unifié écrivent les mêmes événements sous deux formes.
L'octroi ou le retrait d'une permission vise l'API : l'application n'y est nommée que par ServicePrincipal.ObjectID (enregistrements réels, relevé
du 2026-12-25). La désactivation (« Update service principal », AccountEnabled) n'a été vue dans aucun enregistrement : d'une autre forme, sa date
reste inconnue.
"""

from __future__ import annotations

import json
import re
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from datetime import timedelta

from . import audit_changes, tenant_search
from .activity_parsers import consent_grant, consent_principals
from .normalize import correlation_id, entra_session_ids, ual_record, ual_session_ids
from .timeutil import iso_or_none, parse_utc

GRANTED, REMOVED, DISABLED, ENABLED, DELETED = "granted", "removed", "disabled", "enabled", "deleted"
CONSENT, UPDATE = "consent to application", "update service principal"
# Nom de l'audit Entra, sans la casse : ce que l'événement fait. L'audit unifié y ajoute un point.
_KINDS = {CONSENT: GRANTED, "add delegated permission grant": GRANTED, "add app role assignment to service principal": GRANTED,
          "remove delegated permission grant": REMOVED, "remove app role assignment from service principal": REMOVED, UPDATE: None,
          "remove service principal": DELETED, "hard delete service principal": DELETED}
# Ceux qui visent l'API : un filtre sur l'application ne les rend pas.
PERMISSION_ACTIVITIES = ("Add delegated permission grant", "Remove delegated permission grant", "Add app role assignment to service principal",
                         "Remove app role assignment from service principal")
_GUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", re.IGNORECASE)
NOTE = "Page triée par l'outil avant écriture : ce n'est pas la réponse intégrale de Microsoft. Chaque élément gardé est tel que reçu."


def _name(operation) -> str:
    return str(operation or "").strip().rstrip(".").casefold()


def followed(operation) -> bool:
    return _name(operation) in _KINDS


def operation_names() -> list[str]:
    """Pour une requête sur la base, sans la casse ni le point final."""
    return list(_KINDS)


def _guid(value) -> str | None:
    text = str(value or "").strip().lower()
    return text if _GUID.fullmatch(text) else None


@dataclass(frozen=True)
class AppEvent:
    """everyone : vaut pour toute l'entreprise ; principal : à qui la permission est donnée ; app_only : permission de l'application elle-même ;
    sessions : celles que Microsoft donne à qui l'a fait ; corr : son numéro de corrélation, sans la casse."""
    key: str  # event:<id>
    kind: str
    ts: str
    app_id: str | None
    object_id: str | None
    name: str | None
    permissions: tuple[str, ...]
    everyone: bool | None
    app_only: bool
    principal: str | None
    corr: str | None
    actor: str | None
    actor_id: str | None
    ip: str | None
    consent: bool
    sessions: frozenset[str] = frozenset()

    @property
    def permission(self) -> bool:
        return self.kind in (GRANTED, REMOVED)


def _plain(value) -> str:
    """Valeur d'une propriété modifiée : du JSON dans du texte, parfois une liste d'un élément."""
    for _ in range(2):
        if not isinstance(value, str) or value.strip()[:1] not in ('"', "["):
            break
        try:
            value = json.loads(value)
        except ValueError:
            break
        if isinstance(value, list):
            value = value[0] if len(value) == 1 else ", ".join(map(str, value))
        if isinstance(value, bool):
            value = str(value)
    return "" if value is None else str(value).strip()


def _made(activity: str, props: dict[str, tuple[str, str]], **known) -> AppEvent | None:
    """props : {nom sans la casse: (ancienne, nouvelle)}. Un retrait n'a que les anciennes valeurs."""
    def said(key: str) -> str:
        old, new = props.get(key, ("", ""))
        return new or old

    kind = _KINDS[activity]
    if activity == UPDATE:
        old, new = (v.casefold() for v in props.get("accountenabled", ("", "")))
        kind = {("true", "false"): DISABLED, ("false", "true"): ENABLED}.get((old, new))
    if kind is None or not known["ts"]:
        return None
    app_only, consent = "app role assignment" in activity, activity == CONSENT
    everyone, principal = None, _guid(said("delegatedpermissiongrant.principalid"))
    permissions: tuple[str, ...] = ()
    if consent:
        names, everyone = consent_grant([props.get("consentaction.permissions", ("", ""))[1]])
        permissions = tuple(names or ())
        everyone = said("consentcontext.onbehalfofall").casefold() == "true" or bool(everyone)
        named = {_guid(p) for p in consent_principals([props.get("consentaction.permissions", ("", ""))[1]])} - {None}
        principal = named.pop() if len(named) == 1 and not everyone else None
    elif app_only:
        permissions, everyone = tuple(filter(None, [said("approle.value")])), True
    elif kind in (GRANTED, REMOVED):
        permissions = tuple(said("delegatedpermissiongrant.scope").split())
        everyone = {"allprincipals": True, "principal": False}.get(said("delegatedpermissiongrant.consenttype").casefold())
    if kind in (GRANTED, REMOVED) and not consent:  # la cible est l'API
        known.update(app_id=_guid(said("serviceprincipal.appid")), object_id=_guid(said("serviceprincipal.objectid")), name=said("serviceprincipal.displayname") or None)
    return AppEvent(kind=kind, permissions=permissions, everyone=everyone, app_only=app_only, consent=consent, principal=principal, **known)


def of_entra(record: dict) -> AppEvent | None:
    """Événement réussi de l'audit Entra ; None s'il ne dit rien d'une application."""
    name = _name(record.get("activityDisplayName"))
    if name not in _KINDS or str(record.get("result") or "").casefold() not in ("", "success"):
        return None
    targets = [t for t in record.get("targetResources") or [] if isinstance(t, dict)]
    target = next((t for t in targets if str(t.get("type") or "").casefold() == "serviceprincipal"), targets[0] if targets else {})
    props = {str(p.get("displayName") or "").casefold(): (_plain(p.get("oldValue")), _plain(p.get("newValue")))
             for t in targets for p in t.get("modifiedProperties") or [] if isinstance(p, dict)}
    more = {str(d.get("key") or "").casefold(): d.get("value") for d in record.get("additionalDetails") or [] if isinstance(d, dict)}
    who = (record.get("initiatedBy") or {}).get("user") or {}
    return _made(name, props, key=f"event:{record.get('id')}", ts=iso_or_none(record.get("activityDateTime")), object_id=_guid(target.get("id")),
                 app_id=_guid(more.get("appid")), name=target.get("displayName") or None, corr=correlation_id(record),
                 actor=who.get("userPrincipalName") or None, actor_id=_guid(who.get("id")), ip=who.get("ipAddress") or None, sessions=entra_session_ids(record))


def of_unified(record: dict, ref: str = "") -> AppEvent | None:
    """Le même dans l'audit unifié."""
    u = ual_record(record)
    audit = u["audit"] if isinstance(u["audit"], dict) else {}
    name = _name(u["operation"])
    if name not in _KINDS or audit_changes.failed(audit):
        return None
    ids = [(str(t.get("ID") or ""), t.get("Type")) for t in audit.get("Target") or [] if isinstance(t, dict)]
    props = {str(p.get("Name") or "").casefold(): (_plain(p.get("OldValue")), _plain(p.get("NewValue"))) for p in audit.get("ModifiedProperties") or [] if isinstance(p, dict)}
    return _made(name, props, key=f"event:{u['id'] or ref}", ts=u["ts_utc"], corr=correlation_id(audit),
                 object_id=next((_guid(i.partition("_")[2]) for i, _ in ids if i.startswith("ServicePrincipal_")), None),
                 app_id=_guid(audit.get("ObjectId")) or next((_guid(i) for i, kind in ids if kind == 4), None),
                 name=next((i for i, kind in ids if kind == 1), None), actor=u["upn"], actor_id=None, ip=u["client_ip"],
                 sessions=ual_session_ids(audit))


def changes(events: Collection[AppEvent]) -> set[str]:
    """Retraits et ajouts qui ne sont qu'une portée modifiée : Microsoft l'écrit comme un retrait suivi d'un ajout de même corrélation, ou de même
    heure. Retiré plus tard, ce qui a été ajouté est un vrai retrait, même sous le même identifiant."""
    out: set[str] = set()
    for gone in (e for e in events if e.kind == REMOVED):
        for made in (e for e in events if e.kind == GRANTED and not e.consent and e.app_only == gone.app_only and e.principal == gone.principal):
            if gone.corr and gone.corr == made.corr and parse_utc(gone.ts) - parse_utc(made.ts) <= timedelta(minutes=1) or (not gone.corr or not made.corr) and gone.ts == made.ts:
                out |= {gone.key, made.key}
    return out


# --- Tri de ce qu'Entra rend, avant toute écriture -----------------------------------------------------------------------------------

def sorted_page(app_id: str | None, what: str, items: Collection[dict], kept: Collection[dict], others: int = 0, **more) -> bytes:
    said = {"sorted": True, "app_id": app_id, "what": what, "received": len(items), "kept": len(kept), "others": others, "note": NOTE, **more}
    return json.dumps({"m365_investigator": said, "value": list(kept)}, ensure_ascii=False).encode("utf-8")


def kept_grants(grants: Iterable[dict], user_id: str) -> tuple[list[dict], int]:
    """(autorisations du compte et de toute l'entreprise, nombre d'autres utilisateurs)."""
    kept, others = [], set()
    for g in grants:
        if str(g.get("consentType") or "").casefold() == "allprincipals" or str(g.get("principalId") or "").lower() == user_id.lower():
            kept.append(g)
        else:
            others.add(g.get("principalId"))
    return kept, len(others)


def kept_events(records: Iterable[dict], object_ids: Collection[str], user_id: str) -> list[dict]:
    """Événements de ces applications qui valent pour le compte, pour toute l'entreprise ou pour l'application elle-même. Ceux des autres employés, et
    ceux dont Microsoft ne dit pas à qui ils profitent, ne s'écrivent pas."""
    out, wanted = [], {i.lower() for i in object_ids}
    for record in records:
        e = of_entra(record)
        if e is None or (e.object_id or "") not in wanted:
            continue
        mine = user_id.lower() in (e.principal, None if e.principal else e.actor_id)
        if not e.permission or e.everyone or mine:
            out.append(record)
    return out


# --- Qui a fait un événement de l'audit unifié ----------------------------------------------------------------------------------------------

def authors(audit: dict) -> tuple[str, ...]:
    """Identifiants des champs où Microsoft nomme l'application qui agit, le plus sûr d'abord : par Graph, AppId est celui de Graph."""
    context = audit.get("AppAccessContext")
    found = (audit.get("ClientAppId"), context.get("ClientAppId") if isinstance(context, dict) else None, audit.get("ApplicationId"), audit.get("AppId"))
    return tuple(dict.fromkeys(a for v in found if (a := _guid(v))))


_SITE = re.compile(r"(https?://[^/\s]+)(/(?:sites|teams|personal)/[^/\s?#]+)?", re.IGNORECASE)
MAILBOX, PLACE, UNKNOWN = "mailbox", "site", "unknown"
MINE = "mine"


def place(audit: dict, upn: str | None, account: tenant_search.Account) -> tuple[str, str | None]:
    """(MINE, None) pour ce qui touche la boîte ou le OneDrive du compte, ou qu'il a fait ailleurs ; sinon la sorte et l'adresse de ce qui est touché."""
    owner = str(audit.get("MailboxOwnerUPN") or "").strip().lower()
    if account.did(audit, upn) or owner and account.is_me(owner):
        return MINE, None
    if owner:
        return MAILBOX, owner
    if found := next((m for k in ("SiteUrl", "ObjectId") if (m := _SITE.match(str(audit.get(k) or "").strip()))), None):
        host, path = found[1].lower(), (found[2] or "").lower()
        # SharePoint garde le tiret d'une adresse, et écrit « _ » à la place de tout autre signe.
        if path.startswith("/personal/") and path.removeprefix("/personal/") in {re.sub(r"[^\w-]", "_", a) for a in account.addresses}:
            return MINE, None
        return PLACE, host + path
    return UNKNOWN, None


class Sorter:
    """Trie les pages de la recherche d'une application. others : {(sorte, adresse): [nombre, premier, dernier]} des autres boîtes et sites ; read :
    périodes déjà lues, dont les événements des autres sont déjà comptés ; named : tri de ce qu'un autre compte a fait sous un alias
   , quand la recherche porte sur ce compte seulement."""

    def __init__(self, app_id: str, account: tenant_search.Account, logins: Collection[str], read: Collection[tuple[str, str]] = (), named=None):
        self.named, account = named, named.who if named else account
        self.app_id, self.account, self.logins, self.read = app_id.lower(), account, set(logins), list(read)
        self.received = self.kept = 0
        self.others: dict[tuple[str, str | None], list] = {}
        self._seen: set[str] = set()

    def _wanted(self, record: dict) -> bool:
        u = ual_record(record)
        audit = u["audit"] if isinstance(u["audit"], dict) else {}
        if u["id"] in self._seen:
            return False
        self._seen.add(u["id"] or "")
        if u["operation"] in self.logins or self.app_id not in authors(audit):
            return False
        if self.named and self.account.clean(u["upn"]) in self.account.addresses and self.named.others({**u, "audit": audit}):
            self.named.discard(u)
            return False
        kind, address = place(audit, u["upn"], self.account)
        if kind == MINE:
            self.kept += 1
            return True
        ts = u["ts_utc"]
        if ts and not any(a <= ts <= b for a, b in self.read):
            count = self.others.setdefault((kind, address), [0, ts, ts])
            count[:] = [count[0] + 1, min(count[1], ts), max(count[2], ts)]
        return False

    def page(self, body: bytes) -> bytes:
        data = json.loads(body.decode("utf-8-sig"))
        items = data if isinstance(data, list) else data.get("value") or []
        if self.named:
            self.account.link((u["upn"], u["ts_utc"], u["audit"]) for u in (ual_record(i) for i in items if isinstance(i, dict)) if isinstance(u["audit"], dict))
        kept = [i for i in items if isinstance(i, dict) and self._wanted(i)]
        self.received += len(items)
        return sorted_page(self.app_id, "events", items, kept)
