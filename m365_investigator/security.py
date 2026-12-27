"""Sécurité du compte : les événements des journaux réunis en actions.

Une action (une réinitialisation, une méthode MFA ajoutée) écrit jusqu'à vingt événements. L'un d'eux, le principal, dit qui a agi ;
les autres s'y rattachent :

- par leur identifiant de corrélation, quand Microsoft le donne ;
- sinon par l'heure : Microsoft ne donne pas le même identifiant à toute l'action (relevé des dossiers locaux). Un événement écrit par
  un service va à l'action la plus proche qui a pu le produire, à NEAR au plus.

Deux actions faites par des personnes ne sont jamais réunies, sauf sous le même identifiant et dans la même catégorie. Un événement que
rien n'explique a sa propre ligne : aucun n'est perdu ni répété. Ce module ne lit ni verdict ni plage, et n'écrit rien.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import cached_property, lru_cache
from typing import TYPE_CHECKING

from . import sources as sources_mod
from .anonymize import DEVICE, MIXED
from .anonymize import PHONE as PHONE_KIND
from .details import Detail, Part, Value, extend, join, labelled
from .normalize import guid_of, ual_keys
from .normalize import guid_of
from .timeutil import parse_utc

if TYPE_CHECKING:
    from .identity import Identity

_GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
NEAR = timedelta(minutes=1)  # un service de Microsoft écrit à moins de 3 s de l'action, 13 s pour la liste des méthodes
LOCAL_ECHO = timedelta(minutes=5)  # le connecteur de l'AD local, de 19 à 116 s après une réinitialisation

LABELS = {
    "password_changed": "mot de passe changé par l'utilisateur", "password_reset": "mot de passe réinitialisé par un administrateur",
    "password_self_service": "mot de passe réinitialisé en libre-service", "password_local": "mot de passe changé dans l'AD local",
    "password_forced": "changement imposé à la prochaine connexion", "self_service_unfinished": "réinitialisation en libre-service non terminée",
    "self_service_blocked": "réinitialisation en libre-service bloquée", "unlocked": "compte déverrouillé",
    "method_added": "méthode ajoutée", "method_deleted": "méthode supprimée", "method_updated": "méthode modifiée",
    "method_default": "méthode par défaut changée", "mfa_disabled": "MFA désactivée pour le compte", "mfa_enabled": "MFA activée pour le compte",
    "mfa_asked_again": "MFA redemandée sur les appareils mémorisés", "app_password_created": "mot de passe d'application créé",
    "app_password_deleted": "mot de passe d'application supprimé", "sessions_revoked": "sessions révoquées", "device_added": "appareil enregistré",
    "device_removed": "appareil supprimé", "disabled": "compte désactivé", "enabled": "compte réactivé", "deleted": "compte supprimé",
    "suspicious": "activité suspecte signalée par l'utilisateur",
}
FAILED = " (échec)"
UNKNOWN, UNKNOWN_LOCAL = "inconnu", "inconnu (AD local)"
RESETS = ("password_reset", "password_self_service")
PASSWORDS = ("password_changed", *RESETS, "password_forced", "password_local")
FLOW_ENDS = ("password_self_service", "self_service_blocked", "unlocked")
METHODS = ("method_added", "method_deleted", "method_updated", "method_default")
MFA = (*METHODS, "mfa_disabled", "mfa_enabled", "mfa_asked_again", "app_password_created", "app_password_deleted")
# Événement qui représente le mieux une action de mot de passe écrite par un service seul.
_TELLING = ("password_self_service", "password_reset", "password_changed", "password_forced", "password_profile", "sessions_revoked")


def same_name(operation) -> str:
    """Nom d'une activité, comparé entre les deux journaux : sans la casse ni le point final de l'audit unifié."""
    return str(operation or "").strip().rstrip(".").casefold()


@lru_cache(maxsize=1)
def _natures() -> dict[str, str]:
    spec = sources_mod.load_sources()["account_security"]
    return {same_name(name): nature for group in ("actions", "companions") for nature, names in spec[group].items() for name in names}


def followed(operation) -> bool:
    """Vrai pour une activité que la section connaît, autre qu'une modification ordinaire de la fiche."""
    return _natures().get(same_name(operation), "user_update") != "user_update"


def followed_names() -> list[str]:
    """Noms des activités que concerns peut retenir, comparés comme par same_name."""
    return sorted(_natures())


def concerns(operation, record: dict) -> bool:
    """La section lit cet événement : une activité qu'elle suit, ou une modification de la fiche qui porte une liste de méthodes. Dans l'audit
    unifié, un téléphone ou un Authenticator n'a pas d'autre événement."""
    return followed(operation) or _natures().get(same_name(operation)) == "user_update" and any(p[0] in LIST_PROPERTIES for p in modified(record))


def unified_actor(audit: dict) -> str | None:
    """Service de Microsoft qui a écrit un événement d'Entra dans l'audit unifié, dont l'auteur n'est qu'un identifiant
    (« ServicePrincipal_… »). None pour une personne, ou quand Microsoft ne donne pas ce nom."""
    if not str(audit.get("UserId") or "").casefold().startswith("serviceprincipal_"):
        return None
    return next((str(a["ID"]) for a in _dicts(audit.get("Actor")) if str(a.get("Type")) == "1" and a.get("ID")), None)


def _dicts(items) -> list[dict]:
    return [i for i in items or [] if isinstance(i, dict)] if isinstance(items, list) else []


def _targets(record: dict, kind: str) -> list[dict]:
    return [t for t in _dicts(record.get("targetResources")) if str(t.get("type") or "").casefold() == kind]


class Event:
    """Un événement d'un des deux journaux ; item est celui d'account (_entra_history, _ual_history)."""

    def __init__(self, item: dict):
        self.item, self.record = item, item.get("record") or {}
        self.key, self.entra = item["item_key"], item["kind"] == "entra_audit"
        # L'heure entière de Microsoft : item n'en garde que la seconde, et deux événements s'y suivent.
        self.at: datetime = parse_utc(self.record.get("activityDateTime") or item["ts_utc"]) if self.entra else parse_utc(item["ts_utc"])
        self.nature = _natures().get(same_name(item["operation_name"]))
        self.corr = str(self.record.get("correlationId" if self.entra else "InterSystemsId") or "").lower() or None
        prefixes = tuple(p.casefold() for p in sources_mod.load_sources()["account_security"]["connector_prefixes"])
        self.connector = str(item.get("actor") or "").casefold().startswith(prefixes)
        user = (self.record.get("initiatedBy") or {}).get("user") or {}
        self.person = not self.connector and (any(user.get(k) for k in ("userPrincipalName", "displayName", "id")) if self.entra
                                              else "@" in str(item.get("actor") or "") or guid_of(item.get("actor")) is not None)
        if self.nature == "mfa_state":
            self.nature = _mfa_state(self.record)

    @property
    def ip(self) -> str | None:
        return self.item.get("ip")

    @property
    def actor(self) -> str | None:
        return self.item.get("actor")

    @cached_property
    def result(self) -> str | None:
        return (self.record.get("result") if self.entra else self.record.get("ResultStatus")) or None

    @cached_property
    def failed(self) -> bool:
        return str(self.result or "").casefold().startswith(("fail", "timeout", "false"))

    @cached_property
    def named_devices(self) -> list[tuple[str | None, str | None]]:
        """(identifiant, nom) de chaque appareil que l'événement vise ; dans l'audit unifié, ils sont parmi les propriétés modifiées."""
        if self.entra:
            return [(_said(t.get("id")), _said(t.get("displayName"))) for t in _targets(self.record, "device")]
        said = {name.casefold(): _said(new) or _said(old) for name, old, new in modified(self.record)}
        found = said.get(DEVICE_ID.casefold()), said.get(DEVICE_NAME.casefold())
        return [found] if any(found) else []

    @cached_property
    def devices(self) -> set[str]:
        return {v.casefold() for found in self.named_devices for v in found if v}

    @cached_property
    def lists(self) -> Lists | None:
        """Listes des méthodes que porte une modification de la fiche ; None si elle n'en porte pas."""
        found = [p for p in modified(self.record) if p[0] in LIST_PROPERTIES]
        return Lists(found) if self.nature == "user_update" and found else None

    @cached_property
    def objects(self) -> tuple[set[str], set[str]]:
        """(adresses, identifiants) des utilisateurs visés."""
        if self.entra:
            targets = _targets(self.record, "user")
            named, ids = [t.get("userPrincipalName") for t in targets], [t.get("id") for t in targets]
        else:
            both = [self.record.get("ObjectId"), *(t.get("ID") for t in _dicts(self.record.get("Target")))]
            named, ids = [t for t in both if "@" in str(t or "")], [t for t in both if _GUID.fullmatch(str(t or ""))]
        return {str(n).casefold() for n in named if n}, {str(i).casefold() for i in ids if i}

    @property
    def author_ids(self) -> set[str]:
        if self.entra:
            return {i for i in [guid_of(((self.record.get("initiatedBy") or {}).get("user") or {}).get("id"))] if i}
        return set(ual_keys(self.record)[0])

    def about(self, who: Identity) -> bool:
        """Faux quand l'événement ne vise que d'autres utilisateurs que le compte."""
        if self.item.get("whose") == "mine":  # nommé par sa boîte, déjà reconnu
            return True
        names, ids = self.objects
        if ids & who.ids or {who.clean(n) for n in names} & who.primary:
            return True
        if self.entra:
            targets = _targets(self.record, "user")
            if any(who.is_account(t.get("userPrincipalName"), t.get("id")) for t in targets):
                return True
        elif not (ids and who.ids) and any(who.is_account(n) for n in names):
            return True
        # Rien à comparer : la collecte ne lit que ce que le compte a fait ou subi.
        return not names and not (ids and who.ids)

    def by(self, who: Identity) -> bool:
        """Le compte a fait cet événement."""
        return who.initiated(self.record) if self.entra else who.did(self.record, self.record.get("UserId") or self.actor)


@dataclass
class Action:
    category: str
    principal: Event
    linked: list[Event] = field(default_factory=list)
    who: Identity | None = None
    same: dict[str, str] = field(default_factory=dict)  # événements reçus des deux journaux, dans les deux sens (pairs)

    @property
    def events(self) -> list[Event]:
        return [self.principal, *self.linked]

    @property
    def local(self) -> bool:
        return self.category == "password_local"

    @property
    def label(self) -> str:
        return LABELS[self.category] + (FAILED if self.principal.failed else "")

    @property
    def actor(self) -> str | None:
        if self.local:  # Microsoft n'enregistre ni la personne ni son IP
            return UNKNOWN_LOCAL
        if self.principal.nature == "user_update" and not self.principal.person:
            return UNKNOWN
        return self.principal.actor

    @property
    def ip(self) -> str | None:
        return self.ip_of(self.principal)

    def ip_of(self, e: Event) -> str | None:
        """La sienne, sinon celle du même événement dans l'autre journal, sinon celle d'un autre du même auteur ; une application n'en a pas
       ."""
        if self.local or not e.person:
            return None
        others = [x.ip for x in sorted(self.events, key=lambda x: x.key != self.same.get(e.key)) if x.ip and x.person and self.same_author(x, e)]
        return e.ip or next(iter(others), None)

    def same_author(self, e: Event, other: Event | None = None) -> bool:
        """Deux adresses du compte, ou deux journaux, nomment la même personne. other : le principal par défaut."""
        other = other or self.principal
        if e.actor == other.actor:
            return True
        return self.who is not None and other.by(self.who) and e.by(self.who)

    @property
    def by_the_account(self) -> bool:
        return self.who is not None and not self.local and self.principal.person and self.principal.by(self.who)

    @property
    def of_another(self) -> bool:
        """Faite par un compte qui n'a eu l'adresse qu'après le renommage, ou sur lui : jamais une réaction du client
       ."""
        later = self.who.newcomers if self.who else {}
        ids = {i for e in self.events for i in (*e.objects[1], *e.author_ids)} if later else set()
        return bool(ids & later.keys()) and self.who.account_id not in ids

    def link(self, events: Iterable[Event]) -> None:
        self.linked.extend(events)

    def rows(self) -> list[dict]:
        """Événements rattachés, pour la ligne dépliée."""
        return [{"item_key": e.key, "ts_utc": e.item["ts_utc"], "operation": e.item["operation"], "actor": e.actor, "ip": e.ip, "result": e.result,
                 "raw_ref": e.item["raw_ref"], "source": e.item["kind"]} for e in sorted(self.linked, key=lambda e: (e.at, e.key))]


# --- Regroupement ------------------------------------------------------------------------------------------------------------------------

def _best(events: list[Event]) -> list[Event]:
    """Du plus parlant au moins parlant : réussi, de l'audit Entra, avec une IP, le premier."""
    return sorted(events, key=lambda e: (e.failed, not e.entra, e.ip is None, e.at, e.key))


def _blocks(events: Iterable[Event]) -> list[list[Event]]:
    """Événements réunis par identifiant de corrélation ; sans identifiant, chacun seul."""
    found: dict[str, list[Event]] = {}
    for e in events:
        found.setdefault(e.corr or e.key, []).append(e)
    return list(found.values())


def _nearest(event: Event, actions: Iterable[Action], limit: timedelta = NEAR) -> Action | None:
    """Action la plus proche, à égalité la plus ancienne ; une action en échec n'a rien produit."""
    near = [(abs(event.at - a.principal.at), a.principal.at, a.principal.key, a) for a in actions if not a.principal.failed]
    near = [n for n in near if n[0] <= limit]
    return min(near, key=lambda n: n[:3])[3] if near else None


class _Grouping:
    def __init__(self, events: list[Event]):
        self.actions: list[Action] = []
        self.left = events

    def take(self, wanted: Callable[[Event], bool]) -> list[Event]:
        found = [e for e in self.left if wanted(e)]
        self.left = [e for e in self.left if not wanted(e)]
        return found

    def of(self, *categories: str) -> list[Action]:
        return [a for a in self.actions if a.category in categories]

    def add(self, category: str, events: list[Event], principal: Event | None = None) -> Action:
        principal = principal or _best(events)[0]
        action = Action(category, principal, [e for e in events if e is not principal])
        self.actions.append(action)
        return action

    def same_corr(self, events: list[Event], actions: Iterable[Action]) -> Action | None:
        """Action qui a un événement sous le même identifiant, la plus proche s'il y en a deux."""
        corrs = {e.corr for e in events if e.corr}
        found = [a for a in actions if any(e.corr in corrs for e in a.events)]
        return min(found, key=lambda a: (abs(a.principal.at - events[0].at), a.principal.at, a.principal.key), default=None)

    def run(self) -> list[Action]:
        self._deeds()
        self._local_directory()
        self._steps()
        self._passwords_of_services()
        self._tokens()
        self._device_owners()
        self._method_lists()
        self._echoes()
        return sorted(self.actions, key=lambda a: (a.principal.at, a.principal.key))

    def _deeds(self) -> None:
        """Ce que quelqu'un a fait : une ligne chacun, sauf même identifiant et même catégorie."""
        def is_deed(e: Event) -> bool:
            if e.nature not in LABELS:
                return False
            if e.nature in ("password_changed", "password_reset", "password_forced", "sessions_revoked"):
                return e.person  # sinon un service l'écrit après une action, ou le connecteur de l'AD local
            return True
        found: dict[tuple, list[Event]] = {}
        for e in self.take(is_deed):
            found.setdefault((e.nature, e.corr or e.key), []).append(e)
        for (nature, _), events in found.items():
            self.add(nature, events)

    def _local_directory(self) -> None:
        natures = ("password_changed", "password_reset", "password_forced", "password_profile", "sessions_revoked")
        for block in _blocks(self.take(lambda e: e.connector and e.nature in natures)):
            change = next(iter(sorted((e for e in block if e.nature != "sessions_revoked"), key=lambda e: (_TELLING.index(e.nature), e.at, e.key))), None)
            if change is None:  # jetons seuls : comme ceux d'un service
                self.left += block
                continue
            before = [a for a in self.of(*RESETS) if a.principal.at <= change.at]
            if action := _nearest(change, before, LOCAL_ECHO):
                action.link(block)
            else:
                self.add("password_local", block, change)

    def _steps(self) -> None:
        for block in _blocks(self.take(lambda e: e.nature == "step")):
            if action := self.same_corr(block, self.of(*FLOW_ENDS)):
                action.link(block)
            else:
                self.add("self_service_unfinished", block, max(block, key=lambda e: (e.at, e.key)))

    def _passwords_of_services(self) -> None:
        """Techniques d'un mot de passe, jetons du même identifiant compris."""
        natures = ("password_changed", "password_reset", "password_forced", "password_profile")
        techniques = self.take(lambda e: e.nature in natures)
        corrs = {e.corr for e in techniques if e.corr}
        techniques += self.take(lambda e: e.nature == "sessions_revoked" and e.corr in corrs)
        for block in _blocks(techniques):
            block.sort(key=lambda e: (_TELLING.index(e.nature), e.at, e.key))
            if action := self.same_corr(block, self.of(*PASSWORDS)) or _nearest(block[0], self.of(*PASSWORDS)):
                action.link(block)
                continue
            forced = block[0].nature == "password_forced" or block[0].nature == "password_profile" and forced_change(block)
            self.add("password_forced" if forced else "password_reset", block, block[0])

    def _tokens(self) -> None:
        for block in _blocks(self.take(lambda e: e.nature == "sessions_revoked")):
            if action := _nearest(block[0], self.of(*PASSWORDS, "disabled")):
                action.link(block)
            else:
                self.add("sessions_revoked", block)

    def _device_owners(self) -> None:
        for nature, category in (("device_owner_added", "device_added"), ("device_owner_removed", "device_removed")):
            alone = []
            for e in self.take(lambda e: e.nature == nature):  # noqa: B023
                own = [a for a in self.of(category) if not a.principal.devices or not e.devices or a.principal.devices & e.devices]
                if action := _nearest(e, own):
                    action.link([e])
                else:
                    alone.append(e)
            for block in _blocks(alone):
                self.add(category, block)

    def _method_lists(self) -> None:
        alone: dict[tuple, list[Event]] = {}
        for e in self.take(lambda e: e.lists is not None):
            could = [a for a in self.of(*MFA) if not (a.category == "method_added" and e.lists.lost and not e.lists.gained)
                     and not (a.category == "method_deleted" and e.lists.gained and not e.lists.lost)]
            if action := _nearest(e, could):
                action.link([e])
            elif category := e.lists.category:
                alone.setdefault((category, e.corr or e.key), []).append(e)
            else:  # Microsoft met la liste à jour à chaque usage
                self.left.append(e)
        for (category, _), events in alone.items():
            self.add(category, events)

    def _echoes(self) -> None:
        """Doublures (« Update user ») et débuts : sous l'identifiant d'une action, sinon ils ne sont pas de la section."""
        for block in _blocks(self.take(lambda e: e.nature in ("user_update", "beginning"))):
            for e in block:
                near = _nearest(e, self.of(*PASSWORDS)) if e.nature == "beginning" else None
                if action := self.same_corr([e], self.actions) or near:
                    action.link([e])


# --- Même événement dans les deux journaux -----------------------------------------------------------------------------------------

def _apart(a: Event, b: Event, who: Identity | None) -> bool:
    """Vrai quand les deux journaux nomment des auteurs ou des cibles différents ; deux adresses du compte n'en sont pas."""
    names = [str(e.actor or "").casefold() for e in (a, b)]
    if all("@" in n for n in names) and names[0] != names[1] and not (who and a.by(who) and b.by(who)):
        return True
    if a.devices and b.devices and not a.devices & b.devices:
        return True
    return any(x and y and not x & y for x, y in zip(a.objects, b.objects)) and not (who and a.about(who) and b.about(who))


def pairs(entra: Iterable[dict], unified: Iterable[dict], account: Identity | None = None) -> dict[str, str]:
    """{clé de l'audit unifié : clé de l'audit Entra} des événements reçus des deux journaux, une fois chacun : même opération et même
    identifiant (InterSystemsId, correlationId), sinon la plus proche des heures, à NEAR au plus."""
    seen, again = ([Event(i) for i in items if i.get("ts_utc") and concerns(i["operation_name"], i.get("record") or {})] for items in (entra, unified))
    by_name: dict[str, list[Event]] = {}
    for e in seen:
        by_name.setdefault(same_name(e.item["operation_name"]), []).append(e)
    near = [(abs(u.at - e.at), u.key, e.key, bool(u.corr and u.corr == e.corr)) for u in again
            for e in by_name.get(same_name(u.item["operation_name"]), []) if not _apart(u, e, account)]
    out: dict[str, str] = {}
    taken: set[str] = set()
    for known in (True, False):
        for gap, u_key, e_key, same in sorted(near):
            if same is known and (known or gap <= NEAR) and u_key not in out and e_key not in taken:
                out[u_key] = e_key
                taken.add(e_key)
    return out


def actions(items: list[dict], who: Identity, same: dict[str, str] | None = None) -> list[Action]:
    """Actions sur la sécurité du compte, dans l'ordre des heures. items : événements d'account, des deux journaux ; same : ceux que
    pairs a reconnus, rattachés à l'action de leur double."""
    same = same or {}
    events = [Event(i) for i in items if i.get("ts_utc") and _natures().get(same_name(i["operation_name"]))]
    found = _Grouping([e for e in events if e.key not in same and e.about(who)]).run()
    for a in found:
        a.who, a.same = who, {**same, **{v: k for k, v in same.items()}}
    owner = {e.key: a for a in found for e in a.events}
    for e in events:
        if action := owner.get(same.get(e.key, "")):
            action.link([e])
    return found


def by_someone_else(item: dict, who: Identity) -> bool:
    """Vrai pour une personne connue autre que le compte ; ni une application, ni un auteur que Microsoft ne donne pas."""
    e = Event(item)
    return e.person and not e.by(who)


def on_the_account(item: dict, who: Identity) -> bool:
    return Event(item).about(who)


# --- Propriétés modifiées ----------------------------------------------------------------------------------------------------------------

UNREADABLE = object()


def decoded(value):
    """Valeur d'une propriété modifiée : du JSON dans du texte, parfois deux fois. UNREADABLE s'il est cassé ; un texte simple reste tel quel."""
    for _ in range(2):
        if not isinstance(value, str) or not value.strip():
            break
        try:
            value = json.loads(value)
        except ValueError:
            return UNREADABLE if value.lstrip()[0] in "[{\"" else value
    return None if value == "" else value


DEVICE_ID, DEVICE_NAME = "Device.ObjectID", "Device.DisplayName"  # propriétés d'un appareil, dans l'audit unifié


def modified(record: dict) -> list[tuple[str, object, object]]:
    """(nom, ancienne valeur, nouvelle valeur) de toutes les cibles, telles que Microsoft les écrit, dans l'un ou l'autre journal."""
    return [*((str(p.get("displayName") or ""), p.get("oldValue"), p.get("newValue"))
              for t in _dicts(record.get("targetResources")) for p in _dicts(t.get("modifiedProperties"))),
            *((str(p.get("Name") or ""), p.get("OldValue"), p.get("NewValue")) for p in _dicts(record.get("ModifiedProperties")))]


def _scalar(value) -> str | None:
    value = decoded(value)
    while isinstance(value, list) and len(value) == 1:
        value = value[0]
    return None if value in (None, "", UNREADABLE) or isinstance(value, (list, dict)) else str(value)


def _said(value) -> str | None:
    """Texte tel que Microsoft l'écrit, sorti de sa liste JSON s'il y en a une : un nom d'appareil peut commencer par « [ » sans en être une."""
    read = decoded(value) if isinstance(value, str) and value.lstrip()[:1] in ("[", '"') else value
    while isinstance(read, list) and len(read) == 1:
        read = read[0]
    return str(value if read is UNREADABLE else read).strip() or None if read not in (None, "", []) else None


def _mfa_state(record: dict) -> str:
    """MFA par utilisateur : activée, désactivée, ou « modifiée » quand Microsoft ne donne pas le nouvel état."""
    states = [str(_scalar(new) or "").casefold() for _, _, new in modified(record)]
    if "disabled" in states:
        return "mfa_disabled"
    return "mfa_enabled" if {"enabled", "enforced"} & set(states) else "method_updated"


def forced_change(events: Iterable[Event]) -> bool:
    """Mot de passe à changer à la prochaine connexion : le dernier « Update PasswordProfile » fait foi."""
    states = [str(_scalar(new)).casefold() == "true" for e in sorted(events, key=lambda e: e.at) if e.nature == "password_profile"
              for name, _, new in modified(e.record) if name.casefold() == "forcechangepassword"]
    return bool(states) and states[-1]


# --- Méthodes MFA -------------------------------------------------------------------------------------------------------------------

APPS, NUMBERS, KINDS = "StrongAuthenticationPhoneAppDetail", "StrongAuthenticationUserDetails", "StrongAuthenticationMethod"
LIST_PROPERTIES = (APPS, NUMBERS, KINDS)
AUTHENTICATOR, PHONE = "Microsoft Authenticator", "téléphone"
NO_DEVICE = "application d'authentification sans appareil"
VAGUE, VAGUE_CITED = "méthode non précisée par Microsoft", "méthode non précisée"
# Méthode que nomme l'avant-dernier morceau d'une propriété (« Phone.Phone.PhoneNumber »).
_OWNERS = {"phone": PHONE, "microsoftauthenticator": AUTHENTICATOR, "email": "mail", "softwareoath": "application d'authentification",
           "fido2": "clé de sécurité FIDO2", "passkey": "passkey", "windowshelloforbusiness": "Windows Hello Entreprise",
           "temporaryaccesspass": "passe d'accès temporaire"}
_NAMING = ("phonenumber", "displayname", "emailaddress", "address")
_PHONE_TYPES = {"mobile": "mobile", "alternatemobile": "autre mobile", "office": "bureau"}
_NUMBER_FIELDS = (("PhoneNumber", PHONE, None), ("AlternativePhoneNumber", PHONE, "autre numéro"), ("VoiceOnlyPhoneNumber", PHONE, "appel seulement"),
                  ("Email", "mail", None))
_NOISE = re.compile(r"(?i)included updated properties|action client name|targetid\..*|user\..*|searchabledevicekey|.*\.id")


@dataclass
class Method:
    kind: str
    name: str | None = None  # numéro, nom d'appareil ou adresse
    more: str | None = None  # « mobile »
    before: str | None = None  # valeur remplacée, pour une méthode modifiée

    def text(self) -> Detail:
        pieces = [Part("Méthode", self.kind)]
        if self.kind == NO_DEVICE or not self.name:
            return Detail(self.kind + (f" ({self.more})" if self.more else ""), pieces)
        label = "Numéro" if self.kind == PHONE else "Adresse" if self.kind == "mail" else "Appareil"
        shown = f"{self.kind}{', ' if label == 'Appareil' else ' '}{self.name}" + (f" ({self.more})" if self.more else "")
        pieces.append(Part(label, _named(label, self.name)))
        if self.more:
            pieces.append(Part("Type", self.more))
        if self.before:
            shown += f", avant : {self.before}"
            pieces.append(Part("Avant", _named(label, self.before)))
        return Detail(shown, pieces)


def _named(label: str, value: str) -> Value:
    """Valeur qu'une copie masque même quand le dossier ne la connaît pas."""
    kind = {"Numéro": PHONE_KIND, "Appareil": DEVICE}.get(label)
    return Value(value, kind=kind, words=(value,) if kind else (), inline=True)


_QUOTED = re.compile(r'("(\w+)"\s*:\s*")([^"]*)')  # un champ d'une liste que l'outil ne sait pas lire, même coupée


def _ending(name: str) -> str | None:
    """Ce que nomme une propriété inconnue, d'après la fin de son nom, comme dans le JSON (llm_copies._property_kind)."""
    last = name.rpartition(".")[2].casefold()
    return PHONE_KIND if last.endswith("phonenumber") else DEVICE if last in ("displayname", "devicename") else None


def _raw(name: str, value) -> Detail:
    """Propriété citée telle que Microsoft l'écrit ; une copie y masque un numéro ou un nom d'appareil
   ."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    if kind := _ending(name):
        words = [(kind if not i % 2 and re.search(r"\w", p) else None, p) for i, p in enumerate(re.split(r'(["\[\]\s]*(?:["\[\]]|$)[\s"\[\]]*)', text))]
    else:
        words, at = [], 0
        for m in _QUOTED.finditer(text):
            if (kind := _ending(m[2])) and re.search(r"\w", m[3]):
                words += [(None, text[at:m.start(3)]), (kind, m[3])]
                at = m.end()
        words = [*words, (None, text[at:])] if words else []
    return labelled(f"{name} : {text}", name, Value(text, kind=MIXED, words=tuple(words)) if words else text)


class Lists:
    """Listes de méthodes d'une fiche, avant et après. gained, lost : éléments apparus et disparus, comparés par leur identifiant et
    non par leur texte, que Microsoft change à chaque usage."""

    def __init__(self, properties: list[tuple[str, object, object]]):
        self.gained: list[Method] = []
        self.lost: list[Method] = []
        self.unread: list[Detail] = []
        kinds: tuple[list[Method], list[Method]] = ([], [])
        for name, old, new in properties:
            sides = [decoded(v) for v in (old, new)]
            if any(s is UNREADABLE or s is not None and not isinstance(s, list) for s in sides):
                self.unread.append(_raw(name, new if sides[1] is not None else old))
                continue
            before, after = (_dicts(s) for s in sides)
            read = {APPS: self._apps, NUMBERS: self._numbers, KINDS: self._kinds}[name]
            old_items, new_items = read(before), read(after)
            gained, lost = kinds if name == KINDS else (self.gained, self.lost)
            gained += [m for k, m in new_items.items() if k not in old_items]
            lost += [m for k, m in old_items.items() if k not in new_items]
        # Le type seul (« MethodType 6 ») n'est dit que si aucune liste ne nomme l'appareil ou le numéro.
        self.gained = self.gained or kinds[0]
        self.lost = self.lost or kinds[1]

    @staticmethod
    def _apps(items: list[dict]) -> dict:
        out = {}
        for i in items:
            name = i.get("DeviceName")
            alone = _without_device(name, i.get("DeviceTag") == "SoftwareTokenActivated")
            out[str(i.get("Id") or (name, i.get("DeviceToken")))] = Method(NO_DEVICE) if alone else Method(AUTHENTICATOR, name and str(name))
        return out

    @staticmethod
    def _numbers(items: list[dict]) -> dict:
        return {(f, str(i[f])): Method(kind, str(i[f]), more) for i in items for f, kind, more in _NUMBER_FIELDS if i.get(f)}

    @staticmethod
    def _kinds(items: list[dict]) -> dict:
        return {str(i.get("MethodType")): Method(f"{KINDS} : MethodType {i.get('MethodType')}") for i in items}

    @property
    def category(self) -> str | None:
        """Catégorie d'une liste que rien n'explique ; None si seuls les détails de ses éléments changent."""
        if self.gained and not self.lost:
            return "method_added"
        if self.lost and not self.gained:
            return "method_deleted"
        return "method_updated" if self.gained or self.unread else None


def _filled(value) -> bool:
    read = decoded(value)
    while isinstance(read, list) and len(read) == 1:
        read = read[0]
    return read not in (None, "", [], {})


def _own_methods(event: Event, category: str) -> tuple[list[Method], list[Detail]]:
    """(méthodes que nomment les propriétés de l'événement, propriétés que l'outil ne sait pas lire). Une méthode dont aucune propriété n'a de
    valeur du bon côté, la nouvelle d'un ajout, l'ancienne d'une suppression, n'est pas nommée : Microsoft écrit aussi des propriétés vides
   ."""
    found: list[tuple[str, set[str], Method, set[str]]] = []
    tagged: list[Method] = []  # avec l'étiquette « SoftwareTokenActivated »
    unread = []
    for name, old, new in modified(event.record):
        if _NOISE.fullmatch(name) or name in LIST_PROPERTIES:
            continue
        value = old if category == "method_deleted" else new
        *path, field_name = name.split(".")
        owner = path[-1].casefold().removesuffix("authenticationmethod") if path else ""
        read = decoded(value)
        if owner not in _OWNERS or read is UNREADABLE:
            if value not in (None, "", '""'):
                unread.append(_raw(name, value))
            continue
        prefix, key = ".".join(path), field_name.casefold()
        current = next((f for f in reversed(found) if f[0] == prefix), None)
        if current is None or key in current[1]:  # la même propriété une seconde fois : une autre méthode
            current = (prefix, set(), Method(_OWNERS[owner]), set())
            found.append(current)
        current[1].add(key)
        text = _scalar(value)
        if _filled(value) or category == "method_updated" and _filled(old):
            current[3].add(key)
        if key in _NAMING:
            current[2].name = text
            if category == "method_updated" and (before := _scalar(old)) and before != text:
                current[2].before = before
        elif key == "phonetype" and text:
            current[2].more = _PHONE_TYPES.get(text.casefold(), text)
        elif key == "devicetag" and text == "SoftwareTokenActivated":
            tagged.append(current[2])
    for _, _, method, _ in found:  # propriétés dans n'importe quel ordre
        if _without_device(method.name, any(method is m for m in tagged)):
            method.kind = NO_DEVICE
    return [f[2] for f in found if f[3]], unread


def _without_device(name, tagged: bool) -> bool:
    """Un Authenticator réel a parfois cette étiquette et un nom d'appareil : c'est l'absence de nom qui dit « sans appareil »."""
    return name == "NO_DEVICE" or not name and tagged


_DEVICE_TARGET = re.compile(r"((?:^|(?<=; ))Device : )([^;]+)")


def target_part(targets: str | None) -> Detail | None:
    """« cible : Device : PC-1; User : … » du Détail d'un événement de l'audit Entra (db.audit_targets_inline) : une copie y masque le
    nom d'un appareil comme dans la section, même d'un seul mot."""
    if not targets:
        return None
    words, at = [""], 0
    for m in _DEVICE_TARGET.finditer(targets):
        words += [targets[at:m.start(2)], m[2]]
        at = m.end()
    known = Value(targets, kind=DEVICE, words=(*words, targets[at:]), inline=True) if at else targets
    return labelled(f"cible : {targets}", "Cible", known)


def device_names(record: dict) -> list[str]:
    """Noms d'appareils que portent les propriétés modifiées d'un événement, avant et après (tables.case_names)."""
    out = []
    for name, *sides in modified(record):
        if name == APPS:
            out += [i.get("DeviceName") for side in sides for i in _dicts(decoded(side))]
        elif name.casefold().endswith("authenticationmethod.displayname") or name.casefold() == DEVICE_NAME.casefold():
            out += [_scalar(side) for side in sides]
    return [n for n in out if isinstance(n, str) and n != "NO_DEVICE"]


def _method_named_by(operation) -> str | None:
    name = same_name(operation)
    return next((shown for text, shown in sources_mod.load_sources()["account_security"]["method_names"].items() if name.endswith(text.casefold())), None)


def method_phrase(action: Action) -> Detail | None:
    """« téléphone +33 6 12 34 56 78 (mobile) » : les propriétés du principal, puis celles des rattachés, puis le nom de l'événement."""
    if action.category not in METHODS:
        return None
    found, unread = _own_methods(action.principal, action.category)
    listed: list[Method] = []
    for e in action.events:
        if e.lists is not None:
            sides = {"method_added": e.lists.gained, "method_deleted": e.lists.lost}
            listed += sides.get(action.category, [*e.lists.gained, *e.lists.lost])
            unread += e.lists.unread
    if any(m.name is None for m in found):  # méthode sans son appareil : la liste rattachée le donne
        named = {m.kind: m for m in listed if m.name}
        found = [m if m.name else named.get(m.kind, m) for m in found]
    if texts := [m.text() for m in found or listed]:
        return join(" ; ", [*texts, *(unread if found else [])])
    if shown := _method_named_by(action.principal.item["operation_name"]):
        return Method(shown).text()
    if unread:
        return join(" ; ", unread)
    if action.category == "method_default":
        return None
    said = str(action.principal.record.get("resultReason") or "").strip()
    if said and not action.principal.failed and same_name(said) != same_name(action.principal.item["operation_name"]):
        return join(" ; ", (VAGUE_CITED, labelled(f"texte de Microsoft : {said}", "Texte de Microsoft", said)))
    return Detail(VAGUE, [Part("Méthode", VAGUE)])


# --- Détail -------------------------------------------------------------------------------------------------------------------------

FORCED = "mot de passe à changer à la prochaine connexion"
_WAY = re.compile(r"(?i)\bcompleted the (.+?)(?: verification)?(?: option)?\.?$")
# Du plus précis au plus général : « mobile app notification » contient « mobile ».
_WAYS = (("sms", "SMS"), ("notification", "notification"), ("app code", "code de l'application"), ("email", "mail"), ("security question", "questions de sécurité"),
         ("office", "appel au bureau"), ("voice", "appel"), ("call", "appel"))


def _ways(events: Iterable[Event]) -> list[str]:
    """Moyens de vérification réussis d'un parcours en libre-service, dans l'ordre ; un texte inconnu est cité tel quel."""
    out = []
    for e in sorted((e for e in events if e.nature == "step"), key=lambda e: (e.at, e.key)):
        if m := _WAY.search(str(e.record.get("resultReason") or "").strip()):
            way = next((shown for word, shown in _WAYS if word in m[1].casefold()), m[1])
            if way not in out:
                out.append(way)
    return out


def _browser(action: Action) -> str | None:
    same = (e for e in action.events if e.person and action.same_author(e))
    return next((str(e.record["userAgent"]).strip() for e in same if str(e.record.get("userAgent") or "").strip()), None)


def device_phrases(events: Iterable[Event]) -> list[Detail]:
    """« appareil : PC-1 », une fois par appareil ; son identifiant quand aucun événement ne donne son nom."""
    found = [d for e in events for d in e.named_devices]
    named = {ident.casefold() for ident, name in found if ident and name}
    shown = dict.fromkeys(name or ident for ident, name in found if name or ident and ident.casefold() not in named)
    return [Detail(f"appareil : {v}", [Part("Appareil", _named("Appareil", v))]) for v in shown]


def detail(action: Action, phrase: Detail | None) -> Detail | None:
    """Ce que la catégorie ne dit pas ; None s'il n'y a rien à ajouter."""
    pieces: list = [phrase]
    if action.category in RESETS and forced_change(action.events):
        pieces.append(labelled(FORCED, "À changer à la prochaine connexion", Value("oui", "true")))
    if action.category in ("device_added", "device_removed"):
        pieces += device_phrases(action.events)
    if ways := _ways(action.events):
        pieces.append(labelled(f"vérification : {', '.join(ways)}", "Vérification", ", ".join(ways)))
    if action.principal.failed and (why := str(action.principal.record.get("resultReason") or "").strip()):
        pieces.append(labelled(f"raison : {why}", "Raison", why))
    said = join(" ; ", pieces) if any(pieces) else None
    # Sur sa ligne : une copie n'y cherche ni nom d'appareil ni IP (anonymize.DEVICE_LINE_LABELS).
    agent = _browser(action)
    return extend(said, " ;\n", labelled(f"Navigateur : {agent}", "Navigateur", agent) if agent else None)
