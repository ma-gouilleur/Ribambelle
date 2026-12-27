"""Licences du compte qui garantissent un journal, et changements qui la lui font perdre.

Lu dans l'audit Entra : « Change user license » ne dit pas toujours quelle licence a changé, le détail est parfois dans l'« Update user » voisin.
Forme des propriétés connue par des exemples publiés : AssignedLicense, « [SkuName=…, AccountId=…, SkuId=…, DisabledPlans=[…]] ».
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import security
from . import sources as sources_mod
from .license_names import gid, license_name, plan_name

if TYPE_CHECKING:
    from .identity import Identity

MAILS, SEARCHES = "mails", "searches"
LOST = {MAILS: "mails lus non garantis", SEARCHES: "recherches non garanties"}
VAGUE = "licence modifiée, laquelle non précisée par Microsoft"
_CHANGE, _NEIGHBOUR = "change user license", "update user"
_PROPERTY = "assignedlicense"
_GUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
_SKU = re.compile(rf"SkuId[\"']?\s*[=:]\s*[\"']?({_GUID})")
_DISABLED = re.compile(r"DisabledPlans[\"']?\s*[=:]\s*\[([^\]]*)\]")


def _premium_plan() -> str:
    return gid(sources_mod.load_sources()["service_plans"]["audit_premium_id"])


def _premium_carrier(assigned: list[dict], skus: list[dict]) -> str | None:
    """Licence du compte qui porte Audit Premium, d'après les licences du tenant."""
    premium = _premium_plan()
    with_it = {gid(s.get("skuId")): s for s in skus if any(gid(p.get("servicePlanId")) == premium for p in s.get("servicePlans") or [])}
    for lic in assigned:
        if gid(lic.get("skuId")) in with_it and premium not in {gid(d) for d in lic.get("disabledPlans") or []}:
            return license_name(lic["skuId"], with_it[gid(lic["skuId"])].get("skuPartNumber"))
    return None


def mails_license(assigned: list[dict], skus: list[dict], premium: bool | None = None) -> str | None:
    """Licence qui garantit les mails lus ; None : aucune. premium : le plan Audit Premium est actif sur le compte ; None quand seules ses
    licences sont connues."""
    listed = {gid(i) for i in sources_mod.load_sources()["logging"]["mails_read_licenses"]}
    if found := next((lic for lic in assigned if gid(lic.get("skuId")) in listed), None):
        return license_name(found["skuId"])
    if premium is False:
        return None
    return _premium_carrier(assigned, skus) or (f"le plan {plan_name(_premium_plan())}" if premium else None)


def _guaranteed(assigned: list[dict], skus: list[dict]) -> set[str]:
    return {what for what, name in ((MAILS, mails_license(assigned, skus)), (SEARCHES, _premium_carrier(assigned, skus))) if name}


def _listed(value) -> list[dict]:
    """Licences d'un côté d'une propriété modifiée."""
    text = value if isinstance(value, str) else json.dumps(value)
    out = []
    for piece in re.split(r"(?=SkuName|\{)", text.replace('\\"', '"')):
        if m := _SKU.search(piece):
            disabled = _DISABLED.search(piece)
            out.append({"skuId": m[1], "disabledPlans": re.findall(_GUID, disabled[1]) if disabled else []})
    return out


@dataclass
class Change:
    """item : l'événement de la ligne ; linked : celui qui en donne le détail. old, new : licences avant et après, None si Microsoft ne le dit
    pas. lost : ce qui n'est plus garanti."""
    item: dict
    linked: dict | None
    old: list[dict] | None
    new: list[dict] | None
    lost: set[str]
    back: set[str]

    @property
    def label(self) -> str | None:
        if self.new is None:
            return VAGUE
        return f"licence retirée : {' ; '.join(LOST[what] for what in LOST if what in self.lost)}" if self.lost else None

    def names(self, skus: list[dict]) -> tuple[str, str]:
        codes = {gid(s.get("skuId")): s.get("skuPartNumber") for s in skus}
        return tuple(", ".join(license_name(lic["skuId"], codes.get(gid(lic["skuId"]))) for lic in side) or "aucune" for side in (self.old, self.new))


def _sides(item: dict) -> tuple[list[dict], list[dict]] | None:
    found = next(((old, new) for name, old, new in security.modified(item["record"]) if name.replace(" ", "").casefold() == _PROPERTY), None)
    return (_listed(found[0]), _listed(found[1])) if found else None


def changes(entra: list[dict], skus: list[dict], who: Identity, today: list[dict] | None) -> list[Change]:
    """Changements de licence du compte, dans l'ordre des heures. today : ses licences à la dernière lecture de sa fiche. Une perte que cette
    lecture dément, sans retour trouvé, n'en est pas une : Microsoft n'a pas donné toutes les licences."""
    items = sorted((e for e in entra if e["ts_utc"] and security.on_the_account(e, who)), key=lambda e: (e["ts_utc"], e["item_key"]))
    named = {name: [e for e in items if security.same_name(e["operation_name"]) == name] for name in (_CHANGE, _NEIGHBOUR)}
    detailed, used, out = [e for e in named[_NEIGHBOUR] if _sides(e)], set(), []

    def add(item: dict, linked: dict | None, sides) -> None:
        if sides is None:
            out.append(Change(item, None, None, None, set(), set()))
            return
        before, after = (_guaranteed(side, skus) for side in sides)
        out.append(Change(item, linked, *sides, before - after, after - before))

    for e in named[_CHANGE]:
        near, mine = None, security.Event(e)
        if (sides := _sides(e)) is None:
            others = [(abs(mine.at - o.at), o.key, o) for o in map(security.Event, detailed) if o.key not in used
                      and (mine.corr and o.corr == mine.corr or abs(mine.at - o.at) <= security.NEAR)]
            same = [o for o in others if mine.corr and o[2].corr == mine.corr] or others
            if same:
                near = min(same, key=lambda o: o[:2])[2].item
                used.add(near["item_key"])
                sides = _sides(near)
        add(e, near, sides)
    for e in detailed:  # licence donnée par un groupe : aucun « Change user license »
        if e["item_key"] not in used and not any(abs(security.Event(e).at - security.Event(c).at) <= security.NEAR for c in named[_CHANGE]):
            add(e, None, _sides(e))
    out.sort(key=lambda c: (c.item["ts_utc"], c.item["item_key"]))
    if today is not None:
        now = _guaranteed(today, skus)
        for i, c in enumerate(out):
            c.lost -= {what for what in c.lost & now if not any(what in later.back for later in out[i + 1:])}
    return [c for c in out if c.new is None or c.lost or c.back]


def periods(found: list[Change], what: str) -> list[tuple[str, str | None]]:
    """[(perte, retour ou None)] d'une garantie."""
    out: list[tuple[str, str | None]] = []
    for c in found:
        if what in c.lost and not (out and out[-1][1] is None):
            out.append((c.item["ts_utc"], None))
        elif what in c.back and out and out[-1][1] is None:
            out[-1] = (out[-1][0], c.item["ts_utc"])
    return out
