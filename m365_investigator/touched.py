"""« Qui d'autre est touché ? » : une ligne par personne que l'attaquant a pu atteindre depuis le compte. Aucun HTML, aucune
requête, rien d'écrit.

Les événements sont ceux de la section « Propagation » de la vue Compte (envois, partages, autres boîtes lues, liens Teams) et des accès que d'autres ont
faits aux fichiers partagés ; ils gardent leurs étiquettes, leur attribution et leur verdict. Une personne n'a pas de verdict.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from . import account, activity, exfiltration, identity
from . import sources as sources_mod
from .activity_parsers import mail_recipients, same_command
from .case import Case
from .config import Config

MAILS, FILES, BOXES, TEAMS = KINDS = ("mails", "fichiers", "boites", "teams")
LINK, COMPANY, UNSAID, NO_RECIPIENT, CHAT = ("Toute personne qui a le lien", "Toute l'organisation du client, par un lien", "Personne non donnée par Microsoft", "Destinataires non donnés par Microsoft",
                                            "Conversation Teams, participants non donnés par Microsoft")
TABLE = "touched"
COLUMNS = ["person", "person_name", "client", "what", "first_ts_utc", "last_ts_utc", "count"]
SEEN, ALL = "vus", "tous"  # lignes d'un tableau : sans, ou avec, les événements masqués d'avance
_GUEST = re.compile(r"^(?:.*#)?(?P<local>.+)_(?P<domain>[^_@]+\.[^_@]+)#ext#(?:@.*)?$", re.IGNORECASE)
_SPO_GUEST = re.compile(r"^urn:spo:guest#(.+@.+)$", re.IGNORECASE)
_ANONYMOUS = re.compile(r"(?i)^(urn:spo:anon.*|anonymous)$")


def address_of(text: str) -> str:
    """Adresse d'une personne : celle d'un invité est la sienne, « bob_exemple.fr#EXT#@client… » → « bob@exemple.fr »."""
    text = text.strip()
    if m := _SPO_GUEST.match(text):
        return m[1]
    if m := _GUEST.match(text):
        return f"{m['local']}@{m['domain']}"
    return text


@dataclass
class Person:
    key: str
    person: str
    name: str | None = None
    client: str | None = None
    known: bool = True  # Microsoft la nomme

    def as_dict(self) -> dict:
        return {"key": self.key, "person": self.person, "person_name": self.name, "client": self.client, "known": self.known}


def _several(n: int, one: str, more: str) -> str:
    return f"{n} {more if n > 1 else one}"


def happened(events: list[dict]) -> str:
    """« 3 mails reçus, 1 fichier partagé, 2 accès à un fichier partagé »."""
    n = {k: sum(e["what_kind"] == k for e in events) for k in ("mail", "shared", "opened", "box", "teams")}
    said = [_several(n["mail"], "mail reçu", "mails reçus"), _several(n["shared"], "fichier partagé", "fichiers partagés"), _several(n["opened"], "accès à un fichier partagé", "accès à des fichiers partagés"),
            f"sa boîte lue{f' {n['box']} fois' if n['box'] > 1 else ''}", _several(n["teams"], "lien envoyé par Teams", "liens envoyés par Teams")]
    return ", ".join(t for t, k in zip(said, n) if n[k])


def view(case: Case, cfg: Config, sections: dict | None = None, sorties: dict | None = None) -> dict:
    """{"people", "events"} ; chaque événement nomme ses personnes (people) et dit s'il est masqué d'avance (masked)."""
    sections = account.view(case, cfg) if sections is None else sections
    sorties = exfiltration.view(case, cfg, ["sharing"]) if sorties is None else sorties
    spec, who = sources_mod.load_sources()["propagation"], identity.of(case)
    audits = {f"event:{r['id'] or r['raw_ref']}": r["audit_data"] for r in activity.unified_rows(case)}
    domains, _ = account.tenant_photo(case)
    people: dict[str, Person] = {}

    def person(address: str | None, name: str | None = None) -> str | None:
        """Clé d'une personne ; None pour le compte, sous l'un ou l'autre de ses noms."""
        address = address_of(address) if address else None
        if address and who.is_account(address):
            return None
        shown = address or name
        key = shown.casefold()
        if key not in people:
            real = bool(address) and "@" in address
            people[key] = Person(key, shown, None, None if not real else "On ne sait pas" if domains is None else "Oui" if address.rpartition("@")[2].lower() in domains else "Non")
        if address and name and name.casefold() != key and not people[key].name:
            people[key].name = name
        return key

    def nobody(said: str) -> str:
        people.setdefault(said, Person(said, said, known=False))
        return said

    def reached(op: str, audit: dict) -> tuple[str, str, list[str | None]]:
        """(onglet, sorte, personnes) d'un événement du compte."""
        if op in spec["send_operations"]:
            found, _ = mail_recipients(audit)
            return MAILS, "mail", [person(a, n) for n, a in found] or [nobody(NO_RECIPIENT)]
        if op in spec["teams_link_operations"]:
            return TEAMS, "teams", [nobody(CHAT)]
        if op == spec["mail_items_accessed"]:
            owner = next((audit.get(f) for f in spec["mailbox_owner_fields"] if audit.get(f)), None)
            return BOXES, "box", [person(str(owner))] if owner else []
        target = str(audit.get("TargetUserOrGroupName") or "").strip()
        if target and not _ANONYMOUS.match(target):
            return FILES, "shared", [person(target)]
        name = same_command(op)
        return FILES, "shared", [nobody(LINK if name.startswith("anonymouslink") else COMPANY if name.startswith("companylink") else UNSAID)]

    events = []
    for r in sections["propagation"]["rows"]:
        tab, kind, named = reached(r["operation"], json.loads(audits.get(r["item_key"]) or "{}"))
        if keys := list(dict.fromkeys(k for k in named if k)):
            # Ce que le compte a fait hors de l'attaque, ou que le calcul dit fait par l'employé, n'atteint personne par l'attaquant.
            events.append({**r, "tab": tab, "what_kind": kind, "people": keys, "by_account": True, "aside": r["attribution"] in (None, "", "legitimate")})
    for r in sorties["sharing"].get("shared_rows") or []:
        if r["author"] == exfiltration.OWN_ACCOUNT:
            continue
        actor = str(r["actor"] or "").strip()
        key = nobody(LINK) if not actor or _ANONYMOUS.match(actor) else person(actor)
        if key:
            events.append({**r, "tab": FILES, "what_kind": "opened", "people": [key], "by_account": False, "aside": False})
    events.sort(key=lambda e: (e["ts_utc"] or "", e["item_key"]))
    for e in events:
        e["masked"] = e["aside"] or e["malicious"] is False
    return {"people": [p.as_dict() for p in people.values()], "events": events}


def rows(found: dict, only: list[str] | None = None) -> list[dict]:
    """Tableau des personnes, pour un fichier, une copie ou le rapport ; une ligne sans événement n'y est pas. only : clés « vus <personne> » ou
    « tous <personne> » des lignes affichées ; sans elles, ce que la page montre à l'ouverture."""
    out = []
    for scope in (SEEN, ALL) if only is not None else (SEEN,):
        mine: dict[str, list[dict]] = {}
        for e in found["events"]:
            if scope == ALL or not e["masked"]:
                for key in e["people"]:
                    mine.setdefault(key, []).append(e)
        for p in found["people"]:
            key, events = f"{scope} {p['key']}", mine.get(p["key"])
            if events and (only is None or key in only):
                out.append({**{c: p.get(c) for c in COLUMNS}, **({"person": None, "person_name": p["person"]} if p["known"] and "@" not in p["person"] else {}), "what": happened(events), "first_ts_utc": events[0]["ts_utc"], "last_ts_utc": events[-1]["ts_utc"], "count": len(events), "item_key": key, "row_key": key})
    return sorted(out, key=lambda r: (r["first_ts_utc"] or "", r["person"] or r["person_name"]))
