"""Noms sous lesquels l'audit unifié est cherché, et ce que chacun a couvert.

Un nom est une adresse en minuscules, ou « id » pour l'identifiant du compte. Dans un rapport d'extraction, « covered » et les clés de même sorte
disent ce qui est lu pour l'adresse du dossier ; « covered_names », à côté, le dit pour chaque autre nom, sous les mêmes clés. Sans ce champ,
l'adresse du dossier est seule cherchée : c'est le cas de tout dossier d'avant ces noms.
"""

from __future__ import annotations

import json
from collections.abc import Collection, Iterable
from datetime import datetime

from . import identity, parts
from .case import Case, CaseError, finished_entry
from .details import Dated, date_places, dated, dated_join, when
from .identity import ALIAS, BASE, FORMER, ID, MAIL, RETIRED, RETIRED_NOTE, Identity
from .normalize import ual_record
from .timeutil import parse_utc, to_iso

Interval = tuple[datetime, datetime]
ID_LABEL, ID_NOTE = "identifiant du compte", "certains événements n'ont que lui"
MAIL_NOTE = "adresse principale de messagerie"


def label(key: str) -> str:
    return ID_LABEL if key == ID else f"`{key}`"


def _renamed(name: identity.Name) -> Dated | str:
    r = name.rename
    return dated("renommé le ", when(r.at)) if r.at else dated("renommé entre le ", when(r.after), " et le ", when(r.before))


def note(name: identity.Name) -> Dated | str:
    if name.kind == FORMER:
        return dated_join(" ; ", [_renamed(name), *([MAIL_NOTE] if name.also else [])])
    return {BASE: "toujours cherché", MAIL: MAIL_NOTE, ALIAS: "alias", RETIRED: RETIRED_NOTE, ID: ID_NOTE}[name.kind]


def shown(case: Case) -> list[dict]:
    """Liste « Chercher aussi sous » ; vide avant la première lecture de la fiche."""
    who = identity.of(case)
    return [] if who.user is None else listed(who)


def listed(who: Identity) -> list[dict]:
    """Les noms du compte, chacun avec ce qu'il est ; avant la première lecture de la fiche, le compte de base seul."""
    return [{"key": n.key, "label": ID_LABEL if n.key == ID else n.key, "note": str(note(n)), "note_dates": date_places(note(n)), "checked": n.checked, "locked": n.kind == BASE}
            for n in who.listed()[:None if who.user is not None else 1]]


def chosen(case: Case, names: Collection[str] | None = None, without: Collection[str] = (), also: Collection[str] = (),
           who: Identity | None = None) -> list[str]:
    """Noms d'un lancement, le compte de base d'abord. names : cases cochées, None pour celles du départ ; also, without : ce que la ligne de commande
    y change ; who : l'identité que l'appelant a déjà. CaseError pour un nom que le compte n'a pas, avant toute connexion."""
    who = who or identity.of(case)
    known = who.listed()
    mine = {n.key for n in known}
    for key in (*(names or ()), *also, *without):
        if key.strip().lower() not in mine:
            raise CaseError(f"« {key} » n'est pas un nom du compte. Noms du compte : {', '.join(n.key for n in known)}. Aucune requête envoyée.")
    if who.base in {key.strip().lower() for key in without}:
        raise CaseError(f"« {who.base} » est le compte de base, toujours cherché. Aucune requête envoyée.")
    wanted = {n.key for n in known if n.checked} if names is None else {key.strip().lower() for key in names}
    wanted = (wanted | {key.strip().lower() for key in also}) - {key.strip().lower() for key in without} | {who.base}
    return [n.key for n in known if n.key in wanted]


def recorded(names: Collection[str], typed: str) -> dict:
    """{"names": …} d'une demande ou d'une recherche ; rien quand l'adresse du dossier est seule : la forme d'avant ne change pas."""
    return {} if list(names) == [typed] else {"names": list(names)}


def of(entry: dict | None, typed: str) -> list[str]:
    """Noms qu'une recherche a couverts."""
    return (entry or {}).get("names") or [typed]


def filters(who: Identity, names: Iterable[str]) -> list[str]:
    """Valeurs du filtre de Microsoft : l'identifiant sous ses deux formes."""
    return [v for key in names for v in ((who.account_id, f"user_{who.account_id.replace('-', '')}") if key == ID else (key,))]


def view(report: dict | None, name: str, typed: str) -> dict:
    """La partie d'un rapport qui dit ce que ce nom a couvert, sous les clés du rapport."""
    report = report or {}
    return report if name == typed else (report.get("covered_names") or {}).get(name) or {}


def home(report: dict, name: str, typed: str) -> dict:
    """La même, à compléter."""
    return report if name == typed else report.setdefault("covered_names", {}).setdefault(name, {})


def split(todo: dict[str, list[Interval]]) -> list[tuple[datetime, datetime, list[str]]]:
    """Recherches à faire : chaque période n'est demandée que sous les noms auxquels elle manque, réunis dans la même recherche."""
    todo = {name: spans for name, spans in todo.items() if spans}
    if len(todo) < 2 or len({tuple(spans) for spans in todo.values()}) == 1:
        spans = next(iter(todo.values()), [])
        return [(a, b, list(todo)) for a, b in spans]
    edges = sorted({t for spans in todo.values() for span in spans for t in span})
    out: list[tuple[datetime, datetime, list[str]]] = []
    for a, b in zip(edges, edges[1:]):
        lacking = [name for name, spans in todo.items() if any(x <= a and b <= y for x, y in spans)]
        if not lacking:
            continue
        joined = out and out[-1][1] == a and out[-1][2] == lacking and any(x < a < y for spans in todo.values() for x, y in spans)
        if joined:
            out[-1] = (out[-1][0], b, lacking)
        else:
            out.append((a, b, lacking))
    return out


def fewer(who: Identity, names: list[str]) -> list[str] | None:
    """Noms d'une recherche dont Microsoft a refusé la forme : sans les alias ni l'identifiant, puis le compte de base seul ; None quand il n'y a
    plus rien à retirer."""
    kinds = {n.key: n.kind for n in who.listed()}
    lighter = [n for n in names if kinds.get(n) not in (ALIAS, RETIRED, ID)]
    for found in (lighter, [n for n in names if n == who.base]):
        if found and found != names:
            return found
    return None


# --- Lectures de la collecte ---------------------------------------------------------------------------------------------------------------------

def of_source(report: dict | None, sid: str, name: str, typed: str) -> list[Interval]:
    """Périodes qu'une source de la collecte a demandées sous ce nom."""
    entry = finished_entry(next((e for e in (report or {}).get("sources") or [] if e["source_id"] == sid), None)) or {}
    if "covered_names" in entry:
        return spans(entry["covered_names"].get(name))
    return parts.covered(report, sid) if name == typed else []


def spans(found: Iterable[dict] | None) -> list[Interval]:
    return parts.union([(parse_utc(c["from_utc"]), parse_utc(c["to_utc"])) for c in found or []])


def added(before: dict | None, sid: str, names: Collection[str], span: tuple[str, str], who: Identity, typed: str,
          part: dict | None = None) -> dict:
    """Clés « names » et « covered_names » de l'entrée d'une source lue sous ces noms. before : rapport d'avant ce lancement ; part : partie
    que ce lancement vient de lire de cette source, quand il en a plusieurs."""
    known = {n: of_source(before, sid, n, typed) for n in {typed, *(n.key for n in who.listed()), *names}}
    for n, found in ((part or {}).get("covered_names") or {}).items():
        known[n] = parts.union([*known.get(n, []), *spans(found)])
    if list(names) == [typed] and not any(v for n, v in known.items() if n != typed):
        return {}
    for n in names:
        known[n] = parts.union([*known[n], (parse_utc(span[0]), parse_utc(span[1]))])
    return {"names": list(names), "covered_names": {n: [{"from_utc": to_iso(a), "to_utc": to_iso(b)} for a, b in v] for n, v in known.items() if v}}


# --- Tri de ce qu'un nom rend ------------------------------------------------------------------------------------------------------------------

class Sorter:
    """Écarte d'une page, avant qu'elle soit écrite, ce qu'un autre compte a fait sous un alias du compte ; seul le nombre en est gardé. Sous le
    compte de base ou une ancienne adresse, rien n'est écarté."""

    def __init__(self, who: Identity):
        self.who, self.discarded, self._seen = who.copy(), 0, set()

    def others(self, u: dict) -> bool:
        """Fait par un autre compte sous une adresse que le compte a, ou a eue."""
        audit = u["audit"] if isinstance(u["audit"], dict) else {}
        return self.who.clean(u["upn"]) not in self.who.primary and self.who.key(audit) is False

    def discard(self, u: dict) -> None:
        if u["id"] not in self._seen:
            self._seen.add(u["id"])
            self.discarded += 1

    def page(self, body: bytes) -> bytes:
        data = json.loads(body.decode("utf-8-sig"))
        key = None if isinstance(data, list) else "value" if "value" in data else "records"
        items = data if key is None else data.get(key) or []
        found = [(i, ual_record(i)) for i in items if isinstance(i, dict)]
        self.who.link((u["upn"], u["ts_utc"], u["audit"]) for _, u in found)
        kept = [i for i, u in found if not self.others(u)]
        if len(kept) == len(items):
            return body
        for i, u in found:
            if self.others(u):
                self.discard(u)
        said = {"m365_investigator": {"sorted": True, "received": len(items), "kept": len(kept), "note": SORTED}}
        return json.dumps({**said, key or "value": kept}, ensure_ascii=False).encode("utf-8")


SORTED = "Page triée par l'outil avant écriture : ce qu'un autre compte a fait sous une adresse du compte n'y est pas. Chaque enregistrement gardé est tel que reçu."


def discarded_text(n: int) -> str:
    return "1 événement d'un autre compte écarté" if n == 1 else f"{n} événements d'un autre compte écartés"
