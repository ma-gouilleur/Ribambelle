"""Enregistrement brut désigné par un raw_ref (« raw/…/page-0001.json#3 »), et lecture des pages de raw/.

Une page inscrite au manifeste peut ne plus se lire : fichier absent, bloqué, JSON invalide
. page_records le dit par UnreadableRawFile,
qui porte le chemin et le motif.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from .case import Case, patiently
from .normalize import iter_page_records


class UnreadableRawFile(Exception):
    """Page de raw/ qui ne se lit pas ; rel est son chemin dans le dossier, reason le motif en français."""

    def __init__(self, rel: str, reason: str):
        super().__init__(f"{rel} : {reason}")
        self.rel, self.reason = rel, reason


def unreadable_reason(exc: BaseException) -> str:
    if isinstance(exc, FileNotFoundError):
        return "fichier absent"
    if isinstance(exc, PermissionError):
        return "fichier bloqué"
    if isinstance(exc, ValueError):  # JSON invalide, ou octets qui ne sont pas de l'UTF-8
        return "JSON invalide"
    return "lecture impossible"


def page_records(case: Case, rel: str) -> list[tuple[int, dict]]:
    """Enregistrements d'une page, avec leur index ; UnreadableRawFile si elle ne se lit pas."""
    _touch(rel)
    try:
        return list(iter_page_records(patiently((case.root / rel).read_bytes)))
    except (OSError, ValueError) as exc:
        raise UnreadableRawFile(rel, unreadable_reason(exc)) from exc


def read_json(case: Case, rel: str):
    """Page décodée telle quelle ; UnreadableRawFile si elle ne se lit pas."""
    _touch(rel)
    try:
        return json.loads(patiently((case.root / rel).read_bytes).decode("utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise UnreadableRawFile(rel, unreadable_reason(exc)) from exc


# Fichiers illisibles relevés pendant le calcul d'une page : la page s'ouvre avec ce qui se lit,
# et sa réponse les nomme pour le bandeau. Hors relevé, une lecture tolérante les ignore sans bruit.
class Noted(list):
    """[{"file", "reason"}] des pages illisibles ; read : toutes les pages que le calcul a demandées."""

    def __init__(self):
        super().__init__()
        self.read: set[str] = set()


_FOUND: ContextVar[Noted | None] = ContextVar("unreadable_found", default=None)


def _touch(rel: str) -> None:
    if (found := _FOUND.get()) is not None:
        found.read.add(rel)


@contextmanager
def noting_unreadable() -> Iterator[Noted]:
    """Pages illisibles lues tolérablement dans le bloc, sans doublon."""
    found = Noted()
    token = _FOUND.set(found)
    try:
        yield found
    finally:
        _FOUND.reset(token)


def note_unreadable(exc: UnreadableRawFile) -> None:
    found = _FOUND.get()
    if found is not None and not any(f["file"] == exc.rel for f in found):
        found.append({"file": exc.rel, "reason": exc.reason})


def replay(noted: Noted) -> None:
    """Dit à la page en cours ce qu'une lecture gardée en mémoire avait rencontré."""
    if (found := _FOUND.get()) is not None:
        found.read |= noted.read
        found.extend(f for f in noted if not any(g["file"] == f["file"] for g in found))


def tolerant_json(case: Case, rel: str):
    """Page décodée, ou None si elle ne se lit pas (relevée par noting_unreadable)."""
    try:
        return read_json(case, rel)
    except UnreadableRawFile as exc:
        note_unreadable(exc)
        return None


def tolerant_records(case: Case, rel: str) -> list[tuple[int, dict]]:
    """Enregistrements d'une page, ou aucun si elle ne se lit pas (relevée par noting_unreadable)."""
    try:
        return page_records(case, rel)
    except UnreadableRawFile as exc:
        note_unreadable(exc)
        return []


def unreadable_banner(found: list[dict]) -> list[str]:
    """Texte du bandeau, une ligne par fichier (page et CLI)."""
    return [f"Fichier illisible : {f['file']} ({f['reason']}). Les éléments qu'il contient manquent ici."
            for f in found]


class RawRecords:
    """Lecture par référence ; une page n'est lue et décodée qu'une fois."""

    def __init__(self, case: Case):
        self._case = case
        self._known = {f["path"] for f in case.read_manifest()["files"]}
        self._pages: dict[str, dict[int, dict]] = {}
        self._lost: dict[str, str] = {}  # page illisible → motif

    def knows(self, ref: str | None) -> bool:
        """Référence bien formée, sur une page du manifeste."""
        rel, _, index = (ref or "").partition("#")
        return rel in self._known and index.isdigit()

    def get(self, ref: str | None) -> dict | None:
        """L'enregistrement, ou None : référence inconnue ou hors de la page."""
        if not self.knows(ref):
            return None
        rel, _, index = ref.partition("#")
        if rel not in self._pages:
            self._pages[rel] = self._read(rel)
        return self._pages[rel].get(int(index))

    def lost(self, ref: str | None) -> str | None:
        """Motif quand la page de ref est au manifeste mais ne se lit pas, sinon None."""
        if not self.knows(ref):
            return None
        rel = ref.partition("#")[0]
        if rel not in self._pages:
            self._pages[rel] = self._read(rel)
        return self._lost.get(rel)

    def _read(self, rel: str) -> dict[int, dict]:
        try:
            data = read_json(self._case, rel)
        except UnreadableRawFile as exc:  # relevée, et la page n'a aucun enregistrement
            note_unreadable(exc)
            self._lost[rel] = exc.reason
            return {}
        # Page faite d'un seul objet (compte Entra lu par /users/{upn}) : l'index 0 désigne l'objet entier.
        if isinstance(data, dict) and "value" not in data and "records" not in data:
            return {0: data}
        items = data.get("value", data.get("records", [])) if isinstance(data, dict) else data
        return {i: item for i, item in enumerate(items or []) if isinstance(item, dict)}


def dump(record: dict) -> str:
    """JSON d'une ligne, accents lisibles ; échappé seulement si un caractère ne s'écrit pas en UTF-8."""
    text = json.dumps(record, ensure_ascii=False)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(record)
    return text
