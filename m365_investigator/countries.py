"""Pays en nom et code : « France (FR) ».

Les données gardent les codes (base, CSV, JSON brut) ; les noms s'ajoutent à la
lecture, donc un dossier existant en profite sans reconstruction. La table est un
extrait du CLDR d'Unicode, servi aussi au navigateur :"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from .db import TIE_SHOWN_SEP

TABLE = Path(__file__).parent / "web" / "static" / "commun" / "countries-fr.json"
# Colonnes des tableaux qui portent un pays, une égalité ou le résumé des pays d'une session.
COLUMNS = frozenset({"country_code", "countries"})

_COUNTED = re.compile(r"(.+) \((\d+)\)")


@lru_cache(maxsize=1)
def names() -> dict[str, str]:
    return json.loads(TABLE.read_text(encoding="utf-8"))["names"]


def _one(codes: str) -> str:
    """« FR » → « France (FR) » ; « DE ou NL » → « Allemagne ou Pays-Bas (DE ou NL) » ; inconnu : tel quel."""
    parts = codes.split(TIE_SHOWN_SEP)
    if not any(p in names() for p in parts):
        return codes
    return f"{TIE_SHOWN_SEP.join(names().get(p, p) for p in parts)} ({codes})"


UNKNOWN = "pays inconnu"


def display(text: str | None, total: int | None = None) -> str | None:
    """Texte affiché d'une valeur de pays : code, égalité, liste, ou résumé d'une session.

    Résumé d'une session (« FR (3) ») avec total, son nombre de connexions : les connexions sans pays comptent comme un pays de plus, « pays inconnu », écrit en dernier ;
    un seul pays s'écrit sans nombre (« France (FR) »), plusieurs avec le leur (« France (FR) ×3, pays
    inconnu ×2 »). Sans total, chaque pays garde son nombre.
    """
    if not text:
        return text
    parts = text.split(", ")
    counted = [_COUNTED.fullmatch(part) for part in parts]
    if not all(counted):
        return ", ".join(f"{_one(m[1])} ×{m[2]}" if m else _one(part) for part, m in zip(parts, counted))
    entries = [(_one(m[1]), int(m[2])) for m in counted]
    unknown = (total or 0) - sum(n for _, n in entries)
    if total is not None and unknown > 0:
        entries.append((UNKNOWN, unknown))
    if total is not None and len(entries) == 1:
        return entries[0][0]
    return ", ".join(f"{name} ×{n}" for name, n in entries)
