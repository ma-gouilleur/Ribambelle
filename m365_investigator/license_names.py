"""Noms lisibles des licences et des plans.

licenses.json est tiré de la table publique de Microsoft, dont il porte la source, la date et l'empreinte. L'identifiant est la clé :
des codes y contiennent des espaces insécables. L'outil ne la télécharge jamais.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

FILE = Path(__file__).with_name("licenses.json")


@lru_cache(maxsize=1)
def table() -> dict:
    return json.loads(FILE.read_text(encoding="utf-8"))


def gid(value) -> str:
    """Identifiant tel qu'il se compare."""
    return str(value or "").strip().lower()


def _named(kind: str, found_id, tenant_code: str | None) -> str:
    if entry := table()[kind].get(gid(found_id)):
        code, name = entry
        return f"{name} ({code})" if name != code else name
    return tenant_code or f"nom non disponible ({found_id})"


def license_name(sku_id, tenant_code: str | None = None) -> str:
    """« Microsoft 365 E3 (SPE_E3) » ; hors de la table, le code que donne le tenant, sinon l'identifiant."""
    return _named("skus", sku_id, tenant_code)


def plan_name(plan_id, tenant_code: str | None = None) -> str:
    return _named("plans", plan_id, tenant_code)
