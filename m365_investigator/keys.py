"""Clés d'API des services de géolocalisation en ligne et de Have I Been Pwned.

Stockées dans api_keys.bin, à côté du cache de jetons (auth.cache_dir()),
chiffrées par DPAPI : seul le même compte Windows sur le même poste peut les
relire. Saisies une fois par « keys set », relues à chaque lancement. Une clé
n'est jamais affichée, ni écrite ailleurs. « auth logout » n'y touche pas.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from . import auth
from . import sources as sources_mod


class ApiKeyError(Exception):
    pass


def keys_file() -> Path:
    return auth.cache_dir() / "api_keys.bin"


def services() -> list[str]:
    """Services de géolocalisation, puis de recherche de fuites (hibp)."""
    data = sources_mod.load_sources()
    return [*data["geo_services"], *data.get("leak_services", {})]


def _check(service: str) -> None:
    if service not in services():
        raise ApiKeyError(f"service inconnu : {service!r} (attendu : {', '.join(services())})")


def load_keys(path: Path | None = None) -> dict[str, str]:
    path = path or keys_file()
    if not path.exists():
        return {}
    return json.loads(auth.dpapi_unprotect(path.read_bytes()).decode("utf-8"))


def _save(keys: dict[str, str], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(auth.dpapi_protect(json.dumps(keys).encode("utf-8")))
    os.replace(tmp, path)


def set_key(service: str, value: str, path: Path | None = None) -> None:
    _check(service)
    value = value.strip()
    if not value:
        raise ApiKeyError("clé vide : rien n'a été enregistré")
    path = path or keys_file()
    keys = load_keys(path)
    keys[service] = value
    _save(keys, path)


def delete_key(service: str, path: Path | None = None) -> bool:
    """Retourne True si une clé existait."""
    _check(service)
    path = path or keys_file()
    keys = load_keys(path)
    if service not in keys:
        return False
    del keys[service]
    _save(keys, path)
    return True


def list_services(path: Path | None = None) -> list[str]:
    """Services qui ont une clé, jamais la clé elle-même."""
    return sorted(load_keys(path))
