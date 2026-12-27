"""Configuration lue dans config.toml (tomllib, bibliothèque standard)."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = REPO_ROOT / "config.toml"
GRAPH_CLI_CLIENT_ID = "14d82eec-204b-4c2f-b7e8-296a70dab67e"


def _references_dir() -> Path:
    from . import auth  # auth importe ce module

    return auth.cache_dir() / "references"


@dataclass
class Config:
    client_id: str
    cases_root: Path
    mourineez_url: str
    ipinfo_parquet: Path | None  # lus une fois, au premier lancement (references.prepare)
    blacklists_dir: Path | None
    csv_delimiter: str = ";"
    # Fenêtre active d'une session : [première connexion − avant, dernière + après].
    activity_margin_before_minutes: int = 10
    activity_margin_after_minutes: int = 180
    # Point d'entrée : mails lus dans [ancre − entry_window_hours, ancre].
    entry_window_hours: int = 24
    # Copies du poste des fichiers de référence.
    references_dir: Path = field(default_factory=_references_dir)


def load_config(path: str | Path | None = None) -> Config:
    """Charge la configuration.

    Ordre : argument explicite, variable M365INV_CONFIG, puis config.toml du dépôt."""
    path = Path(path or os.environ.get("M365INV_CONFIG") or DEFAULT_CONFIG)
    data: dict = {}
    if path.exists():
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    base = path.resolve().parent

    def as_path(key: str, default: str | None) -> Path | None:
        value = data.get(key, default)
        if value is None:
            return None
        p = Path(value)
        return p if p.is_absolute() else (base / p).resolve()

    return Config(
        client_id=data.get("client_id") or GRAPH_CLI_CLIENT_ID,
        cases_root=as_path("cases_root", "../cases"),
        mourineez_url=data.get("mourineez_url", "http://127.0.0.1:8000").rstrip("/"),
        ipinfo_parquet=as_path("ipinfo_parquet", None),
        blacklists_dir=as_path("blacklists_dir", None),
        csv_delimiter=data.get("csv_delimiter", ";"),
        activity_margin_before_minutes=int(data.get("activity_margin_before_minutes", 10)),
        activity_margin_after_minutes=int(data.get("activity_margin_after_minutes", 180)),
        entry_window_hours=int(data.get("entry_window_hours", 24)),
    )
