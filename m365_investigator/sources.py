"""endpoints, licences, rôles et rétentions."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

SOURCES_FILE = Path(__file__).with_name("sources.yaml")
MVP_SOURCES = ("licenses", "signins", "ual", "entra_audit")


@lru_cache(maxsize=1)
def load_sources() -> dict:
    with open(SOURCES_FILE, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def login_succeeded(operation: str | None) -> bool | None:
    """Issue d'une connexion de l'audit unifié d'après son opération ; None pour toute autre opération."""
    return operation == "UserLoggedIn" if operation in source("signins")["fallback"]["operations"] else None


def source(source_id: str) -> dict:
    return load_sources()["sources"][source_id]


def graph_scopes() -> list[str]:
    return [s["scope"] for s in load_sources()["auth"]["graph_scopes"]]


# Compte Entra : lu juste après les licences,
# avant l'audit Entra qui a besoin de son identifiant.
USER_SOURCE = "account_user"
ACCOUNT_SOURCES = ("account_mfa", "account_devices", "account_oauth", "account_apps", "account_roles", "tenant_domains")
# mailbox_recipient (Get-User) d'abord : son type de destinataire décide du statut des
# autres quand une commande échoue.
RECIPIENT_SOURCE = "mailbox_recipient"
MAILBOX_SOURCES = (RECIPIENT_SOURCE, "mailbox_rules", "mailbox_forwarding", "mailbox_permissions", "mailbox_audit")


def persistence_operations() -> list[str]:
    return [op["name"] for op in source("ual_persistence")["persistence_operations"]]


def security_operations() -> list[str]:
    return [op["name"] for op in source("ual_persistence")["security_operations"]]


def persistence_search() -> list[str]:
    """Opérations de la recherche de persistance : une seule liste, pour la demande et pour ce que la confirmation annonce."""
    return persistence_operations() + admin_operations() + security_operations()


def admin_operations() -> list[str]:
    return [op["name"] for op in source("ual_persistence")["admin_operations"]]


def max_known_retention_days() -> int:
    """Calculée à partir de sources.yaml, jamais codée en dur."""
    best = 0
    for spec in load_sources()["sources"].values():
        retention = spec.get("retention_days")
        if isinstance(retention, dict):
            best = max([best, *(v for v in retention.values() if isinstance(v, int))])
    return best


def max_period_days() -> int:
    """N de la période maximale : plus longue rétention des sign-ins dans sources.yaml.

    Ne dépend pas des licences du tenant : la fenêtre de repérage des sessions
    est la même d'un tenant à l'autre.
    """
    retention = source("signins")["retention_days"]
    return max(v for v in retention.values() if isinstance(v, int))
