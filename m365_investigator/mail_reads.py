"""Ce qu'un `MailItemsAccessed` dit des mails lus : les messages que Microsoft nomme, ou les dossiers synchronisés, dont
aucun message n'est nommé et dont la lecture n'est pas prouvée."""

from __future__ import annotations

from .activity_parsers import _exact, _prop, _text, sync_folders

READ, MESSAGE_BIND = "MailItemsAccessed", "MessageBind"


def is_sync(audit: dict) -> bool:
    return _text(_prop(audit, "MailAccessType")).strip().lower() == "sync"


def folders(audit: dict) -> set[str]:
    """Dossiers d'une synchronisation."""
    return {p for v in sync_folders(audit) if (p := _exact(v).strip())}


def named(audit: dict) -> set[str]:
    """Messages nommés par une lecture message par message : leur Message-ID, sinon leur identifiant dans la boîte."""
    items = [i for f in audit.get("Folders") or [] if isinstance(f, dict) for i in f.get("FolderItems") or [] if isinstance(i, dict)]
    item = audit.get("Item")
    if isinstance(item, dict):  # MessageBind
        items.append(item)
    return {str(key) for i in items if (key := i.get("InternetMessageId") or i.get("Id"))}


def total(audits: list[tuple[str, dict]]) -> tuple[int, int]:
    """(mails lus, dossiers synchronisés) de ces événements, [(identifiant, enregistrement)]. Un mail nommé deux fois compte une fois ; une lecture qui ne
    nomme rien compte pour un mail."""
    mails, synced = set(), set()
    for key, audit in audits:
        if is_sync(audit):
            synced |= folders(audit) or {f"? {key}"}
        else:
            mails |= named(audit) or {f"? {key}"}
    return len(mails), len(synced)
