"""Recherche du tenant : ce qui en est gardé, et la boîte du compte reconnue.

Les résultats portent sur tous les employés du client. Ils sont triés en mémoire, avant toute écriture : rien de ce qui est écarté, ni nom ni
adresse, ne va dans le dossier, le journal ou le détail des appels ; seul le nombre en est gardé.
"""

from __future__ import annotations

import json
import re

from . import audit_changes
from . import sources as sources_mod
from .case import Case
from .normalize import ual_record
from .raw_records import UnreadableRawFile, read_json

SOURCE = "ual_tenant"
MINE, OTHER, UNKNOWN = "mine", "other", "unknown"
NOTE = "Page triée par l'outil avant écriture : ce n'est pas la réponse intégrale de Microsoft. Chaque enregistrement gardé est tel que reçu."
UNREADABLE_LINE = "Exchange Online : ligne illisible, dont le contenu n'est pas écrit."
FORWARDING = ("forwardingsmtpaddress", "forwardingaddress")
_ANGLE = re.compile(r"<([^<>\s]+@[^<>\s]+)>")


def operations() -> list[str]:
    return [op["name"] for op in sources_mod.source(SOURCE)["operations"]]


def device_operations() -> set[str]:
    """Celles qui enregistrent ou retirent un appareil ; une recherche faite avant elles ne dit rien des appareils."""
    return {name for name in operations() if _name(name).endswith("device")}


def _name(operation) -> str:
    return str(operation or "").strip().rstrip(".").casefold()


def about(operation) -> str | None:
    """Ce que vise l'opération (tenant, mailbox, rule, account) ; None : la recherche ne la demande pas."""
    return {_name(op["name"]): op["about"] for op in sources_mod.source(SOURCE)["operations"]}.get(_name(operation))


def moves_mail(audit: dict) -> bool:
    """Un transfert est posé ou retiré ; « DeliverToMailboxAndForward » seul n'est ni l'un ni l'autre."""
    return any(k in audit_changes.parameters(audit) for k in FORWARDING)


def mailbox_name(case: Case) -> str | None:
    """Nom de la boîte dans Exchange, lu avec les réglages d'audit ; None s'il n'a jamais pu l'être."""
    pages = sorted((f["path"] for f in case.read_manifest()["files"] if f["path"].startswith("raw/mailbox_audit/")), reverse=True)
    for rel in pages:
        try:
            data = read_json(case, rel)
        except UnreadableRawFile:
            continue
        for rec in (data.get("records") if isinstance(data, dict) else None) or []:
            if isinstance(rec, dict) and str(rec.get("Name") or "").strip():
                return str(rec["Name"]).strip()
    return None


class Account:
    """Ce qui désigne le compte enquêté. Son nom affiché n'en est pas : deux personnes peuvent porter le même."""

    def __init__(self, upn: str, user: dict | None = None, mailbox: str | None = None):
        user = user or {}
        self.addresses = self.addresses_of(user) | ({str(upn).strip().casefold()} if upn else set())
        self.names = {str(n).strip().casefold() for n in (user.get("id"), user.get("mailNickname"), mailbox) if n}

    @staticmethod
    def addresses_of(user: dict) -> set[str]:
        """Adresses que donne une fiche."""
        proxies = [str(p).partition(":")[2] for p in user.get("proxyAddresses") or [] if str(p).casefold().startswith("smtp:")]
        return {str(a).strip().casefold() for a in (user.get("userPrincipalName"), user.get("mail"), *proxies) if a}

    def is_me(self, actor: str | None) -> bool:
        return self._match(str(actor or "").strip()) == MINE

    def did(self, audit: dict, actor: str | None) -> bool:
        """Le compte a fait cet événement ; identity.Identity regarde aussi l'identifiant de son auteur."""
        return self.is_me(actor)

    def _match(self, text: str) -> str:
        """Une adresse se compare entière ; un chemin par son dernier segment, qui est parfois une adresse."""
        if m := _ANGLE.search(text):
            text = m[1]
        text = text.strip().casefold().removeprefix("smtp:")
        head, _, last = text.rpartition("/")
        last = last.strip()
        if "@" in last:
            return MINE if last in self.addresses or head and last in self.names else OTHER
        return MINE if last and {text, last} & self.names else UNKNOWN

    def whose(self, operation: str | None, audit: dict) -> str:
        """MINE, OTHER ou UNKNOWN : à qui est ce que vise la commande, d'après chaque champ où Microsoft nomme sa cible."""
        kind = about(operation)
        return self._whose(audit, rule=kind == "rule", account=kind == "account")

    def _whose(self, audit: dict, rule: bool, account: bool = False) -> str:
        params = audit_changes.parameters(audit)
        named = [audit.get("ObjectId"), audit.get("ModifiedObjectResolvedName"), params.get("mailbox", (None, None))[1]]
        identity = params.get("identity", (None, None))[1]
        if not rule or "\\" in str(identity or ""):  # seule, l'identité d'une règle est son nom, que l'employé choisit
            named.append(identity)
        named += [t.get("ID") for t in audit.get("Target") or [] if isinstance(t, dict)] if account else []
        found = {self._match(str(n).split("\\")[0]) for n in named if n not in (None, "")}
        return MINE if MINE in found else OTHER if OTHER in found else UNKNOWN


    def same_mailbox(self, creation: dict, deletion: dict) -> bool:
        """Une règle a été créée dans la boîte où elle a été supprimée, celle du compte.
        Une boîte que l'outil ne reconnaît pas doit être désignée par le même texte ; sans boîte nommée, c'est celle de qui la crée."""
        def box(audit: dict) -> str:
            head, found, _ = str(audit.get("ObjectId") or "").partition("\\")
            return head.strip().casefold() if found else ""

        owner = creation.get("MailboxOwnerUPN")  # règle créée dans Outlook, parfois par un délégué
        found = self._match(str(owner)) if owner else self._whose(creation, rule=True)
        if found != UNKNOWN:
            return found == MINE
        named = box(creation) or audit_changes.parameters(creation).get("mailbox", (None, None))[1]
        return bool(box(creation)) and box(creation) == box(deletion) if named else self.did(creation, creation.get("UserId"))


class Sorter:
    """Trie les pages d'une recherche. discarded : commandes écartées ; unidentified : parmi elles, transferts et règles supprimées dont la
    boîte n'est pas identifiée. Une commande rendue deux fois compte une fois."""

    def __init__(self, account: Account):
        self.account = account
        self.discarded = self.unidentified = 0
        self._seen: set[str] = set()

    def _wanted(self, record: dict) -> tuple[bool, bool]:
        """(gardée, écartée faute d'identifier sa boîte)."""
        u = ual_record(record)
        audit = u["audit"] if isinstance(u["audit"], dict) else {}
        kind, changes = about(u["operation"]), audit_changes.read(u["operation"], audit)
        if kind is None:
            return False, False
        if kind == "tenant":
            return bool(changes), False
        whose = self.account.whose(u["operation"], audit)
        if whose == MINE:
            return kind != "mailbox" or bool(changes) or moves_mail(audit), False
        if kind == "mailbox" and audit_changes.reduces(changes) and (whose == UNKNOWN or self.account.did(audit, u["upn"])):
            return True, False
        return False, whose == UNKNOWN and (kind == "rule" or kind == "mailbox" and moves_mail(audit))

    def page(self, body: bytes) -> bytes:
        """La page telle qu'elle s'écrit : seulement ce qui est gardé, et ce que l'outil en a retiré. Une page dont tout est écarté s'écrit
        vide : celles d'une recherche se suivent."""
        data = json.loads(body.decode("utf-8-sig"))
        key = "value" if isinstance(data, list) or "value" in data else "records"
        items = data if isinstance(data, list) else data.get(key) or []
        kept = []
        for item in items:
            wanted, unidentified = self._wanted(item) if isinstance(item, dict) else (False, False)
            if wanted:
                kept.append(item)
                continue
            ident = ual_record(item)["id"] if isinstance(item, dict) else None
            if ident is None or ident not in self._seen:
                self.discarded += 1
                self.unidentified += unidentified
            self._seen.add(ident or "")
        return json.dumps({"m365_investigator": {"sorted": True, "received": len(items), "kept": len(kept), "note": NOTE}, key: kept},
                          ensure_ascii=False).encode("utf-8")


def discarded_text(discarded: int, unidentified: int) -> str:
    """Ce que le rapport d'extraction et le journal disent de ce qui a été écarté : son nombre, et rien d'autre."""
    if not discarded:
        return "Aucune commande écartée."
    many, lost = discarded > 1, unidentified > 1
    more = "" if not unidentified else (f", dont {unidentified} {'transferts ou règles supprimées' if lost else 'transfert ou règle supprimée'} sur une boîte "
                                        "que l'outil n'a pas pu identifier")
    return (f"{discarded} {'commandes écartées, faites' if many else 'commande écartée, faite'} sur d'autres personnes ou sans rapport avec l'enquête{more}.")


def safe_message(text: str) -> str:
    """Message d'Exchange pendant cette recherche : une ligne que le pont n'a pas su décoder peut être un morceau d'enregistrement."""
    return UNREADABLE_LINE if text.lstrip()[:1] in ("{", "[", '"', "}") or "AuditData" in text else text
