"""Détail des opérations UAL : une ligne « libellé : valeur » par champ.

Le même détail sert à la vue Activité, à la vue Compte et à la timeline, à
l'écran comme dans les exports. Chaque parseur lit l'AuditData d'une opération
de l'inventaire ; la correspondance libellé ↔ champ Microsoft n'est écrite
qu'ici. Les sources de chaque opération et de chaque champ sont dans
sources.yaml (clé ual_parsers).

Règles communes : libellés en français, aucune valeur coupée ni liste limitée,
un champ absent ou vide n'est pas affiché (jamais deviné), « Résultat » seulement
si l'opération n'a pas réussi, jamais de JSON. Les sous-éléments (messages,
éléments supprimés, paramètres) sont indentés sous leur libellé. Une opération
hors inventaire montre les champs communs et la mention « non parsée » ;
l'enregistrement complet reste lisible par son raw_ref.
"""

from __future__ import annotations

import base64
import json
import re

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from functools import partial

from . import sources as sources_mod
from .anonymize import EMAIL_RE, PERSON, field_pieces, rule_field
from .details import Detail, Fields, Part, Value, dated, dated_join, extend, fields, when

INDENT = "  "
NOT_PARSED = "opération non parsée : voir l'enregistrement brut"
# Paramètres communs des cmdlets, sans rapport avec ce qu'elles font.
COMMON_PARAMETERS = {"Force", "Confirm", "ErrorAction", "WarningAction", "Verbose", "WhatIf"}
# ResultStatus d'une opération réussie (« True » pour l'administration Exchange, schéma commun).
SUCCESS = {"succeeded", "success", "true"}
# Enum LogonType du schéma Exchange Mailbox, en clair ; 0 (Owner) n'est jamais affiché.
LOGON_TYPES = {0: "propriétaire", 1: "administrateur", 2: "délégué", 3: "service de transport Microsoft",
               4: "compte de service Microsoft", 5: "réservé à Microsoft", 6: "administrateur délégué"}
LOGON_NAMES = {"Owner": 0, "Admin": 1, "Delegated": 2, "Transport": 3, "SystemService": 4, "BestAccess": 5,
               "DelegatedAdmin": 6}

# Règles de boîte de réception (paramètres de New-InboxRule).
RULE_CONDITIONS = (("De", "From"), ("Objet contient", "SubjectContainsWords"), ("Corps contient", "BodyContainsWords"),
                   ("Objet ou corps", "SubjectOrBodyContainsWords"))
RULE_ACTIONS = (("Déplacer vers", "MoveToFolder"), ("Supprimer", "DeleteMessage"), ("Transférer à", "ForwardTo"),
                ("Rediriger vers", "RedirectTo"), ("En pièce jointe à", "ForwardAsAttachmentTo"),
                ("Marquer lu", "MarkAsRead"), ("Arrêter", "StopProcessingRules"))
RULE_BOOLEANS = {"DeleteMessage", "MarkAsRead", "StopProcessingRules"}


# --- Valeurs ---------------------------------------------------------------------

def _text(value) -> str:
    """Valeur en texte d'une ligne, sans JSON : une liste est jointe, un objet donné en « clé : valeur »."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "oui" if value else "non"
    if isinstance(value, list):
        return ", ".join(t for t in (_text(v) for v in value) if t)
    if isinstance(value, dict):
        return "; ".join(f"{k} : {t}" for k, v in value.items() if (t := _text(v)))
    # Seuls les retours à la ligne deviennent une espace (une ligne du détail par champ) ;
    # toute autre espace ou tabulation reste telle qu'enregistrée (décision du 2026-11-04).
    return re.sub(r"\r\n|\r|\n", " ", str(value))


def _exact(value) -> str:
    """Valeur de Microsoft en texte, pour le CSV outil : booléens en
    minuscules, codes non traduits, retours à la ligne d'origine."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return ", ".join(t for t in (_exact(v) for v in value) if t)
    if isinstance(value, dict):
        return "; ".join(f"{k} : {t}" for k, v in value.items() if (t := _exact(v)))
    return str(value)


def _shown(value) -> Value:
    """Texte affiché (_text) qui garde la valeur de Microsoft (_exact)."""
    return value if isinstance(value, Value) else Value(_text(value), _exact(value))


def _yesno(value) -> Value:
    if isinstance(value, bool) or (isinstance(value, str) and value.strip().lower() in ("true", "false")):
        yes = value is True or (isinstance(value, str) and value.strip().lower() == "true")
        return Value("oui" if yes else "non", "true" if yes else "false")
    return _shown(value)


def _true(value) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def _get(obj, path: str):
    """Valeur d'un chemin pointé (« Item.ParentFolder.Path »), ou None."""
    for part in path.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(part)
    return obj


# Chemin d'un dossier de Sync selon NVISO (2025) et LevelBlue (2022) : une absence, pas un dossier.
NOT_AVAILABLE = "not available"


def folder_path(value):
    """Chemin de dossier tel qu'enregistré ; « Not Available » (sans les espaces autour ni la casse) vaut None."""
    if isinstance(value, str) and value.strip().lower() == NOT_AVAILABLE:
        return None
    return value


def item_parent_folder(audit: dict):
    """Dossier d'Item.ParentFolder : son Path s'il est renseigné, sinon son Name ; None sinon."""
    folder = _get(audit, "Item.ParentFolder")
    if not isinstance(folder, dict):
        return None
    return next((v for v in (folder_path(folder.get("Path")), folder.get("Name")) if _text(v).strip()), None)


def _folder_value(value):
    """Chemin d'un dossier donné en objet {Path} ou en texte, passé par folder_path."""
    return folder_path(value.get("Path") if isinstance(value, dict) else value)


def sync_folders(audit: dict) -> list:
    """Dossiers d'un Sync, aux trois endroits lus : Folders[].Path, ParentFolder à la racine (objet {Path}
    ou texte), Item.ParentFolder ; noms des champs de sources.yaml (entry_ual). Valeurs brutes, dans
    cet ordre : chaque appelant garde sa normalisation (vue Activité, point d'entrée)."""
    spec = sources_mod.source("entry_ual")
    values = [_folder_value(f) for f in audit.get(spec["folders_field"]) or []]
    values.append(_folder_value(audit.get(spec["parent_folder_field"])))
    values.append(item_parent_folder(audit))
    return values


def _named(items, name: str, key: str = "Value"):
    """Valeur d'une liste [{"Name": …, "Value": …}] (OperationProperties, ExtendedProperties…), ou None."""
    for item in items or []:
        if isinstance(item, dict) and item.get("Name") == name:
            return item.get(key)
    return None


def _prop(a: dict, name: str):
    """OperationProperties d'abord, puis le champ de même nom à la racine d'AuditData."""
    value = _named(a.get("OperationProperties"), name)
    return value if value not in (None, "") else a.get(name)


def _params(a: dict) -> dict:
    """Paramètres d'une cmdlet (Parameters), dans leur ordre, sans les paramètres communs."""
    return {p["Name"]: p.get("Value") for p in a.get("Parameters") or []
            if isinstance(p, dict) and p.get("Name") and p["Name"] not in COMMON_PARAMETERS}


class _Lines(list):
    """Lignes affichées, et leurs parts (details.Part) : mêmes valeurs, un champ par colonne d'export."""

    def __init__(self):
        super().__init__()
        self.parts: list[Part] = []

    def add(self, label: str, value, column: str | None = None, sub: Fields = ()) -> None:
        """« libellé : valeur ». column : nom de la part quand le libellé affiché porte un nombre ;
        sub : champs de la valeur quand la ligne en réunit plusieurs."""
        text = _shown(value)
        if text.strip():  # une valeur faite d'espaces ne fait pas de ligne
            # Une phrase de l'outil garde la place de ses dates (_message) : son texte n'a pas de retour à la ligne.
            self.append(dated(f"{label} : ", value if getattr(value, "dates", ()) else text))
            self.parts.append(Part(column or label, fields=sub) if sub else Part(column or label, text))

    def note(self, text: str) -> None:
        """Ligne sans libellé."""
        self.append(text)
        self.parts.append(Part(None, text))

    def group(self, label: str, pairs: Fields, separator: str = " : ") -> None:
        """Libellé seul, puis ses champs indentés ; rien si aucun champ."""
        if pairs:
            self.append(label)
            self.extend(INDENT + (t if k is None else f"{k}{separator}{t}") for k, t in pairs)
            self.parts.append(Part(label, fields=tuple(pairs)))

    def elements(self, label: str, head: str | None, rows: list[tuple[str, Fields]], indent: str = INDENT) -> None:
        """Liste : une ligne par élément (texte, champs), sous head s'il y en a un ; rien sans élément."""
        if rows:
            if head is not None:
                self.append(head)
            self.extend(dated(indent, text) for text, _ in rows)
            self.parts.append(Part(label, items=tuple(f for _, f in rows)))


def _sub(pairs) -> Fields:
    return tuple((label, t) for label, value in pairs if (t := _shown(value)))


def rule_value(name: str, value):
    """Valeur d'un paramètre, qui garde son type quand il nomme un destinataire, un groupe ou des mots d'adresse :
    les copies pour LLM le masquent d'après lui."""
    kind = rule_field(name)
    if kind is None or value in (None, "", []):
        return value
    shown = _shown(value)
    return Value(shown, shown.exact, kind, field_pieces(kind, [_text(v) for v in value] if isinstance(value, list) else shown))


def target_value(text) -> Value | None:
    """Ce que vise une commande Exchange, souvent un chemin interne (« …/client.onmicrosoft.com/Marie Dupont\\123 ») : une copie pour LLM masque
    le nom du dernier segment, même d'un seul mot."""
    if text in (None, ""):
        return None
    text = _text(text)
    path, _, rule = text.partition("\\")
    head, slash, name = path.rpartition("/")
    return Value(text, kind=PERSON, words=("", head + slash, name, f"\\{rule}") if rule else ("", head + slash, name), inline=True)


def _parameter(name: str, value) -> Value:
    """Valeur d'un paramètre recopié sous son nom : « oui » ou « non » pour un booléen, même écrit en texte
   , sauf dans un champ de règle."""
    value = rule_value(name, value)
    return value if isinstance(value, Value) else _yesno(value)


def _first(*values):
    return next((v for v in values if v not in (None, "", [])), None)


# --- Lignes communes ----------------------------------------------------------------

def _result(a: dict, lines: _Lines, detail=None) -> None:
    status = a.get("ResultStatus")
    if status in (None, "") or str(status).strip().lower() in SUCCESS:
        return
    lines.add("Résultat", " — ".join(t for t in (_text(status), _text(detail)) if t))


def _logon_type(value) -> Value | None:
    """Type de connexion en clair ; la valeur de Microsoft (2, « Delegated ») reste pour le CSV."""
    if value in (None, ""):
        return None
    code = LOGON_NAMES.get(value, value) if isinstance(value, str) else value
    try:
        n = int(code)
    except (TypeError, ValueError):
        return _shown(value)
    return None if n == 0 else Value(LOGON_TYPES.get(n, str(n)), _exact(value))


def _mailbox(a: dict, lines: _Lines) -> None:
    """Opération de boîte : boîte d'un autre, connexion autre que le propriétaire, accès externe."""
    owner = a.get("MailboxOwnerUPN")
    if owner and str(owner).lower() != str(a.get("UserId") or "").lower():
        lines.add("Boîte", owner)
    lines.add("Connexion", _logon_type(a.get("LogonType")))
    if _true(a.get("ExternalAccess")):
        lines.add("Accès externe", _yesno(a.get("ExternalAccess")))


def _message_fields(item: dict, folder=None, created=None) -> Fields:
    return fields(("Objet", _shown(item.get("Subject"))), ("Message-ID", _shown(item.get("InternetMessageId"))),
                  ("Dossier", _shown(folder)), ("Créé le", _shown(created)))


def _message(item: dict, folder=None, created=None) -> str:
    """« Objet » <Message-ID>, son dossier et sa date de création, tels qu'enregistrés."""
    subject, mid = item.get("Subject"), item.get("InternetMessageId")
    head = " ".join(t for t in (f"« {_text(subject)} »" if _text(subject) else "", _text(mid)) if t)
    tail = [f"dossier {_text(folder)}" if _text(folder) else "",
            dated("créé le ", when(_text(created))) if _text(created) else ""]
    return dated_join(" — ", [t for t in [head or "élément sans objet ni Message-ID", *tail] if t])


# --- Familles de l'inventaire ----------------------------------------------------------------

def _logon(a: dict, lines: _Lines) -> None:
    ext, dev = a.get("ExtendedProperties"), a.get("DeviceProperties")
    _result(a, lines, _named(ext, "ResultStatusDetail"))
    error = a.get("ErrorNumber")
    if str(error).strip() != "0":
        lines.add("Erreur", " — ".join(t for t in (_text(error), _text(a.get("LogonError"))) if t))
    lines.add("Application", a.get("ApplicationId"))
    lines.add("Méthode", _named(ext, "UserAuthenticationMethod"))
    lines.add("Type de requête", _named(ext, "RequestType"))
    lines.add("Rester connecté", _yesno(_named(ext, "KeepMeSignedIn")))
    device = " / ".join(t for t in (_text(_named(dev, "OS")), _text(_named(dev, "BrowserType"))) if t)
    state = [f"{label} : {t}" for label, name in (("conforme", "IsCompliant"), ("géré", "IsCompliantAndManaged"))
             if (t := _yesno(_named(dev, name)))]
    lines.add("Appareil", ", ".join(t for t in [device, *state] if t), sub=fields(
        ("OS", _shown(_named(dev, "OS"))), ("Navigateur", _shown(_named(dev, "BrowserType"))),
        ("Conforme", _yesno(_named(dev, "IsCompliant"))), ("Géré", _yesno(_named(dev, "IsCompliantAndManaged")))))
    lines.add("User agent", _named(ext, "UserAgent"))


def _mail_items_accessed(a: dict, lines: _Lines) -> None:
    access = _prop(a, "MailAccessType")
    if _text(access).strip().lower() == "sync":
        lines.add("Type d'accès", f"{_text(access)} (dossier synchronisé, lecture non prouvée)")
    else:
        lines.add("Type d'accès", access if _text(access).strip() else "non disponible")
    lines.add("Client", a.get("ClientInfoString"))
    lines.add("Opérations agrégées", a.get("OperationCount"))
    _mailbox(a, lines)
    folders = [f for f in a.get("Folders") or [] if isinstance(f, dict)]
    if _text(access).lower() == "sync":  # un Sync ne nomme pas les messages
        paths = [_exact(v) for v in sync_folders(a)]  # mêmes endroits que le point d'entrée, texte exact
        lines.add("Dossiers synchronisés", list(dict.fromkeys(p for p in paths if p.strip())))
    else:
        items = [(folder_path(f.get("Path")), i) for f in folders for i in f.get("FolderItems") or []
                 if isinstance(i, dict)]
        lines.elements("Messages", f"Messages ({len(items)})", [
            (_message(i, path, i.get("CreationTime")), _message_fields(i, path, i.get("CreationTime")))
            for path, i in items])
        if not items:
            lines.add("Dossiers", [folder_path(f.get("Path")) for f in folders])
    _result(a, lines)


def mail_recipients(a: dict) -> tuple[list[tuple[str | None, str | None]], int | None]:
    """([(nom, adresse)] de chaque destinataire que Microsoft nomme, nombre qu'il annonce) d'un mail envoyé. Le schéma
    de Microsoft dit recipientList et recipientCount, à la racine ; les enregistrements réels ont Item.Recipients et Item.RecipientsCount. Une
    autre forme ne donne personne : rien n'est deviné."""
    item = a.get("Item") if isinstance(a.get("Item"), dict) else {}
    listed, count = item.get("Recipients"), item.get("RecipientsCount")
    said = [tuple(v.strip() if isinstance(v, str) and v.strip() else None for v in (r.get("Name"), r.get("Address")))
            for r in (listed if isinstance(listed, list) else []) if isinstance(r, dict)]
    announced = int(count) if not isinstance(count, bool) and re.fullmatch(r"\d+", str(count)) else None
    return [(name, address) for name, address in said if name or address], announced


def mail_recipients_value(people: list[tuple[str | None, str | None]]) -> Value:
    """« Client Un <client1@exemple.fr>, client2@exemple.fr » ; une copie masque chaque nom et chaque adresse."""
    words: list[str] = []
    for name, address in people:
        words += [", "] if words else []
        both = name and address and name.casefold() != address.casefold()
        words += [name, " <", address, ">", ""] if both else [address or name]
    return Value("".join(words), kind=PERSON, words=tuple(words))


def _send(a: dict, lines: _Lines) -> None:
    item = a.get("Item") or {}
    lines.add("Objet", item.get("Subject"))
    lines.add("Message-ID", item.get("InternetMessageId"))
    lines.add("Dossier", folder_path(_get(item, "ParentFolder.Path")))
    lines.add("Pièces jointes", item.get("Attachments"))
    people, announced = mail_recipients(a)
    if people:
        n = f"{len(people)} {'nommés' if len(people) > 1 else 'nommé'} sur {announced}" if announced and announced > len(people) else len(people)
        lines.add(f"Destinataires ({n})", mail_recipients_value(people), column="Destinataires")
    elif announced:
        lines.add("Destinataires", f"{announced}, {'non nommés' if announced > 1 else 'non nommé'}")
    lines.add("Client", a.get("ClientInfoString"))
    _mailbox(a, lines)
    _result(a, lines)


def _delete_or_move(a: dict, lines: _Lines) -> None:
    lines.add("Dossier", folder_path(_get(a, "Folder.Path")))
    lines.add("Vers", folder_path(_get(a, "DestFolder.Path")))
    if _true(a.get("CrossMailboxOperations")):
        lines.add("Vers la boîte", a.get("DestMailboxOwnerUPN"))
    items = [i for i in a.get("AffectedItems") or [] if isinstance(i, dict)]
    lines.elements("Éléments", f"Éléments ({len(items)})", [
        (_message(i, path), _message_fields(i, path))
        for i in items for path in [folder_path(_get(i, "ParentFolder.Path"))]])
    lines.add("Client", a.get("ClientInfoString"))
    _mailbox(a, lines)
    _result(a, lines)


def _create_or_update(a: dict, lines: _Lines) -> None:
    item = a.get("Item") or {}
    lines.add("Objet", item.get("Subject"))
    lines.add("Message-ID", item.get("InternetMessageId"))
    lines.add("Dossier", folder_path(_get(item, "ParentFolder.Path")))
    names = [p.get("Name") if isinstance(p, dict) else p for p in a.get("ModifiedProperties") or []]
    lines.add("Propriétés modifiées", names)
    lines.add("Client", a.get("ClientInfoString"))
    _mailbox(a, lines)
    _result(a, lines)


def _inbox_rule(a: dict, lines: _Lines) -> None:
    params = _params(a)
    rule_key = next((k for k in ("Name", "Identity") if params.get(k) not in (None, "")), None)
    lines.add("Règle", params[rule_key] if rule_key else a.get("ObjectId"))
    value = (lambda name: _yesno(params.get(name)) if name in RULE_BOOLEANS else rule_value(name, params.get(name)))
    lines.group("Conditions", _sub((label, value(name)) for label, name in RULE_CONDITIONS))
    lines.group("Actions", _sub((label, value(name)) for label, name in RULE_ACTIONS))
    shown = {rule_key} | {name for _, name in RULE_CONDITIONS + RULE_ACTIONS}
    lines.group("Autres paramètres", _others(params, shown))
    _result(a, lines)


# Conditions de la seconde forme : le paramètre de New-InboxRule qui dit la même
# chose. Seule ContainsBodyStringCondition est vue dans un enregistrement réel ; les autres suivent le même nom.
_CONDITIONS = {"containsbodystringcondition": "BodyContainsWords", "containssubjectstringcondition": "SubjectContainsWords",
               "containssubjectorbodystringcondition": "SubjectOrBodyContainsWords"}
_TEXTS = (30, 31)  # PropType d'un texte ; 258 est du binaire, qui répète l'adresse en base64
NOT_READ = "valeur non lue"
NAMED_AS = "nom affiché : "


@dataclass(frozen=True)
class Recipient:
    """Destinataire d'une règle : son adresse, à défaut le nom ou le chemin que Microsoft donne ; name : son nom affiché, quand il contient une
    adresse différente, que l'auteur de la règle a pu choisir pour tromper."""
    address: str
    name: str | None = None

    @property
    def misleading(self) -> list[str]:
        """Adresses que le nom affiché donne à la place de la vraie."""
        return other_addresses(self.name, self.address) if self.name else []


def other_addresses(name: str, address: str) -> list[str]:
    return [a for a in dict.fromkeys(re.findall(EMAIL_RE, name)) if a.casefold() != address.casefold()]


@dataclass(frozen=True)
class RuleUpdate:
    """Règle créée, modifiée ou supprimée dans Outlook (UpdateInboxRules), quelle que soit la forme de l'enregistrement. words, to et unread
    ne viennent que de la seconde forme : la première porte son texte entier dans condition et actions."""
    name: object
    operation: object
    condition: object
    actions: object
    server: bool = False  # seconde forme
    words: tuple[str, ...] = ()
    to: tuple[Recipient, ...] = ()
    unread: bool = False

    @property
    def created(self) -> bool:
        return str(self.operation or "").strip().casefold() in ("addmailboxrule", "create")

    @property
    def forwards(self) -> bool:
        """La seconde forme envoie le message à quelqu'un ; le nom de l'action le dit même quand ServerRule ne se lit pas."""
        return self.server and (bool(self.to) or bool(re.search(r"forward|redirect", str(self.actions or ""), re.IGNORECASE)))

    @property
    def condition_field(self) -> str:
        """Paramètre de New-InboxRule qui cherche les mêmes mots, à défaut le nom de Microsoft."""
        return _CONDITIONS.get(str(self.condition or "").strip().casefold()) or str(self.condition or "Conditions")

    @property
    def shown_words(self):
        """Mots cherchés, masqués dans une copie quand ils le sont dans une adresse, comme ceux de New-InboxRule."""
        in_text = self.condition_field in _CONDITIONS.values()
        return list(self.words) if in_text else rule_value("FromAddressContainsWords", list(self.words))


def _texts(node) -> list[str]:
    """Textes que porte une condition de ServerRule, à n'importe quelle profondeur."""
    if isinstance(node, list):
        return [t for n in node for t in _texts(n)]
    if not isinstance(node, dict):
        return []
    if node.get("PropType") in _TEXTS and isinstance(node.get("Value"), str):
        return [node["Value"]] if node["Value"].strip() else []
    return [t for v in node.values() for t in _texts(v)]


_SMTP_BINARY = re.compile(rf"SMTP:({EMAIL_RE})\0*", re.IGNORECASE)


def _real_addresses(node: dict, said: list[str]) -> list[str]:
    """Vraies adresses d'un destinataire de ServerRule, où rien ne dit quel texte est le nom : celle que répète une valeur binaire « SMTP:… », et
    le texte qui suit le type « SMTP » (enregistrement réel de Splunk, relu le 2026-12-26)."""
    found = [following for kind, following in zip(said, said[1:]) if kind.strip().upper() == "SMTP" and re.fullmatch(EMAIL_RE, following.strip())]
    for v in node.get("Values") or []:
        if isinstance(v, dict) and v.get("PropType") == 258 and isinstance(v.get("Value"), str):
            try:
                text = base64.b64decode(v["Value"], validate=True).decode("ascii")
            except ValueError:  # base64 cassé, ou autre chose que du texte
                continue
            if m := _SMTP_BINARY.fullmatch(text):
                found.append(next((t for t in reversed(said) if t.strip().casefold() == m[1].casefold()), m[1].lower()))
    return list({a.strip().casefold(): a.strip() for a in reversed(found)}.values())


def _recipients(node: dict) -> list[Recipient]:
    """Un destinataire de ServerRule : la même adresse y est écrite plusieurs fois, avec son type et son nom. Sans vraie adresse reconnue, ou s'il y
    en a deux, toutes sont rendues : l'outil n'en écarte aucune."""
    said = _texts(node.get("Values"))
    named = [t for t in said if t.strip().upper() not in ("SMTP", "EX")]
    real = _real_addresses(node, said)
    if len(real) != 1:
        found: dict[str, str] = {}
        for a in (*real, *(a for t in named if not t.lstrip().startswith("/") for a in re.findall(EMAIL_RE, t))):  # « / » : un chemin Exchange
            found.setdefault(a.casefold(), a)
        return [Recipient(a) for a in found.values()] or [Recipient(t) for t in named[:1]]
    return [Recipient(real[0], next((t.strip() for t in named if other_addresses(t, real[0])), None))]


def recipients_value(to: Iterable[Recipient]):
    """« relais@evil.example (nom affiché : compta@contoso.example) » ; une copie masque l'adresse et le nom, et garde le reste de la phrase."""
    words = []
    for r in to:
        words += [", "] if words else []
        words += [r.address, f" ({NAMED_AS}", r.name, ")"] if r.name else [r.address]
        if r.name:  # un morceau vide : le séparateur qui suit reste un séparateur
            words.append("")
    text = "".join(words)
    return Value(text, kind=PERSON, words=tuple(words)) if words else None


def _server_rule(text) -> tuple[tuple[str, ...], tuple[Recipient, ...]] | None:
    """(mots cherchés, destinataires) ; None si l'outil ne sait pas lire cette valeur."""
    try:
        rule = json.loads(text) if isinstance(text, str) else text
    except ValueError:
        return None
    if not isinstance(rule, dict) or not isinstance(rule.get("Actions"), list) or not isinstance(rule.get("Condition"), (dict, list, type(None))):
        return None
    people = [r for a in rule["Actions"] if isinstance(a, dict) for r in a.get("Recipients") or [] if isinstance(r, dict)]
    return tuple(dict.fromkeys(_texts(rule.get("Condition")))), tuple(dict.fromkeys(t for r in people for t in _recipients(r)))


def rule_update(a: dict) -> RuleUpdate:
    """Seule lecture d'un UpdateInboxRules : le Détail, les pré-marquages et les règles supprimées s'en servent."""
    first = [_prop(a, n) for n in ("RuleName", "RuleOperation", "RuleCondition", "RuleActions")]
    if any(first[i] not in (None, "") for i in (0, 2, 3)) or all(_named(a.get("OperationProperties"), n) in (None, "") for n in ("Name", "Conditions", "Actions", "ServerRule")):
        return RuleUpdate(*first)
    name, condition, actions, rule = (_named(a.get("OperationProperties"), n) for n in ("Name", "Conditions", "Actions", "ServerRule"))
    read = _server_rule(rule) if rule not in (None, "") else ((), ())
    words, to = read or ((), ())
    return RuleUpdate(name, first[1], condition, actions, True, words, to, unread=read is None)


def _update_inbox_rules(a: dict, lines: _Lines) -> None:
    """Règle créée, modifiée ou supprimée depuis Outlook. Première forme : texte entier, sans analyse."""
    u = rule_update(a)
    for label, value in (("Règle", u.name), ("Opération", u.operation), ("Condition", u.condition), ("Mots cherchés", u.shown_words),
                         ("Actions", u.actions), ("Transférer à", recipients_value(u.to)), ("ServerRule", NOT_READ if u.unread else None)):
        lines.add(label, value)
    lines.add("Client", a.get("ClientInfoString"))
    _mailbox(a, lines)  # règle posée par un délégué sur la boîte d'un autre (décision du 2026-11-04)
    _result(a, lines)


def _others(params: dict, shown: set[str]) -> Fields:
    return _sub((k, _parameter(k, v)) for k, v in params.items() if k not in shown)


def _set_mailbox(a: dict, lines: _Lines) -> None:
    params = _params(a)
    lines.add("Boîte", target_value(_first(a.get("ModifiedObjectResolvedName"), a.get("ObjectId"))))
    lines.add("Transfert", _first(*(rule_value(k, params.get(k)) for k in ("ForwardingSmtpAddress", "ForwardingAddress"))))
    lines.add("Garder une copie", _yesno(params.get("DeliverToMailboxAndForward")))
    lines.group("Autres paramètres",
                _others(params, {"ForwardingSmtpAddress", "ForwardingAddress", "DeliverToMailboxAndForward"}))
    _result(a, lines)


def _mailbox_permission(a: dict, lines: _Lines) -> None:
    params = _params(a)
    lines.add("Boîte", params.get("Identity"))
    lines.add("À", _first(params.get("User"), params.get("Trustee")))
    lines.add("Droits", params.get("AccessRights"))
    lines.group("Autres paramètres", _others(params, {"Identity", "User", "Trustee", "AccessRights"}))
    _result(a, lines)


def _folder_permission_cmdlet(a: dict, lines: _Lines) -> None:
    params = _params(a)
    lines.add("Dossier", params.get("Identity"))
    lines.add("À", params.get("User"))
    lines.add("Droits", params.get("AccessRights"))
    _result(a, lines)


def _add_folder_permissions(a: dict, lines: _Lines) -> None:
    folder = _first(_get(a, "Item.ParentFolder"), a.get("Folder")) or {}
    lines.add("Dossier", _first(folder_path(_get(a, "Item.ParentFolder.Path")), folder_path(_get(a, "Folder.Path"))))
    lines.add("À", _first(folder.get("MemberUpn"), a.get("MemberUpn")))
    lines.add("Droits", _first(folder.get("MemberRights"), a.get("MemberRights")))
    _mailbox(a, lines)
    _result(a, lines)


def _admin_cmdlet(a: dict, lines: _Lines) -> None:
    lines.add("Objet", _first(a.get("ModifiedObjectResolvedName"), a.get("ObjectId")))
    lines.group("Paramètres", _others(_params(a), set()))
    if _true(a.get("ExternalAccess")):
        lines.add("Hors organisation", _yesno(a.get("ExternalAccess")))
    _result(a, lines)


def _add_member_to_role(a: dict, lines: _Lines) -> None:
    lines.add("Rôle", _named(a.get("ModifiedProperties"), "Role.DisplayName", key="NewValue"))
    lines.add("Membre", a.get("ObjectId"))
    _result(a, lines)


# Bloc de Microsoft qui décrit un consentement, « [anciennes] => [[Id: …, ConsentType: …, Scope: …]] » : relevé dans
# l'audit unifié, supposé identique dans l'audit Entra.
SCOPE_RE = re.compile(r"\bScope:\s*([^,\]\"]*)")
CONSENT_TYPE_RE = re.compile(r"\bConsentType:\s*(\w+)")
PRINCIPAL_RE = re.compile(r"\bPrincipalId:\s*([^,\]\"\s]+)")


def _new_values(text: str) -> list[str]:
    """Ce qui suit chaque « => », sans les anciennes valeurs de la paire suivante, qui finissent le même morceau ;
    le texte entier sans aucune flèche."""
    first, *rest = text.split("=>")
    if not rest:
        return [first]
    return [_without_last_block(t) for t in rest[:-1]] + rest[-1:]


def _without_last_block(text: str) -> str:
    """« [[…]]; [[…]] » sans son dernier bloc entre crochets ; coupé au dernier « ; » s'il n'y en a pas d'entier."""
    text = text.rstrip()
    depth = 0
    for i in range(len(text) - 1, -1, -1):
        depth += {"]": 1, "[": -1}.get(text[i], 0)
        if depth == 0:
            if text[i] != "[":
                break
            return text[:i]
    return text.rpartition(";")[0]


def consent_grant(values) -> tuple[list[str] | None, bool | None]:
    """(noms des permissions accordées, consentement pour tous les utilisateurs) des nouvelles valeurs d'un
    consentement, toutes paires « anciennes => nouvelles » réunies ; None pour ce que le texte de Microsoft ne donne
    pas."""
    new = [text for v in values if v not in (None, "") for text in _new_values(str(v))]
    names = [name for text in new for scope in SCOPE_RE.findall(text) for name in scope.split()]
    kinds = {kind.lower() for text in new for kind in CONSENT_TYPE_RE.findall(text)}
    everyone = True if "allprincipals" in kinds else False if kinds == {"principal"} else None
    return list(dict.fromkeys(names)) or None, everyone


def consent_principals(values) -> set[str]:
    """Bénéficiaires que nomment les nouvelles valeurs d'un consentement, tels que Microsoft les écrit."""
    return {p for v in values if v not in (None, "") for text in _new_values(str(v)) for p in PRINCIPAL_RE.findall(text)}


def _consent(a: dict, lines: _Lines) -> None:
    props = a.get("ModifiedProperties")
    lines.add("Application", a.get("ObjectId"))
    lines.add("Consentement admin", _yesno(_named(props, "ConsentContext.IsAdminConsent", key="NewValue")))
    lines.add("Pour tous les utilisateurs", _yesno(_named(props, "ConsentContext.OnBehalfOfAll", key="NewValue")))
    granted = _named(props, "ConsentAction.Permissions", key="NewValue")
    names, _ = consent_grant([granted])
    lines.add("Permissions", " ".join(names) if names else granted)  # noms non trouvés : le texte de Microsoft
    _result(a, lines)


def _file_lines(a: dict, lines: _Lines) -> None:
    lines.add("Fichier", a.get("SourceFileName"))
    lines.add("Dossier", a.get("SourceRelativeUrl"))
    lines.add("Site", a.get("SiteUrl"))
    lines.add("Application", a.get("ApplicationDisplayName"))
    lines.add("Client", a.get("UserAgent"))


def _file(a: dict, lines: _Lines) -> None:
    _file_lines(a, lines)
    _result(a, lines)


def _with_id(name, ident) -> str:
    """« nom (identifiant) », ou celui des deux qui est présent."""
    name, ident = _text(name), _text(ident)
    if name.strip() and ident.strip():
        return f"{name} ({ident})"
    return name if name.strip() else ident


def _machine(a: dict) -> str:
    return _with_id(a.get("MachineDomainInfo"), a.get("MachineId"))


def _file_sync(a: dict, lines: _Lines) -> None:
    _file_lines(a, lines)
    lines.add("Poste", _machine(a))
    _result(a, lines)


def _managed_sync(a: dict, lines: _Lines) -> None:
    lines.add("Site", a.get("SiteUrl"))
    lines.add("Poste", _machine(a))
    _result(a, lines)


def _copy(a: dict, lines: _Lines, folder: bool = False) -> None:
    _file_lines(a, lines)
    dest = " — ".join(t for t in (_text(a.get("DestinationRelativeUrl")), _text(a.get("DestinationFileName")))
                      if t.strip())
    if dest:
        lines.add("Destination", dest)
    elif folder:  # la doc ne dit la destination affichée que pour FileCopied
        lines.add("Destination", "non disponible")
    _result(a, lines)


def _link_used(a: dict, lines: _Lines) -> None:
    lines.add("Fichier", _first(a.get("SourceFileName"), a.get("ObjectId")))
    lines.add("Dossier", a.get("SourceRelativeUrl"))
    lines.add("Site", a.get("SiteUrl"))
    lines.add("IP", a.get("ClientIP"))
    lines.add("Client", a.get("UserAgent"))
    lines.add("Identifiant du partage", a.get("UniqueSharingId"))
    _result(a, lines)


def _attachment_access(a: dict, lines: _Lines) -> None:
    """Pièce jointe ouverte : Microsoft n'enregistre ni l'objet du message ni le nom de la pièce."""
    rows = []
    for msg in [m for m in a.get("Messages") or [] if isinstance(m, dict)]:
        path = _shown(folder_path(msg.get("Path")))  # « Not Available » : pas de préfixe « dossier »
        head = [f"dossier {path}" if path.strip() else "",
                f"message {_text(msg.get('Id'))}" if _text(msg.get("Id")).strip() else ""]
        elements = [i for i in msg.get("MessageItems") or [] if isinstance(i, dict)] or [None]
        for el in elements:
            part, ident, size = "", "", ""
            if el is not None:
                size = _shown(el.get("SizeInBytes"))
                ident = _shown(el.get("Id"))
                part = ", ".join(t for t in (ident, f"{size} octets" if size.strip() else "") if t.strip())
            parts = [*head, f"élément {part}" if part else ""]
            rows.append((" — ".join(["Pièce jointe ouverte", *(p for p in parts if p)]),
                         fields(("Dossier", path), ("Message", _shown(msg.get("Id"))), ("Élément", ident),
                                ("Taille (octets)", size))))
    lines.elements("Pièce jointe ouverte", None, rows, indent="")
    lines.add("Type d'accès", _prop(a, "AttachmentAccessType"))
    _mailbox(a, lines)
    lines.note("objet et nom de la pièce non enregistrés par Microsoft")
    _result(a, lines)


def _message_bind(a: dict, lines: _Lines) -> None:
    item = a.get("Item")
    if isinstance(item, dict):
        where = (folder_path(_get(item, "ParentFolder.Path")), item.get("CreationTime"))
        lines.add("Message", _message(item, *where), sub=_message_fields(item, *where))
    _mailbox(a, lines)
    _result(a, lines)


def _conversation(a: dict) -> str:
    """ChatName, sinon TeamName / ChannelName : du premier élément de Messages[] qui les porte, sinon de la racine."""
    for src in [*(m for m in a.get("Messages") or [] if isinstance(m, dict)), a]:
        chat = _shown(src.get("ChatName"))
        if chat.strip():
            return chat
        team = " / ".join(t for t in (_text(src.get("TeamName")), _text(src.get("ChannelName"))) if t.strip())
        if team:
            return team
    return ""


def _counted(lines: _Lines, label: str, items: list[dict], ids: bool) -> None:
    """« <libellé> : <n> », taille totale des SizeInBytes présents, puis les Id indentés."""
    sizes = [s for s in (i.get("SizeInBytes") for i in items) if s not in (None, "")]
    total = 0
    for s in sizes:
        try:
            total += int(s)
        except (TypeError, ValueError):
            sizes = []  # une taille illisible : aucun total plutôt qu'un total faux
            break
    lines.add(label, f"{len(items)}" + (f", {total} octets" if sizes else ""))
    if ids:
        lines.elements(label, None, [(t, fields(("Identifiant", t), ("Taille (octets)", _shown(i.get("SizeInBytes")))))
                                     for i in items if (t := _shown(i.get("Id"))).strip()])


TEAMS_READS = ("MessagesExported", "ChatRetrieved", "MessageRead", "MessagesListed", "MessageHostedContentRead",
               "MessageHostedContentsListed")
TEAMS_EXPORTS = ("RecordingsExported", "TranscriptsExported", "GraphMeetingRecordingContentRead",
                 "GraphMeetingTranscriptContentRead", "CreatedExportJob")


def _teams(a: dict, lines: _Lines, export: bool = False) -> None:
    ctx = a.get("AppAccessContext") if isinstance(a.get("AppAccessContext"), dict) else {}
    lines.add("Application", _with_id(ctx.get("ClientAppName"), ctx.get("ClientAppId")))
    lines.add("Conversation", _conversation(a))
    messages = [m for m in a.get("Messages") or [] if isinstance(m, dict)]
    if messages:
        _counted(lines, "Messages", messages, ids=True)
    else:
        lines.add("Message", a.get("MessageId"))
    hosted = [h for h in a.get("HostedContents") or [] if isinstance(h, dict)]
    if hosted:
        _counted(lines, "Contenus hébergés", hosted, ids=False)
    if export:
        lines.note("contenu exporté non décrit par Microsoft")
    _result(a, lines)


def _teams_link(a: dict, lines: _Lines) -> None:
    lines.add("Conversation", _conversation(a))
    lines.add("Message", a.get("MessageId"))
    urls = a.get("MessageURLs")
    urls = [u for u in (urls if isinstance(urls, list) else [urls]) if _text(u).strip()]
    lines.elements("URL", None, [(f"URL : {_text(url)}", ((None, _shown(url)),)) for url in urls], indent="")
    if not urls:
        lines.note("URL non enregistrée")
    _result(a, lines)


def conversation(a: dict) -> str | None:
    return _conversation(a) or None


def member_rows(a: dict) -> list[tuple[str, Fields]]:
    """« <DisplayName> <UPN> » et ses deux champs, par élément de Members[]."""
    out = [(" ".join(t for t in (_text(m.get("DisplayName")), _text(m.get("UPN"))) if t.strip()),
            fields(("Nom", _shown(m.get("DisplayName"))), ("UPN", _shown(m.get("UPN")))))
           for m in a.get("Members") or [] if isinstance(m, dict)]
    return [m for m in out if m[0]]


def members(a: dict) -> list[str]:
    return [text for text, _ in member_rows(a)]


def _user_accepted(a: dict, lines: _Lines) -> None:
    lines.add("Conversation", _conversation(a))
    lines.elements("Membres", "Membres", member_rows(a))
    lines.add("IP", a.get("ClientIP"))
    _result(a, lines)


EDISCOVERY_NOTICE = "eDiscovery : données d'autres comptes possibles"


def _pairs(value) -> Fields:
    """(nom, valeur) d'un objet ou d'une liste {Name, Value} ; sinon la valeur telle quelle, sans nom. Un booléen,
    même écrit en texte, donne « oui » ou « non »."""
    if isinstance(value, dict):
        return tuple((k, t) for k, v in value.items() if (t := _yesno(v)).strip())
    if isinstance(value, list):
        out = []
        for v in value:
            if isinstance(v, dict) and "Name" in v:
                out.append((_text(v.get("Name")), _yesno(v.get("Value"))))
            elif _text(v).strip():
                out.append((None, _shown(v)))
        return tuple(out)
    return ((None, _shown(value)),) if _text(value).strip() else ()


def _ediscovery(a: dict, lines: _Lines) -> None:
    lines.note(EDISCOVERY_NOTICE)
    lines.add("Dossier eDiscovery", _with_id(a.get("CaseName"), a.get("CaseId")))
    lines.add("Objet exporté", _with_id(a.get("Object1Name"), a.get("Object1Id")))
    sources = a.get("DataSources")
    lines.elements("Sources", "Sources", [(t, ((None, t),)) for s in (sources if isinstance(sources, list) else [sources])
                                          if (t := _shown(s)).strip()])
    lines.add("Requête", a.get("QueryText"))
    ids, names = a.get("ItemIds"), [t for t in (_shown(n) for n in a.get("ItemNames") or []) if t.strip()]
    count = str(len(ids)) if isinstance(ids, list) else _text(ids)
    lines.add("Documents", count)
    lines.elements("Documents", None if count.strip() else "Documents", [(n, (("Nom", n),)) for n in names])
    lines.add("Export", a.get("ExportName"))
    lines.add("Tâche", a.get("JobId"))
    lines.group("Paramètres", _pairs(a.get("Settings")), separator=" = ")
    _result(a, lines)


# Forms : propriété cherchée dans ActivityParameters, puis à la racine (emplacement non dit par la doc).
FORMS_PROPERTIES = {"ExportForm": ("Format", "ExportFormat"), "ViewResponses": ("Vue", "ViewType")}


def _activity_parameter(params, name: str):
    """Clé de premier niveau d'ActivityParameters décodé, ou élément {Name, Value} d'une liste, sinon None."""
    if isinstance(params, str):
        try:
            params = json.loads(params)
        except ValueError:
            return None
    if isinstance(params, dict):
        return params.get(name)
    if isinstance(params, list):
        return _named(params, name)
    return None


def _forms(a: dict, lines: _Lines, op: str = "") -> None:
    lines.add("Formulaire", _with_id(a.get("FormName"), a.get("FormId")))
    lines.add("Type", a.get("FormTypes"))
    lines.add("Rôle", a.get("FormsUserTypes"))
    lines.add("Origine", a.get("SourceApp"))
    if op in FORMS_PROPERTIES:
        label, name = FORMS_PROPERTIES[op]
        value = _activity_parameter(a.get("ActivityParameters"), name)
        if value in (None, ""):
            value = a.get(name)
        if _text(value).strip():
            lines.add(label, value)
        else:
            lines.add("Paramètres", a.get("ActivityParameters"))
    if op == "GetSummaryLink":
        lines.note("lien de résultats créé")
    _result(a, lines)


def _sharing(a: dict, lines: _Lines) -> None:
    lines.add("Fichier", _first(a.get("SourceFileName"), a.get("ObjectId")))
    lines.add("Site", a.get("SiteUrl"))
    lines.add("Partagé avec", a.get("TargetUserOrGroupName"))
    lines.add("Type", a.get("TargetUserOrGroupType"))
    lines.add("Détail", a.get("EventData"))
    lines.add("Client", a.get("UserAgent"))
    _result(a, lines)


def _search(a: dict, lines: _Lines, field: str) -> None:
    """Recherche de l'attaquant : « Requête : » toujours écrite, « non disponible » sans texte lu
    (exception voulue à la règle du module : on doit voir qu'une recherche a eu lieu)."""
    query = _shown(a.get(field))
    lines.add("Requête", query if query.strip() else "non disponible")
    lines.add("Client", _first(a.get("ClientInfoString"), a.get("UserAgent")))
    _mailbox(a, lines)
    _result(a, lines)


def _not_parsed(a: dict, lines: _Lines) -> None:
    lines.add("Charge de travail", a.get("Workload"))
    _result(a, lines)
    lines.add("Objet", a.get("ObjectId"))
    lines.add("Client", _first(a.get("ClientInfoString"), a.get("UserAgent")))
    lines.note(NOT_PARSED)


PARSERS: dict[str, Callable[[dict, _Lines], None]] = {
    # 1. Connexions
    "UserLoggedIn": _logon,
    "UserLoginFailed": _logon,
    # 2. Mails lus
    "MailItemsAccessed": _mail_items_accessed,
    # 3. Envois
    "Send": _send,
    "SendAs": _send,
    "SendOnBehalf": _send,
    # 4. Suppressions et déplacements
    "HardDelete": _delete_or_move,
    "SoftDelete": _delete_or_move,
    "MoveToDeletedItems": _delete_or_move,
    "Move": _delete_or_move,
    # 5. Créations et modifications d'éléments
    "Create": _create_or_update,
    "Update": _create_or_update,
    # 6. Règles de boîte de réception
    "New-InboxRule": _inbox_rule,
    "Set-InboxRule": _inbox_rule,
    "Enable-InboxRule": _inbox_rule,
    "UpdateInboxRules": _update_inbox_rules,
    # 7. Délégations et transfert
    "Set-Mailbox": _set_mailbox,
    "Add-MailboxPermission": _mailbox_permission,
    "Add-RecipientPermission": _mailbox_permission,
    "Add-MailboxFolderPermission": _folder_permission_cmdlet,
    "AddFolderPermissions": _add_folder_permissions,
    # 8. Administration Exchange
    "New-TransportRule": _admin_cmdlet,
    "Set-TransportRule": _admin_cmdlet,
    "Add-RoleGroupMember": _admin_cmdlet,
    "New-ManagementRoleAssignment": _admin_cmdlet,
    # 9. Entra : rôles et consentements (l'UAL écrit parfois l'opération avec un point final)
    "Add member to role": _add_member_to_role,
    "Add member to role.": _add_member_to_role,
    "Consent to application": _consent,
    "Consent to application.": _consent,
    # 10. Fichiers SharePoint et OneDrive
    "FileAccessed": _file,
    "FileDownloaded": _file,
    "FileUploaded": _file,
    "FileModified": _file,
    "FilePreviewed": _file,
    "FileDeleted": _file,
    # 11. Partages
    "SharingSet": _sharing,
    "SharingInvitationCreated": _sharing,
    "AnonymousLinkCreated": _sharing,
    "SecureLinkCreated": _sharing,
    "CompanyLinkCreated": _sharing,
    "AddedToSecureLink": _sharing,
    "SiteCollectionAdminAdded": _sharing,
    # 12. Recherches : champ du texte cherché vu seulement dans des publications (sources.yaml).
    # SearchQueryInitiated et SharepointSearchQueryInitiated, noms d'action d'AuditOwner, restent hors inventaire.
    "SearchQueryInitiatedExchange": partial(_search, field="QueryText"),
    "SearchQueryInitiatedSharePoint": partial(_search, field="QueryText"),
    "SearchQueryInitiatedSharepoint": partial(_search, field="QueryText"),  # écriture d'un fichier Splunk
    "SearchQueryPerformed": partial(_search, field="SearchQueryText"),
    # 13. Exfiltration
    "AttachmentAccess": _attachment_access,
    "MessageBind": _message_bind,
    "FileAccessedExtended": _file,
    "FileSyncDownloadedFull": _file_sync,
    "FileSyncDownloadedPartial": _file_sync,
    "ManagedSyncClientAllowed": _managed_sync,
    "FileCopied": _copy,
    "FolderCopied": partial(_copy, folder=True),
    "AnonymousLinkUsed": _link_used,
    "CompanyLinkUsed": _link_used,
    "SecureLinkUsed": _link_used,
    "SharingInvitationAccepted": _sharing,
    "AccessRequestAccepted": _sharing,
    **{op: _teams for op in TEAMS_READS},
    **{op: partial(_teams, export=True) for op in TEAMS_EXPORTS},
    "MessageCreatedHasLink": _teams_link,
    "MessageEditedHasLink": _teams_link,
    "UserAccepted": _user_accepted,
    "PurviewSearchExportJobSubmitted": _ediscovery,
    "ReviewSetExportJobSubmitted": _ediscovery,
    **{op: partial(_forms, op=op) for op in ("ExportForm", "ViewResponses", "GetSummaryLink")},
}


def same_command(operation) -> str:
    """Nom d'une opération pour la comparer : Microsoft écrit « set-InboxRule » comme « Set-InboxRule »."""
    return str(operation or "").strip().casefold()


_BY_NAME = {same_command(name): parser for name, parser in PARSERS.items()}


def _parse(operation: str | None, audit: dict | None) -> _Lines:
    lines = _Lines()
    if isinstance(audit, dict):
        _BY_NAME.get(same_command(operation), _not_parsed)(audit, lines)
    else:
        lines.note(NOT_PARSED)
    return lines


def detail_lines(operation: str | None, audit: dict | None) -> list[str]:
    """Lignes « libellé : valeur » d'un événement UAL."""
    return list(_parse(operation, audit))


def detail(operation: str | None, audit: dict | None, entra: dict | None = None) -> Detail:
    """Détail d'un événement, une ligne par champ (jointes par « \\n »).

    entra : ligne de la table entra_audit (cible, par, résultat).
    """
    if entra is not None:
        lines = _Lines()
        lines.add("Cible", entra.get("targets"))
        lines.add("Par", entra.get("initiated_by"))
        lines.add("Résultat", entra.get("result"))
    else:
        lines = _parse(operation, audit)
    return Detail(dated_join("\n", lines), lines.parts)


# --- Dossier partagé ---------------------------------------------------------------
# Ici, et pas dans exfiltration.py, parce que activity.py et account.py le lisent
# aussi, et qu'exfiltration.py les importe tous les deux.

# ItemType du SharePoint Base schema : « 5 Folder » (énumération Edm.Int32, champ dit Edm.String).
FOLDER_ITEM_TYPES = {"folder", "5"}
# Renvoi des vues Activité, Compte (Propagation) et Timeline, qui n'ont pas le bouton de recherche.
FOLDER_REFERRAL = "dossier partagé : la recherche des accès est dans l'onglet Exfiltration"


def is_folder(audit: dict) -> bool:
    """ItemType Folder (casse ignorée) ou 5 ; sans ItemType, jamais deviné."""
    value = audit.get("ItemType")
    return value is not None and str(value).strip().lower() in FOLDER_ITEM_TYPES


def with_folder_note(text: str | None, operation: str | None, audit: dict | None, sharing_operations,
                     note: str) -> str | None:
    """Le détail, plus la mention note sur une ligne de plus, pour le partage d'un dossier."""
    if operation in sharing_operations and isinstance(audit, dict) and is_folder(audit):
        return extend(text, "\n", note)
    return text
