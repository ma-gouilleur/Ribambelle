"""Ce que l'écran dit d'une action : « Quoi », ce sur quoi elle porte ; « Avec qui, où », la personne, le dossier ou
la destination ; et ses champs, un par un, pour son détail.

Tout est lu dans les parts du Détail (details.Part), à côté des parseurs qui les écrivent : un texte choisi par l'attaquant n'est jamais redécoupé. Les
fichiers et les copies gardent leur colonne « Détail ». Une forme inconnue garde son texte d'aujourd'hui.
"""

from __future__ import annotations

import re

from . import details
from .activity_parsers import NOT_PARSED, SUCCESS, same_command
from .anonymize import recipient_parts
from .details import DATE_RE, Dated, Part, date_places

NO_RECIPIENT = "destinataires non donnés"
ANYONE = "toute personne qui a le lien"
_SENT = ("send", "sendas", "sendonbehalf")
_LINKS = ("anonymouslinkcreated", "anonymouslinkused")
# Paramètres d'une règle : ceux que l'outil nomme, et ceux de la règle relevée par Get-InboxRule.
_HAS = ("Objet contient", "Corps contient", "Objet ou corps", "Mots cherchés")
_MOVES = ("Déplacer vers", "MoveToFolder")
_FORWARDS = ("Transférer à", "Rediriger vers", "En pièce jointe à", "ForwardTo", "RedirectTo", "ForwardAsAttachmentTo")
_FILE = ("Fichier",)
# Ce qui nomme l'action, dans l'ordre où on le cherche ; le reste du Détail n'est lu que par son détail.
_NAMES = ("Fichier", "Formulaire", "Dossier eDiscovery", "Export", "Requête", "Règle", "Application", "Poste", "Rôle", "Conversation", "Permissions")
_FAILED = re.compile(r"(?i)^(failure|failed|partiallysucceeded|échec)\b[\s—:,]*")


class _Read:
    """Les parts d'un Détail, par libellé."""

    def __init__(self, detail: str | None):
        self.parts = details.of(detail)

    def value(self, *labels: str) -> str | None:
        return next((p.value for label in labels for p in self.parts if p.label == label and p.value and p.value.strip()), None)

    def field(self, *labels: str) -> str | None:
        """Le même, dans un groupe (« Conditions », « Actions ») ou à part."""
        inside = {k: v for p in self.parts for k, v in p.fields if k}
        return next((v for label in labels if (v := inside.get(label) or self.value(label))), None)

    def items(self, *labels: str) -> list[dict]:
        return [{k: v for k, v in item} for p in self.parts if p.label in labels for item in p.items]

    def notes(self) -> list[str]:
        return [p.value for p in self.parts if p.label is None and p.value]


def _folder(path: str | None) -> str | None:
    """Dernier dossier d'un chemin de boîte : « \\Envoyés » → « Envoyés »."""
    name = re.split(r"[\\/]", path.rstrip("\\/"))[-1].strip() if path else ""
    return name or None


def _file(name: str) -> str:
    """Nom d'un fichier, dont l'adresse entière reste dans le détail."""
    return name.rstrip("/").rsplit("/", 1)[-1] or name if "://" in name else name


def _some(found: list[str], most: int = 1) -> str:
    """« a », « a et 3 autres »."""
    more = len(found) - most
    return ", ".join(found[:most]) + (f" et {more} {'autres' if more > 1 else 'autre'}" if more > 0 else "")


def _or(text: str) -> str:
    """« « facture » ou « virement » », d'après la liste que porte un paramètre."""
    words = [w.strip() for w in re.split(r"[;,]", text) if w.strip()]
    return " ou ".join(f"« {w} »" for w in words)


def _yes(text: str | None) -> bool:
    return str(text or "").strip().lower() in ("oui", "true")


def _people(value) -> list[str]:
    """Adresse de chaque destinataire, à défaut son nom (activity_parsers.mail_recipients_value)."""
    words = list(getattr(value, "words", ()) or ()) or [value]
    return [w for i, w in enumerate(words) if not i % 2 and w and not (len(words) > i + 1 and words[i + 1] == " <")]


def _mails(read: _Read, items: list[dict], none: str) -> str:
    subjects = [i.get("Objet") for i in items if i.get("Objet")]
    if len(items) == 1:
        return f"« {subjects[0]} »" if subjects else "1 mail"
    return f"{len(items)} mails" if items else none


def _where(paths) -> str:
    names = list(dict.fromkeys(n for p in paths if (n := _folder(p))))
    return f"{'dossier' if len(names) == 1 else 'dossiers'} {_some(names, 2)}" if names else ""


def _rule(read: _Read) -> tuple[str, str]:
    """Une règle de boîte, créée, modifiée ou relevée."""
    about = [f"avec {_or(v)}" for label in _HAS if (v := read.field(label))]
    about += [f"avec {_or(v)}" for p in read.parts for k, v in ((p.label, p.value), *p.fields) if k and v and k.endswith("ContainsWords")]
    if sender := read.field("De", "From"):
        about.append(f"de {_first_person(sender)}")
    does = [f"déplacés vers {_folder(v)}" for label in _MOVES if (v := read.field(label)) and _folder(v)]
    does += [f"transférés à {_first_person(v)}" for label in _FORWARDS if (v := read.field(label))]
    does += ["supprimés"] if any(_yes(read.field(k)) for k in ("Supprimer", "DeleteMessage", "SoftDeleteMessage")) else []
    does += ["marqués comme lus"] if any(_yes(read.field(k)) for k in ("Marquer lu", "MarkAsRead")) else []
    if not about and not does:
        said = read.value("Condition", "Actions")
        return (f"Règle « {read.value('Règle')} »" if read.value("Règle") else said or "Règle de boîte"), (said or "") if read.value("Règle") else ""
    return "Mails " + " et ".join(dict.fromkeys(about)) if about else "Tous les mails", ", ".join(does)


def _first_person(value: str) -> str:
    found = []
    for piece in re.split(r";|(?<=[\]A-Za-z]),\s", str(value)):
        name, address = recipient_parts(piece) if piece.strip() else (None, None)
        if address or name:
            found.append(address or name)
    return _some(found) if found else str(value)


def _exchange(op: str, read: _Read) -> tuple[str, str] | None:
    if op == "mailitemsaccessed":
        items = read.items("Messages")
        if (read.value("Type d'accès") or "").lower().startswith("sync"):
            return "Dossier de mails synchronisé", _where((read.value("Dossiers synchronisés") or "").split(", "))
        return _mails(read, items, "Mails, nombre non donné"), _where([i.get("Dossier") for i in items] or (read.value("Dossiers") or "").split(", "))
    if op in _SENT:
        subject, to = read.value("Objet"), read.value("Destinataires")
        people = _people(to) if getattr(to, "kind", None) else []
        return f"« {subject} »" if subject else "Mail sans objet", f"à {_some(people)}" if people else NO_RECIPIENT
    if op == "messagebind":
        item = next((dict(p.fields) for p in read.parts if p.label == "Message"), {})
        return _mails(read, [item], "1 mail"), _where([item.get("Dossier")])
    if op == "attachmentaccess":
        items = read.items("Pièce jointe ouverte")
        return f"{len(items) or 1} {'pièces jointes' if len(items) > 1 else 'pièce jointe'}", _where(i.get("Dossier") for i in items)
    if op in ("harddelete", "softdelete", "movetodeleteditems", "move"):
        items, to = read.items("Éléments"), _folder(read.value("Vers"))
        source = _folder(read.value("Dossier")) or next((_folder(i.get("Dossier")) for i in items if i.get("Dossier")), None)
        return _mails(read, items, "Mails, nombre non donné"), ", ".join(t for t in (f"de {source}" if source else "", f"vers {to}" if to else "") if t)
    if op in ("create", "update"):
        return f"« {read.value('Objet')} »" if read.value("Objet") else "Élément sans objet", _where([read.value("Dossier")])
    if op.endswith("inboxrule") or op == "updateinboxrules":
        return _rule(read)
    if op == "set-mailbox" and (to := read.value("Transfert")):
        return "Transfert de tous les mails", f"vers {re.sub(r'^(?i:smtp):', '', to)}" + (", copie gardée" if _yes(read.value("Garder une copie")) else "")
    if op in ("add-mailboxpermission", "add-recipientpermission", "add-mailboxfolderpermission", "addfolderpermissions"):
        box, folder = read.value("Boîte"), read.value("Dossier")
        rights = read.value("Droits")
        return (f"Boîte {box}" if box else f"Dossier {_folder(folder)}" if folder else "Accès à la boîte"), ", ".join(t for t in (f"à {read.value('À')}" if read.value("À") else "", f"droits {rights}" if rights else "") if t)
    return None


def _files(op: str, read: _Read) -> tuple[str, str] | None:
    name = read.value(*_FILE)
    if name is None:
        return None
    to, person = read.value("Destination"), read.value("Partagé avec")
    where = f"vers {to}" if to else f"avec {person}" if person else ANYONE if op in _LINKS else "toute l'organisation" if op.startswith("companylink") else _where([read.value("Dossier")]) or (f"site {_file(read.value('Site'))}" if read.value("Site") else "")
    return _file(name), where


def _account(read: _Read) -> tuple[str, str] | None:
    """Actions et éléments du compte : méthode, appareil, rôle, consentement."""
    methods, devices = [p.value for p in read.parts if p.label == "Méthode" and p.value], [p.value for p in read.parts if p.label in ("Appareil", "Numéro", "Adresse") and p.value]
    if methods:
        return ", ".join([*dict.fromkeys(methods)]), _some(list(dict.fromkeys(devices)), 2) if devices else ""
    if devices and not read.value("Fichier"):
        return _some(list(dict.fromkeys(devices)), 2), ""
    if read.value("Rôle") and read.value("Membre"):
        return f"Rôle {read.value('Rôle')}", f"à {read.value('Membre')}"
    if read.value("Application") and read.value("Permissions"):
        return read.value("Application"), read.value("Permissions")
    return None


_TARGET = re.compile(r"^([A-Z][\w ]*) : (.+)$")


def _entra(read: _Read) -> tuple[str, str] | None:
    """Action de l'audit Entra : sa cible, sans sa sorte ; un appareil, une application ou un rôle passe avant la personne."""
    said = {p.label for p in read.parts}
    if "Cible" not in said or said - {"Cible", "Par", "Résultat", "Permissions", "Pour tous les utilisateurs"}:
        return None
    found = [m.groups() if (m := _TARGET.match(t)) else ("", t) for t in read.value("Cible").split("; ")]
    named = [name for kind, name in found if kind != "User"] or [name for _, name in found]
    return _some(list(dict.fromkeys(named)), 2), read.value("Permissions") or (f"par {read.value('Par')}" if read.value("Par") else "")


def short(operation: str | None, detail: str | None, actor: str | None = None) -> tuple[str, str]:
    """(« Quoi », « Avec qui, où »). actor : qui a fait l'action, dit quand rien d'autre n'est à dire."""
    read, op = _Read(detail), same_command(operation)
    found = _exchange(op, read) or _files(op, read) or _account(read) or _entra(read)
    if found is None and (any(p.label and (p.label in _HAS or p.label in _MOVES or p.label in _FORWARDS or p.label.endswith("ContainsWords")) for p in read.parts) or op.startswith("règle «")):
        found = _rule(read)
    if found is None:
        said = next(((p.label, p.value) for label in _NAMES for p in read.parts if p.label == label and p.value and p.value.strip()), None)
        rest = [n for n in read.notes() if n != NOT_PARSED]
        # Une forme inconnue : son texte d'aujourd'hui, avec ses dates.
        found = (said[1], "") if said and not rest else (detail or "Rien de plus chez Microsoft", "")
    what, who = found
    result = read.value("Résultat")
    if result and result.strip().lower() not in (*SUCCESS, "réussi"):
        why = _FAILED.sub("", result).strip() or read.value("Raison") or ""
        who = ", ".join(t for t in (who, f"en échec{f' : {why}' if why else ''}") if t)
    elif why := read.value("Raison"):
        who = ", ".join(t for t in (who, f"en échec : {why}") if t)
    if not who and actor and what is not detail:
        who = f"par {actor}"
    return what, who


def _dated(text: str) -> list:
    """[texte], ou [texte, places de ses dates]."""
    places = date_places(text)
    return [str(text), places] if places else [str(text)]


# Champs que Microsoft remplit d'une date, et d'elle seule : l'écran la met à l'heure choisie. Un objet de mail n'en est jamais un.
_DATES = ("Créé le",)


def _field(label: str | None, value: str) -> list:
    if label in _DATES and DATE_RE.fullmatch(value):
        value = Dated(value, ((0, len(value)),))
    return [label, *_dated(value)]


def fields(detail: str | None) -> list[dict]:
    """Champs d'un Détail pour l'écran : {"label", "value"} ou {"label", "fields"} ou {"label", "items"} ; une valeur est [nom, texte, places de ses dates]."""
    def one(p: Part) -> dict:
        if p.items:
            return {"label": p.label, "items": [[_field(k, v) for k, v in item] for item in p.items]}
        if p.fields:
            return {"label": p.label, "fields": [_field(k, v) for k, v in p.fields]}
        value = p.value or ""
        # Une phrase de l'outil, sans libellé, a perdu la place de ses dates (« créée le … ») : le Détail la donne encore.
        if p.label is None and value and not getattr(value, "dates", ()) and (at := str(detail).find(value)) >= 0:
            value = Dated(value, tuple((a - at, b - at) for a, b in getattr(detail, "dates", ()) if at <= a and b <= at + len(value)))
        return {"label": p.label, "value": _field(p.label, value)[1:]}
    out = [one(p) for p in details.of(detail)]
    # Le nombre de destinataires n'est que dans le libellé affiché (« 2 nommés sur 5 ») ; aucun texte de Microsoft ne commence une ligne du Détail.
    if counted := re.search(r"^Destinataires \([^)\n]*\)", detail or "", re.MULTILINE):
        for f in out:
            f["label"] = counted[0] if f["label"] == "Destinataires" else f["label"]
    return out


def put(row: dict, operation: str | None = None, actor: str | None = None) -> dict:
    """La ligne d'un tableau d'actions, avec « what », « who » et ses champs."""
    what, who = short(operation or row.get("operation"), row.get("detail"), actor)
    row["what"], row["who"], row["fields"] = what, who, fields(row.get("detail_full") or row.get("detail"))
    if places := date_places(what):
        row["dates"] = {**(row.get("dates") or {}), "what": places}
    return row
