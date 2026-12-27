"""Noms de fichiers, de pièces jointes et de dossiers d'un dossier : où Microsoft les écrit, et ce qui en est masqué.

Un nom de fichier peut citer un client ou une personne. Son extension reste : elle dit de quoi il s'agit sans nommer personne.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from urllib.parse import unquote

# Extensions gardées telles quelles. Une autre fin de nom est masquée avec le reste : « Projet jean.dupont » n'a pas d'extension.
EXTENSIONS = frozenset("""7z accdb ai aspx avi bak bat bmp bz2 cab cer cfg cmd conf config csv dat db dll doc docb docm docx dot dotm dotx dwg dxf eml
 emf eps epub exe fluid gif gz heic heif hta htm html ics ini iso jar jpe jpeg jpg js json key lnk log loop m4a md mdb mht mhtml mov mp3 mp4 mpeg mpg mpp
 msg msi numbers odg odp ods odt oft one onepkg onetoc2 ost otf p12 p7m p7s pages pbix pdf pem pfx php png pot potm potx pps ppsm ppsx ppt pptm pptx ps1 psd
 pst pub py qbw rar reg rtf sql svg swf tar tif tiff tmp torrent ttf txt url vb vbs vcf vhd vhdx vsd vsdx wav webm webp whiteboard wma wmv wps xla xlam xls
 xlsb xlsm xlsx xlt xltm xltx xml xps yaml yml zip""".split())
_EXT = "|".join(sorted(EXTENSIONS, key=len, reverse=True))
EXT_RE = rf"(?:\.(?:{_EXT})(?![A-Za-z0-9]))"
_SPLIT = re.compile(rf"(.*?)({EXT_RE}*)", re.IGNORECASE | re.DOTALL)

# Dossiers que Microsoft crée lui-même, en français et en anglais, et mots que l'outil écrit lui-même : ils ne nomment personne.
STANDARD = frozenset(n.lower() for n in (
    "Boîte de réception", "Inbox", "Éléments envoyés", "Envoyés", "Messages envoyés", "Sent Items", "Sent", "Brouillons", "Drafts", "Éléments supprimés", "Deleted Items",
    "Courrier indésirable", "Junk Email", "Junk E-mail", "Junk", "Spam", "Boîte d'envoi", "Boîte d’envoi", "Outbox", "Archive", "Archives", "Flux RSS", "RSS Feeds",
    "RSS Subscriptions", "Historique des conversations", "Conversation History", "Conversation Action Settings", "Calendrier", "Calendar", "Contacts", "Notes", "Tâches", "Tasks", "Journal", "Problèmes de synchronisation",
    "Sync Issues", "Conflits", "Conflicts", "Échecs locaux", "Local Failures", "Échecs serveur", "Server Failures", "Recoverable Items", "Éléments récupérables", "Deletions",
    "Purges", "Versions", "DiscoveryHolds", "SubstrateHolds", "Audits", "Calendar Logging", "Top of Information Store", "Racine de la banque d'informations", "Racine de la banque d’informations",
    "Dossiers de recherche", "Search Folders", "Snoozed", "En pause", "Suggested Contacts", "Contacts suggérés", "Birthdays", "Anniversaires",
    "Documents", "Shared Documents", "Documents partagés", "Documents partages", "Fichiers", "Files", "Dossier", "Dossiers", "Folder", "Folders", "Bureau", "Desktop", "Images", "Pictures", "Photos", "Musique", "Music",
    "Vidéos", "Videos", "Téléchargements", "Downloads", "Pièces jointes", "Attachments", "Applications", "Apps", "Enregistrements", "Recordings", "Réunions", "Meetings", "Notebooks", "Blocs-notes",
    "Fichiers de conversation Microsoft Teams", "Fichiers de conversations Microsoft Teams", "Microsoft Teams Chat Files", "Microsoft Teams Data", "Microsoft Copilot Chat Files", "Whiteboards", "Personal Vault", "Coffre-fort", "Coffre-fort personnel",
    "Général", "General", "Forms", "Lists", "Listes", "Pages", "SitePages", "Site Pages", "SiteAssets", "Site Assets", "Style Library", "Preservation Hold Library", "PreservationHoldLibrary", "Form Templates",
    "OneDrive", "SharePoint", "Teams", "Outlook", "Excel", "Word", "PowerPoint", "OneNote", "Microsoft", "Office", "Windows", "Exchange", "Mails", "Messages", "Courrier", "Mail"))
# Parties d'adresse qui sont du site, et non d'un dossier : « _layouts/15/onedrive.aspx ».
_SYSTEM = re.compile(r"_(?:layouts|catalogs|vti_\w+|api|forms|private|cts)$", re.IGNORECASE)
_GUID = re.compile(r"\{?[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}?")
_ADDRESS = re.compile(r"[^\s@/\\]+@[^\s@/\\]+\.[A-Za-z]{2,}")
_TOKEN = re.compile(r"(?:USER|DOMAIN|TENANT|IP|ID|PERSON|GROUP|PHONE|HOST|WORD|SITE|FILE)_\d+")
_HOST = re.compile(r"https?://[^/\s]+", re.IGNORECASE)
_LINK = re.compile(r":[a-z]+:$", re.IGNORECASE)  # « /:x:/s/site/… » : un lien de partage ne nomme aucun fichier
_ATTACHMENT = re.compile(r"\s*(.+?)\s*\(\d+b\)\s*(?:;|$)", re.IGNORECASE | re.DOTALL)
FILE_FIELDS = ("SourceFileName", "DestinationFileName", "ZipFileName", "FileName")
PATH_FIELDS = ("SourceRelativeUrl", "DestinationRelativeUrl", "ListUrl")
MOVE_FIELDS = ("movetofolder", "copytofolder")  # règle de boîte


def split(name: str) -> tuple[str, str]:
    """(nom, extensions gardées) : « facture.pdf.exe » donne « facture » et « .pdf.exe »."""
    name = name.strip()
    stem, ext = _SPLIT.fullmatch(name).groups()
    return (stem, ext) if stem.strip() else (name, "")


def fold(name: str) -> str:
    return " ".join(name.split()).lower()


def kept(stem: str, ext: str) -> bool:
    """Texte qui n'est pas un nom à masquer : vide, identifiant ou adresse (masqués autrement), ou jeton d'une copie."""
    return not re.search(r"\w", stem) or any(rx.fullmatch(stem) for rx in ((_GUID, _TOKEN) if ext else (_GUID, _TOKEN, _ADDRESS)))


def alone(stem: str) -> bool:
    """Le nom sans extension peut-il être cherché dans un texte ? Un mot de moins de quatre lettres (« RIB »), une année ou un dossier de Microsoft
    seraient masqués partout où ils ne nomment aucun fichier."""
    if fold(stem) in STANDARD:
        return False
    if not re.search(r"\s", stem.strip()):
        return len(re.findall(r"[^\W\d_]", stem)) >= 4
    return bool(re.search(r"[^\W\d_]", stem)) and len(re.findall(r"[^\W_]", stem)) >= 4


def of_path(path) -> Iterator[str]:
    """Dossiers et fichier d'un chemin : une adresse SharePoint, un chemin relatif à un site, ou un dossier de boîte (« \\Inbox\\Clients »)."""
    if not isinstance(path, str) or not path.strip():
        return
    text = path.strip()
    if web := _HOST.match(text):
        text = text[web.end():].split("?", 1)[0]
    elif ":\\" in text:  # « alice@contoso.example:\\Flux RSS »
        text = text.split(":\\", 1)[1]
    parts = [p.strip() for p in re.split(r"[\\/]", unquote(text) if "/" in text else text) if p.strip()]
    if parts and _LINK.match(parts[0]):
        return
    if len(parts) > 1 and parts[0].lower() in ("personal", "sites", "teams"):  # le propriétaire ou le site a son propre jeton
        parts = parts[2:]
    for part in parts:
        if _SYSTEM.match(part):
            return
        yield part


def attachments(value) -> Iterator[str]:
    """« Devis.pdf (1204b); image001.png (88b) », forme relevée dans des enregistrements réels ; ou une liste de noms."""
    if isinstance(value, list):
        for v in value:
            yield from attachments(v.get("Name") if isinstance(v, dict) else v)
    elif isinstance(value, str) and value.strip():
        yield from _ATTACHMENT.findall(value) or re.split(r"\s*;\s*", value.strip())


def _dicts(value) -> list[dict]:
    return [v for v in (value if isinstance(value, list) else [value]) if isinstance(v, dict)]


def _folder(value) -> Iterator[str]:
    yield from of_path(value.get("Path") if isinstance(value, dict) else value)
    if isinstance(value, dict) and isinstance(value.get("Name"), str):
        yield value["Name"]


def of_rule(fields) -> Iterator[str]:
    """Dossiers où une règle de boîte range des messages ; fields : ses (nom, valeur)."""
    for name, value in fields:
        if isinstance(name, str) and name.lower() in MOVE_FIELDS:
            yield from of_path(value)


def of_audit(audit: dict) -> Iterator[str]:
    """Noms qu'un événement de l'audit unifié porte dans ses champs."""
    for field in FILE_FIELDS:
        if isinstance(audit.get(field), str):
            yield audit[field]
    for field in PATH_FIELDS:
        yield from of_path(audit.get(field))
    target = audit.get("ObjectId")
    if isinstance(target, str) and (_HOST.match(target) or ":\\" in target):
        yield from of_path(target)
    items = [*_dicts(audit.get("Item")), *_dicts(audit.get("AffectedItems"))]
    for item in items:
        yield from attachments(item.get("Attachments"))
        yield from _folder(item.get("ParentFolder"))
    for field in ("Folder", "DestFolder", "ParentFolder"):
        yield from _folder(audit.get(field))
    for folder in _dicts(audit.get("Folders")):
        yield from _folder(folder)
    for message in _dicts(audit.get("Messages")):
        yield from of_path(message.get("Path"))
    parameters = [(p.get("Name"), p.get("Value")) for p in _dicts(audit.get("Parameters"))]
    yield from of_rule(parameters)
    for name, value in parameters:  # « -Identity alice@contoso.example:\\Clients »
        if name == "Identity" and isinstance(value, str) and ":\\" in value:
            yield from of_path(value)


def readable(name: str) -> str:
    """Motif d'un nom, qu'il soit écrit tel quel ou comme dans une adresse (« RIB%20fournisseurs »)."""
    out = []
    for piece in re.split(r"(\s+|[^\w\s])", name):
        if not piece:
            continue
        if piece.isspace():
            out.append(r"(?:\s|%20)+")
        elif re.fullmatch(r"[^\w\s]", piece):
            out.append(rf"(?:{re.escape(piece)}|{''.join(f'%{b:02X}' for b in piece.encode())})")
        else:
            out.append(re.escape(piece))
    return "".join(out)


class Finder:
    """Noms connus, cherchés dans un texte par leur premier mot : un dossier peut en avoir des milliers."""

    WORD = re.compile(r"%[0-9A-Fa-f]{2}|\w+")

    def __init__(self):
        self.names: dict[str, tuple[str, bool]] = {}  # nom comparé → nom d'origine sans son extension, et s'il se cherche seul
        self._by_word: dict[str, list[str]] = {}
        self._made: dict[str, re.Pattern] = {}

    def add(self, name) -> None:
        if not isinstance(name, str) or kept(*(cut := split(name))):
            return
        stem, ext = cut
        # Ce qui précède le premier mot (« ~$ », « ( ») n'en fait pas partie : « ~$devis.docx » est le verrou de « devis.docx ».
        stem = stem[re.search(r"\w", stem).start():]
        found, by_itself = self.names.get(fold(stem), (stem, False))
        by_itself = by_itself or alone(stem)
        if not ext and not by_itself:
            return
        if self.names.get(fold(stem)) != (found, by_itself):
            self.names[fold(stem)] = (found, by_itself)
            word = re.match(r"\w+", stem)[0].lower()
            if fold(stem) not in self._by_word.setdefault(word, []):
                self._by_word[word].append(fold(stem))
            self._made.pop(word, None)

    def _pattern(self, word: str) -> re.Pattern | None:
        if word not in self._made:
            if word not in self._by_word:
                return None
            names = sorted((self.names[n] for n in self._by_word[word]), key=lambda n: len(n[0]), reverse=True)
            end = r"(?![\w@-]|\.\w)"
            self._made[word] = re.compile("|".join(
                f"(?:{readable(stem)}{EXT_RE}{'*' if by_itself else '+'}{end})" for stem, by_itself in names), re.IGNORECASE)
        return self._made[word]

    def sub(self, text: str, mask) -> str:
        """Texte où mask(nom sans extension, extensions) remplace chaque nom connu ; None le laisse."""
        if not self._by_word:
            return text
        if "%" in text:  # « %C3%A9 » est « é » : un nom y est comparé comme ailleurs
            text = re.sub(r"(?:%[89A-Fa-f][0-9A-Fa-f])+", lambda m: _decoded(m[0]), text)
        out, at = [], 0
        for m in self.WORD.finditer(text):
            if m.start() < at or m[0][0] == "%" or text[max(m.start() - 1, 0):m.start()] in ("@", ".", "-"):
                continue
            pattern = self._pattern(m[0].lower())
            found = pattern and pattern.match(text, m.start())
            if not found:
                continue
            stem, ext = split(found[0])
            if not ext and _label(text, m.start(), found.end()):
                continue
            if (shown := mask(re.sub(r"%[0-9A-Fa-f]{2}", lambda p: unquote(p[0]), stem), ext)) is None:
                continue
            out += [text[at:m.start()], shown]
            at = found.end()
        return "".join([*out, text[at:]]) if out else text


def _decoded(escaped: str) -> str:
    try:
        said = bytes.fromhex(escaped.replace("%", "")).decode("utf-8")
    except UnicodeDecodeError:
        return escaped
    return said if said.isprintable() else escaped


def _label(text: str, start: int, end: int) -> bool:
    """« Client : … » en début de ligne : un libellé écrit par l'outil, pas un dossier qui porte ce nom."""
    before = text[:start]
    return text.startswith(" : ", end) and (not before.strip(" -") or before.rstrip(" -").endswith(("\n", "<br>")))
