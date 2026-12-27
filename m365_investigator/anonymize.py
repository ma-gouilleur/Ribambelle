"""Pseudonymisation déterministe d'un dossier, et ré-identification.

Une même valeur donne toujours le même jeton dans tout le dossier : la table de
correspondance est gardée dans cases/<id>/pseudonyms.json, jamais ailleurs.

Deux passes :
1. Par colonne, quand le schéma est connu (upn → USER_n@DOMAIN_m, ip → IP_n…).
2. Sur tout texte libre, une seule passe d'expressions régulières (GUID, e-mail,
   IPv4, IPv6). Chaque correspondance est remplacée une fois, sans re-scanner le
   texte produit : un jeton n'est jamais repris pour un e-mail, et « 192.0.2.10 »
   n'est pas confondu avec « 192.0.2.1 ». Les candidats IP sont validés par le
   module ipaddress (une heure « 10:00:00 » n'est pas une IPv6).
   La même passe reconnaît l'adresse d'un invité (« bob_fabrikam.example#EXT#@… »,
   écrite avec le jeton de l'adresse d'origine), le préfixe d'un hôte SharePoint
   (TENANT_n), un « <préfixe>.onmicrosoft.com » seul (DOMAIN_n) et un téléphone
   sous forme internationale (PHONE_n). Puis le segment propriétaire d'un OneDrive
   (« -my.sharepoint.com/personal/<segment> ») prend le jeton de l'adresse connue
   qui lui correspond, sinon PERSON_n ; le nom d'un site SharePoint, dans une adresse seulement, prend SITE_n
  .
   Ensuite, les domaines, personnes, groupes et hôtes déjà connus, ou relevés dans
   le dossier (learn), sont remplacés là où ils apparaissent comme mots entiers.
   Enfin, le nom du client (partie d'un domaine du tenant, nom de l'organisation)
   prend TENANT_n là où il n'est collé à aucune lettre ni chiffre
  .
   Une clé d'annotation OData (« RecordType@odata.type ») ressemble à une
   adresse : elle reste telle quelle.

La casse d'un e-mail ou d'un domaine ne change pas le jeton. La ré-identification
restitue la forme vue en premier.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import unquote

from . import file_names
from .case import ABSENT, BACKUP_DIR, ToolFileError, load_tool_json, write_with_backup

KINDS = {
    "email": "USER",
    "domain": "DOMAIN",
    "ip": "IP",
    "guid": "ID",
    "person": "PERSON",
    "group": "GROUP",
    "phone": "PHONE",
    "host": "HOST",
    "file": "FILE",  # fichier, pièce jointe ou dossier (file_names) : « FILE_3.xlsx »
}
# Types qui ont un jeton : KINDS (que l'analyste peut laisser en clair), plus le préfixe
# d'un tenant SharePoint, qui suit la case « domaines » et n'a pas de case propre, et le mot
# écrit dans une règle (cherché dans une adresse, destinataire ou groupe), laissé en clair avec
# les e-mails et les personnes. Ce mot n'est pas un type de NAME_KINDS : connu, il ne fait
# masquer aucun texte ailleurs. De même pour le nom d'un
# site SharePoint, masqué dans les adresses seulement, qui suit la case « groupes ».
TOKEN_KINDS = {**KINDS, "tenant": "TENANT", "word": "WORD", "site": "SITE"}

GUID_RE = r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
EMAIL_RE = r"[A-Za-z0-9._%+'-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}"
DOMAIN_RE = r"(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}"
# Adresse d'un invité : adresse d'origine dont « @ » devient « _ », puis « #EXT#@<domaine du tenant> ».
GUEST_RE = r"(?P<guest_local>[A-Za-z0-9._%+'-]+)(?P<guest_ext>(?i:#EXT#))@(?P<guest_domain>" + DOMAIN_RE + ")"
# « + » et 8 à 15 chiffres, séparés par des espaces, tirets, points ou parenthèses.
PHONE_RE = r"\+\d(?:[ .()\-]*\d){7,14}"
IPV4_RE = r"(?:\d{1,3}\.){3}\d{1,3}"
# Candidat IPv6 large (au moins deux « : »), validé ensuite par ipaddress.
IPV6_RE = r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?::?" + IPV4_RE + r")?"
# Chemin Exchange d'un destinataire (« /o=…/ou=…/cn=…-alias »), avec ou sans « [EX:…] » : identifiant, masqué en
# entier. Il contient des espaces et des parenthèses, et finit au guillemet, au crochet, à la virgule, au
# point-virgule, à la fin de la ligne ou au chemin suivant. « …/Compta/o=2024.pdf » n'en est pas un
#.
_DN_CHAR = r"""(?:(?!\s*/o=|<br>|'(?!\w))[^"\[\],;|\\\r\n])"""
EXDN_RE = (r"(?:(?<=(?i:\[EX:))/o=[^\]]+(?=\])"
           r"|(?<![^\s\"'\[(<>:,;=|])(?i:/o=)" + _DN_CHAR + r"*?(?i:/(?:ou|cn)=)" + _DN_CHAR + r"*(?<!\s))")
SCAN_RE = re.compile(
    rf"(?P<exdn>{EXDN_RE})"
    rf"|(?<![0-9A-Za-z_-])(?P<guid>{GUID_RE})(?![0-9A-Za-z_-])"
    # Identifiant d'un compte tel que l'audit unifié l'écrit : le jeton de sa forme avec tirets.
    r"|(?<![0-9A-Za-z_-])user_(?P<user_id>[0-9A-Fa-f]{32})(?![0-9A-Za-z_-])"
    rf"|(?P<guest>{GUEST_RE})"
    rf"|(?P<email>{EMAIL_RE})"
    # Hôte SharePoint : seul le préfixe du tenant est remplacé ; un « -my » ou « -admin » final
    # en est détaché à la substitution, et reste.
    r"|(?<![\w.-])(?P<sp_prefix>[A-Za-z0-9][A-Za-z0-9-]*)(?P<sp_host>(?i:\.sharepoint\.com))"
    r"(?![\w-])"
    r"|(?<![\w.-])(?P<onms>[A-Za-z0-9-]+(?i:\.onmicrosoft\.com))(?![\w-]|\.\w)"
    rf"|(?<![0-9A-Za-z+])(?P<phone>{PHONE_RE})(?![0-9A-Za-z])"
    # « ::ffff:198.51.100.9 » : pas « ::ffff:198 » suivi de « .51… » (même règle que l'IPv4).
    rf"|(?<![0-9A-Za-z_.:])(?P<ip6>{IPV6_RE})(?![0-9A-Za-z_:]|\.\d)"
    # « Chrome/120.0.0.0 » est un numéro de version, pas une IP : on exclut le cas
    # lettre + « / » juste avant. « http://192.0.2.1 » reste anonymisé.
    rf"|(?<![0-9A-Za-z_.])(?<![A-Za-z]/)(?P<ip4>{IPV4_RE})(?![0-9A-Za-z_]|\.\d)"
)
# Destinataire d'une règle de boîte (From, ForwardTo, RedirectTo, ForwardAsAttachmentTo) :
# « "Marie Dupont" [EX:/o=…] », « "Marie Dupont" [SMTP:marie@x.com] ».
RECIPIENT_RE = re.compile(r'^\s*"?(?P<name>[^"\[\]]*?)"?\s*\[(?P<type>[A-Za-z0-9]+):(?P<address>[^\]]*)\]\s*$')
# Le même quand le nom contient lui-même un crochet ou un guillemet : « "Paul Durand [Externe]" [EX:/o=…] ».
_NAMED_RE = re.compile(r'^\s*"?(?P<name>(?:(?!\[[A-Za-z0-9]+:).)*?)"?\s*\[(?P<type>[A-Za-z0-9]+):(?P<address>[^\]]*)\]\s*$')
# Comptes et valeurs de Microsoft, identiques dans tous les tenants : jamais masqués.
NEUTRAL = {"anonymous", "default", "not available", "not-found", "none", "unknown", "nt authority\\self",
           "nt authority\\system", "autorite nt\\self", "autorite nt\\système", "no_device"}

# --- Champs d'une règle ou d'une commande Exchange ---
# Seul classement de ces champs, lu par la copie du JSON (llm_copies) et par celles des tableaux (details.Value.kind).
# Relevé dans la documentation de Microsoft des commandes suivies ; noms sans la casse ni « ExceptIf ».
PERSON, GROUP, PHONE, WORDS, PATTERNS = "rule_person", "rule_group", "rule_phone", "words", "patterns"
DEVICE = "device"  # nom d'un appareil que le Détail écrit : masqué en entier, même d'un seul mot
MIXED = "mixed"  # texte de Microsoft cité tel quel : words donne (type, morceau), None pour ce qui n'est pas à masquer d'office
DESCRIPTION = "description"  # résumé d'une règle, qui cite les noms de ses champs
RULE_FIELDS = {
    **dict.fromkeys((
        "from", "sentto", "forwardto", "redirectto", "forwardasattachmentto", "forwardingaddress", "forwardingsmtpaddress",
        "grantsendonbehalfto", "addtorecipients", "blindcopyto", "copyto", "redirectmessageto", "moderatemessagebyuser",
        "generateincidentreport", "manageraddresses", "anyofccheader", "anyoftoccheader", "anyoftoheader",
        "acceptmessagesonlyfrom", "rejectmessagesfrom", "acceptmessagesonlyfromsendersormembers",
        "rejectmessagesfromsendersormembers", "bypassmoderationfromsendersormembers", "moderatedby", "emailaddresses",
        "microsoftonlineservicesid", "journalarchiveaddress", "secondaryaddress", "simpledisplayname", "samaccountname",
        "linkedmasteraccount", "members"), PERSON),
    **dict.fromkeys((
        "frommemberof", "senttomemberof", "anyofccheadermemberof", "anyoftoccheadermemberof", "anyoftoheadermemberof",
        "betweenmemberof1", "betweenmemberof2", "acceptmessagesonlyfromdlmembers", "rejectmessagesfromdlmembers",
        "securitygroup", "recipientgroupscope"), GROUP),
    "sendtextmessagenotificationto": PHONE,
}
ADDRESS_TYPES = {"smtp", "sip", "x500", "x400", "ex", "eum", "spo"}  # « X500:/o=… » : ne nomme personne
_ADDRESS_RE = f"{EXDN_RE}|{EMAIL_RE}"
_AROUND = " \t\r\n\"'<>()[]{}:;,"  # ce qui sépare un nom de son adresse
_WORD_RE = re.compile(r"([\s\"'\[\]{}()]*)(.*?)([\s\"'\[\]{}()]*)", re.DOTALL)
_PATTERN_RE = re.compile(r"([\s\"']*)(.*?)([\s\"']*)", re.DOTALL)  # crochets et parenthèses font partie du motif
_EXTENDED_RE = re.compile(r"\+?\d[\d .()\-]{2,}(?:x|ext\.?|poste)\s*\d+", re.IGNORECASE)
NO_DEVICE_NAME = "non disponible"  # db._audit_target_name : ni nom, ni identifiant
_PHONE_PART_RE = re.compile(r"(?<!\w)\+?\d(?:[ .()\-]*\d){3,}(?!\w)")


def rule_field(name) -> str | None:
    """Type de la valeur d'un champ de règle : une personne, un groupe, un téléphone, les mots ou les motifs cherchés
    dans une adresse, dont l'outil ne sait pas dire si c'est un nom ; None pour un autre champ."""
    if not isinstance(name, str):
        return None
    k = name.lower().removeprefix("exceptif")
    if k.endswith("addresscontainswords"):
        return WORDS
    return PATTERNS if k.endswith("addressmatchespatterns") else RULE_FIELDS.get(k)


def field_pieces(kind: str, value) -> tuple[str, ...]:
    """Valeur d'un champ de règle en morceaux masqués un à un, et leurs séparateurs : un morceau, un séparateur, un
    morceau… Une liste donne un morceau par élément ; un paramètre de l'audit unifié est un seul texte. Mots et motifs
    y sont coupés sur « ; » et « , », sauf la virgule d'un « {2,4} » ; destinataires sur « ; », et sur « , » quand ce
    qui la précède est une adresse : « Dupont, Marie » est un nom."""
    if isinstance(value, (list, tuple)):
        items = [str(v) for v in value if v not in (None, "")]
        return tuple(p for i, item in enumerate(items) for p in ((", ", item) if i else (item,)))
    if kind == WORDS:
        return tuple(re.split(r"([;,])", str(value)))
    if kind == PATTERNS:
        return tuple(re.split(r"(;|,(?![^{}]*\}))", str(value)))
    if kind == PHONE:
        return (str(value),)
    return tuple(re.split(rf"(;|(?<=\])\s*,|(?:(?<=[A-Za-z])|(?<=>)),(?=\s*(?:(?:smtp|sip):)?{EMAIL_RE}))", str(value), flags=re.IGNORECASE))


def recipient_parts(text: str) -> tuple[str | None, str | None]:
    """(nom affiché, adresse SMTP) d'un destinataire ; une adresse seule n'a pas de nom."""
    text = text.strip()
    m = RECIPIENT_RE.match(text) or _NAMED_RE.match(text)
    if m is None:
        bare = re.sub(r"^(?:smtp|sip):", "", text, flags=re.IGNORECASE)
        return (None, bare) if re.fullmatch(EMAIL_RE, bare) else (text or None, None)
    address = m["address"].strip() if m["type"].upper() == "SMTP" else None
    return m["name"].strip() or None, address


def rule_names(kind: str, value) -> Iterator[tuple[str | None, str | None]]:
    """(nom, adresse) de chaque destinataire ou groupe d'un champ de règle ; ni un compte de Microsoft, ni un chemin
    Exchange, ni un identifiant n'est un nom."""
    for piece in field_pieces(kind, value)[::2]:
        name, address = recipient_parts(piece)
        if name and re.search(_ADDRESS_RE, name):  # « Marie Dupont <marie@x.example> »
            for i, part in enumerate(re.split(f"({_ADDRESS_RE})", name)):
                text = part.strip(_AROUND)
                if i % 2:
                    yield None, part
                elif text and text.lower() not in ADDRESS_TYPES:
                    yield text, None
        elif name and (name.lower() in NEUTRAL or re.search(GUID_RE, name)):
            yield None, address
        else:
            yield name, address


# Valeur posée par Entra pour un poste hors du tenant (FAQ reports-faq) : jamais pseudonymisée.
PII_REMOVED = "{PII Removed}"
TOKEN_RE = re.compile(r"\b(?:USER_\d+@DOMAIN_\d+|DOMAIN_\d+|TENANT_\d+|IP_\d+|ID_\d+|PERSON_\d+|GROUP_\d+|PHONE_\d+"
                      r"|HOST_\d+|WORD_\d+|SITE_\d+|FILE_\d+)\b")
# Segment propriétaire d'un OneDrive, après le passage des hôtes (préfixe remplacé ou non). Un lien de partage y ajoute la sorte du fichier
# (« /:w:/g/personal/… »), ou nomme la personne après « /:w:/p/ ».
_SEGMENT = r"[^/\s?#&\"'<>|\\]+"
ONEDRIVE_RE = re.compile(rf"(?i)(-my\.sharepoint\.com(?:/:[a-z]+:/[a-z])?/personal/|\.sharepoint\.com/:[a-z]+:/p/)({_SEGMENT})")
# Nom d'un site : après « /sites/ » ou « /teams/ », et dans un lien de partage après « /:x:/s/ » ou « /:x:/t/ ». La ponctuation d'une phrase qui
# suit l'adresse n'en fait pas partie.
SITE_RE = re.compile(rf"(?i)(\.sharepoint\.com(?:(?:/:[a-z]+:/[a-z])?/(?:sites|teams)|/:[a-z]+:/[st])/)({_SEGMENT}(?<![.,;:!)\]]))")
# Segment déjà pseudonymisé par une passe précédente : jeton d'adresse ou de personne.
OWN_SEGMENT_RE = re.compile(r"USER_\d+_\S+|(?:PERSON|FILE)_\d+")
# Types des noms relevés (personne, groupe, appareil) : jeton choisi sans la casse.
NAME_KINDS = ("person", "group", "host")
PRIORITY = ("tenant", *NAME_KINDS, "domain")
# Nom du client : formes juridiques finales retirées du nom de l'organisation, longueur minimale.
LEGAL_FORMS = frozenset(f.lower() for f in ("SA", "SAS", "SASU", "SARL", "EURL", "SNC", "SCI", "SE", "Inc", "Ltd",
                                            "LLC", "LLP", "PLC", "Corp", "GmbH", "AG", "BV", "NV", "SpA", "Srl"))
CLIENT_MIN_LEN = 3
DOMAIN_END = r"(?!\.\w)"  # un domaine connu finit là
# Jeton déjà produit, jamais repris par le nom du client (« _ » y est un séparateur).
TOKEN_PART_RE = r"(?:USER|DOMAIN|TENANT|IP|ID|PERSON|GROUP|PHONE|HOST|WORD|SITE|FILE)_\d+"
# Lignes du détail qui portent un user agent, écrites par le parseur UAL (activity_parsers.py :
# lines.add("User agent", …) ligne 197 ; lines.add("Client", …) lignes 206, 234, 246, 258, 280, 353, 401,
# 600, 609, 617). Elles suivent l'exception de la colonne user_agent : noms d'appareil non remplacés
#. « Appareil » porte le système, le navigateur et l'état
# du poste, jamais son nom, qui est dans « Poste ». Libellé reconnu en début
# de ligne seulement, et jamais dans une autre colonne que le Détail : l'objet d'un mail peut commencer pareil.
# « Navigateur » est écrit par security.detail.
DEVICE_LINE_LABELS = ("User agent : ", "Client : ", "Appareil : ", "Navigateur : ")
# Colonnes des tableaux où aucune IP n'est cherchée : un numéro de version en a la forme.
AGENT_COLUMNS = frozenset(("user_agent", "browser"))
# Colonnes que l'en-tête d'une copie dit lisibles, et noms des champs qui les portent chez Microsoft : un dossier nommé « Orange » n'y masque pas
# l'opérateur.
FILELESS = frozenset(("user_agent", "browser", "as_name", "operator", "network", "city", "country", "country_code", "countries", "app", "resource", "client_app", "os", "top_os",
                      "useragent", "user-agent", "clientinfostring", "state", "countryorregion", "appdisplayname", "resourcedisplayname", "clientappused",
                      "applicationdisplayname", "operatingsystem", "browsertype", "operation", "workload"))
# « Application » : écrite par activity_parsers, le nom d'une application reste lisible.
FILELESS_LINES = (*DEVICE_LINE_LABELS, "Application : ")
# Séparateurs de lignes d'un détail : « \n » dans la valeur, « <br> » dans une cellule de la copie LLM.
LINE_SEP_RE = re.compile(r"(\n|<br>)")


# Propriétés modifiées d'un événement (db._audit_changes), écrites en texte : celles d'une méthode MFA, et les champs d'une liste de méthodes.
_CHANGE_RE = re.compile(r"(?m)^((?:.* — )?[\w.]*(?:(?P<phone>PhoneNumber)|AuthenticationMethod\.DisplayName) : )(?P<said>.*)$", re.IGNORECASE)
_LISTED_RE = re.compile(r'("(?:\w*(?P<phone>PhoneNumber)|DeviceName)"\s*:\s*")(?P<said>[^"]+)', re.IGNORECASE)


def _fold(value: str) -> str:
    """Texte comparé sans la casse, blancs successifs comptés pour un."""
    return " ".join(value.split()).lower()


def _flat(address: str) -> str:
    """Adresse écrite comme un segment OneDrive : tout caractère ni lettre ni chiffre devient « _ »."""
    return re.sub(r"[\W_]", "_", address)


def client_terms(domains=(), display_names=()) -> list[str]:
    """Noms du client tirés des domaines du tenant et du nom de l'organisation.

    Domaine : la partie juste avant « .mail.onmicrosoft.com » ou « .onmicrosoft.com », sinon
    l'avant-dernière (sans liste des suffixes publics). Nom de l'organisation : la phrase,
    plus la phrase sans une forme juridique finale, comparée sans ses points ni ses parenthèses
    (« S.A. », « (SAS) »). Moins de CLIENT_MIN_LEN caractères : écarté.
    """
    out = []
    for d in domains:
        if not isinstance(d, str):
            continue
        d = d.strip().rstrip(".").lower()
        for suffix in (".mail.onmicrosoft.com", ".onmicrosoft.com"):
            if d.endswith(suffix):
                out.append(d[:-len(suffix)].rpartition(".")[2])
                break
        else:
            labels = d.split(".")
            if len(labels) >= 2:
                out.append(labels[-2])
    for name in display_names:
        if not isinstance(name, str) or not name.split():
            continue
        words = name.split()
        out.append(" ".join(words))
        if len(words) >= 2 and re.sub(r"[.()]", "", words[-1]).lower() in LEGAL_FORMS:
            out.append(" ".join(words[:-1]).rstrip(" ,"))
    return [t for t in out if len(t) >= CLIENT_MIN_LEN]

SCHEMAS = {
    "signins": {"upn": "email", "ip": "ip", "session_id": "guid", "event_id": "guid", "session_key": "session_key",
                "device_name": "host"},
    "sessions": {"upn": "email", "top_ip": "ip", "session_key": "session_key", "top_device": "host"},
    "synthesis_countries": {"session_key": "session_key"},
    "synthesis_devices": {"device_name": "host"},
    "activity": {"upn": "email", "ip": "ip", "session_id": "guid", "event_id": "guid"},
    **{f"account_{name}": {"actor": "email", "ip": "ip"} for name in ("persistance", "admin", "propagation", "securite")},
    "touched": {"person": "email", "person_name": "person"},
    "timeline": {"actor": "email", "ip": "ip", "session_key": "session_key"},
    "entry_mails": {"sender": "email", "recipient": "email", "ip": "ip"},
    "entry_failures": {"ip": "ip"},
    "entry_audit": {"initiated_by": "email", "ip": "ip"},
    "entry_teams": {"ip": "ip"},
    "entra_audit": {"initiated_by": "email", "ip": "ip", "id": "guid"},
    "launches": {"account": "email", "account_object_id": "guid"},
    # Exfiltration : mêmes colonnes typées que la vue Compte.
    **{f"exfiltration_{name}": {"actor": "email", "ip": "ip"}
       for name in ("mails_read", "mails_sent", "files", "sharing", "forwarding", "teams", "ediscovery", "forms",
                    "shared")},
    "applications_events": {"actor": "email", "ip": "ip"},  # l'adresse d'une autre boîte : applications.masked_address
}


def _dashed(digits: str) -> str:
    """« 0123… » en 32 caractères, avec les tirets d'un identifiant."""
    return "-".join((digits[:8], digits[8:12], digits[12:16], digits[16:20], digits[20:]))


def _canon(kind: str, value: str) -> str:
    v = value.strip()
    if kind in ("tenant", "word"):
        return _fold(v)
    if kind == "site":  # « compta%20paie » et « Compta paie » sont le même site
        return _fold(unquote(v))
    if kind == "file":
        return file_names.fold(v)
    if kind in ("email", "domain", "guid"):
        return v.lower()
    if kind == "phone":
        # « +33 (0)6 12 34 56 78 », « +33 6 12 34 56 78 » et « +33612345678 » : un seul jeton.
        v = re.sub(r"^(\+\d+)[ .\-]*\(0\)", r"\1", v)
        return "+" + re.sub(r"\D", "", v)
    if kind == "ip":
        try:
            ip = ipaddress.ip_address(v)
        except ValueError:
            return v.lower()
        # « ::ffff:198.51.100.9 » est 198.51.100.9 : même jeton.
        mapped = getattr(ip, "ipv4_mapped", None)
        return str(mapped) if mapped else ip.compressed
    return v


_TABLE_LOCKS: dict[str, threading.Lock] = {}
_TABLE_LOCKS_GUARD = threading.Lock()


@contextmanager
def table_lock(path: Path) -> Iterator[None]:
    """Une copie à la fois par table de correspondance (donc par dossier), de sa lecture à son écriture :
    deux copies lancées ensemble partiraient des mêmes compteurs, et la dernière écrite effacerait les
    jetons de l'autre. Deux dossiers ne s'attendent pas."""
    key = os.path.normcase(str(Path(path).resolve()))
    with _TABLE_LOCKS_GUARD:
        lock = _TABLE_LOCKS.setdefault(key, threading.Lock())
    with lock:
        yield


class Pseudonymizer:
    """keep_clear : types de KINDS laissés en clair à la demande de l'analyste (copie LLM).

    Un type laissé en clair n'est jamais remplacé, ni par colonne, ni dans le texte
    libre, ni comme mot connu, et cette copie ne lui crée aucun jeton. Avec le domaine
    en clair, une adresse pseudonymisée s'écrit USER_n@<domaine>.
    """

    def __init__(self, path: Path, keep_clear=()):
        unknown = set(keep_clear) - set(KINDS)
        if unknown:
            raise ValueError(f"type inconnu : {sorted(unknown)[0]}")
        self.keep = frozenset(keep_clear)
        self.path = Path(path)
        self._lock = threading.RLock()
        self.tokens: dict[str, dict[str, str]] = {k: {} for k in TOKEN_KINDS}
        self.originals: dict[str, str] = {}
        self.counters: dict[str, int] = {p: 0 for p in TOKEN_KINDS.values()}
        self._dirty = False
        # Relevé du dossier (learn) : textes à remplacer, avec les types sous lesquels ils ont
        # été relevés, jeton créé à la première apparition ; adresses connues pour lier un
        # segment OneDrive.
        self._candidates: dict[str, tuple[set[str], str]] = {}
        self._addresses: set[str] = set()
        self._words_cache: dict = {}
        self._files = file_names.Finder()  # noms de fichiers et de dossiers relevés
        data = load_tool_json(self.path, "pseudonyms.json")
        if data is None and (self.path.parent / BACKUP_DIR / self.path.name).exists():
            raise ToolFileError("pseudonyms.json", ABSENT)  # une table neuve donnerait d'autres jetons
        if data is not None:
            for kind, mapping in data.get("tokens", {}).items():
                self.tokens.setdefault(kind, {}).update(mapping)
            self.originals.update(data.get("originals", {}))
            self.counters.update(data.get("counters", {}))
        # Clés des noms sans la casse : un poste, une personne ou un groupe n'a qu'un jeton.
        self._folded: dict[str, dict[str, str]] = {k: {} for k in NAME_KINDS}
        for kind in NAME_KINDS:
            for key in self.tokens[kind]:
                self._folded[kind].setdefault(key.lower(), key)

    def save(self) -> None:
        with self._lock:
            if not self._dirty:
                return
            data = {"version": 1, "tokens": self.tokens, "originals": self.originals, "counters": self.counters}
            write_with_backup(self.path.parent, self.path.name, json.dumps(data, ensure_ascii=False, indent=2))
            self._dirty = False

    def state(self) -> tuple:
        """Change quand un nom, un domaine ou une adresse devient connu : un texte masqué avant peut l'avoir laissé en clair."""
        with self._lock:
            return (*(len(self.tokens[k]) for k in ("email", "domain", "tenant", *NAME_KINDS)), len(self._addresses), len(self._files.names))

    # --- jetons ----------------------------------------------------------
    def _new(self, kind: str, key: str, original: str, make) -> str:
        table = self.tokens[kind]
        if key in table:
            return table[key]
        token = make()
        table[key] = token
        self.originals[token] = original
        if kind in NAME_KINDS:
            self._folded[kind].setdefault(key.lower(), key)
        self._dirty = True
        return token

    def _next(self, prefix: str) -> int:
        self.counters[prefix] = self.counters.get(prefix, 0) + 1
        return self.counters[prefix]

    def token(self, kind: str, value: str) -> str:
        """Jeton de value, ou value telle quelle si son type est laissé en clair."""
        with self._lock:
            if kind == "email":  # connue pour lier un segment OneDrive, même laissée en clair
                self._addresses.add(_canon(kind, value))
            if self._kept(kind):
                return value.strip()
            if kind == "file":  # le nom a un jeton, son extension reste
                stem, ext = file_names.split(value)
                return self._token(kind, stem) + ext
            tok = self._token(kind, value)
            if kind == "email" and "domain" in self.keep:
                return tok.partition("@")[0] + "@" + value.strip().rpartition("@")[2]
            return tok

    def address_as_written(self, address: str) -> str | None:
        """Ce que cette copie écrit à la place d'une adresse ; None si elle n'a pas encore de jeton. N'en crée pas."""
        with self._lock:
            if self._kept("email"):
                return address
            found = self.tokens["email"].get(_canon("email", address))
            return found and (found.partition("@")[0] + "@" + address.rpartition("@")[2] if "domain" in self.keep else found)

    def _token(self, kind: str, value: str) -> str:
        """Jeton enregistré dans la table de correspondance, sans tenir compte de keep_clear."""
        key = _canon(kind, value)
        if kind in NAME_KINDS and key not in self.tokens[kind]:
            key = self._folded[kind].get(key.lower(), key)  # clé existante d'une autre casse
        if kind == "email":
            local, _, domain = value.strip().rpartition("@")
            dom_token = self._token("domain", domain)
            return self._new(kind, key, value.strip(),
                             lambda: f"USER_{self._next('USER')}@{dom_token}")
        prefix = TOKEN_KINDS[kind]
        return self._new(kind, key, value.strip(), lambda: f"{prefix}_{self._next(prefix)}")

    def _guest(self, local: str, ext: str, domain: str, whole: str) -> str:
        """Adresse d'invité : USER_a_DOMAIN_b#EXT#@DOMAIN_c, USER_a@DOMAIN_b étant le jeton de l'adresse d'origine.

        Le dernier « _ » de la partie locale est l'ancien « @ » (un domaine n'a pas de « _ »).
        Sans « _ », ou si l'origine n'a pas la forme d'une adresse : jeton d'adresse ordinaire.
        """
        if "email" in self.keep:
            return whole
        head, sep, tail = local.rpartition("_")
        origin = f"{head}@{tail}"
        if not sep or not re.fullmatch(EMAIL_RE, origin):
            return self.token("email", whole)
        if self._own_token(origin):  # seconde passe d'une copie au domaine laissé en clair
            return whole
        user, _, dom = self.token("email", origin).partition("@")
        return f"{user}_{dom}{ext}@{self.token('domain', domain)}"

    def learn(self, persons=(), groups=(), hosts=(), emails=(), domains=(), client_domains=(),
              client_names=(), logins=(), files=()) -> None:
        """Valeurs relevées dans le dossier (tables.llm_text), remplacées là où elles apparaissent.

        Noms : au moins deux mots ; un nom d'appareil d'un seul mot s'il contient un chiffre.
        Nom du client : client_terms(client_domains, client_names), d'un seul mot compris.
        Un texte relevé sous plusieurs types prend le premier type de PRIORITY non laissé
        en clair ; il ne reste en clair que si tous le sont. Aucun jeton n'est créé ici : il
        l'est à la première apparition du texte dans une copie. Adresses : connues pour lier
        un segment OneDrive. Domaines (domaines vérifiés du tenant) : remplacés comme mots entiers.
        Fichiers et dossiers : file_names.Finder, avant toute autre recherche, parce qu'un nom de fichier peut en
        contenir un autre (« CV Bruno Petit.pdf »).
        """
        with self._lock:
            for name in files:
                self._files.add(name)
            for kind, names in zip(NAME_KINDS, (persons, groups, hosts)):
                for name in names:
                    if not isinstance(name, str):
                        continue
                    name = name.strip()
                    words = name.split()
                    if name == PII_REMOVED or not (len(words) >= 2 or (kind == "host" and re.search(r"\d", name))):
                        continue
                    self._candidate(kind, name)
            for name in client_terms(client_domains, client_names):
                self._candidate("tenant", name)
            for login in logins:  # ce qui précède l'arobase d'une adresse du compte
                self._candidate("person", login)
            for d in domains:
                if isinstance(d, str) and d.strip():
                    self._candidate("domain", d.strip())
            self._addresses.update(e.strip().lower() for e in emails if isinstance(e, str) and "@" in e)
            self._words_cache = {}

    def _candidate(self, kind: str, name: str) -> None:
        kinds, _ = self._candidates.setdefault(_fold(name), (set(), name))
        kinds.add(kind)

    def _kept(self, kind: str) -> bool:
        """Type laissé en clair ; le nom du client suit la case « domaines », un mot cherché dans une adresse
        les cases « e-mails » et « personnes » ensemble, le nom d'un site la case « groupes »."""
        if kind == "word":
            return {"email", "person"} <= self.keep
        if kind == "site":
            return "group" in self.keep
        return kind in self.keep or (kind == "tenant" and "domain" in self.keep)

    def _file(self, stem: str, ext: str) -> str | None:
        """Jeton d'un nom de fichier trouvé dans un texte ; None : il est aussi celui d'une personne, d'un groupe, d'un poste ou du client, et prend
        plus loin le jeton de ce type (même règle que PRIORITY : lisible seulement si tous les types le sont)."""
        if any(not self._kept(k) for k in self._name_kinds(stem)):
            return None
        return self._token("file", self._files.names.get(file_names.fold(stem), (stem, False))[0]) + ext

    # --- champs d'une règle ---
    def _name_kinds(self, name: str) -> list[str]:
        """Types sous lesquels un nom est déjà connu, le nom du client compris, dans l'ordre de PRIORITY."""
        key = _fold(name)
        known = set(self._candidates.get(key, ((), ""))[0]) - {"domain"}
        known |= {k for k in NAME_KINDS if name.strip().lower() in self._folded[k]}
        return [k for k in PRIORITY if k in known]

    def _rule_name(self, kind: str, name: str) -> str:
        """Nom écrit dans un champ de règle. Un nom déjà connu garde son jeton, comme dans les autres textes ; un mot
        seul prend WORD_n, qui ne masque rien ailleurs : « Direction » reste lisible dans un objet de mail."""
        with self._lock:
            if known := self._name_kinds(name):
                shown = next((k for k in known if not self._kept(k)), None)
                return self.token(shown, name) if shown else name
            if re.fullmatch(r"[^\s;,@]+", name.strip()):
                return self.address_word(name)
            return self.token("group" if kind == GROUP else "person", name)

    def cited_words(self, kind: str, value) -> list[str]:
        """Mots qu'un champ de règle fait masquer aussi dans la Description de cette règle."""
        if kind in (WORDS, PATTERNS):
            return list(field_pieces(kind, value)[::2])
        names = [name for name, _ in rule_names(kind, value)]
        return [n for n in names if n and not self._name_kinds(n) and re.fullmatch(r"[^\s;,@]+", n)]

    def recipient(self, kind: str, text: str, pieces: bool = False) -> str:
        """Destinataire ou groupe d'une règle : une adresse a son jeton habituel, un nom celui de _rule_name.
        pieces : dans un texte où il reste autre chose que des adresses, chacune garde son jeton et le reste est
        masqué autour ; sinon il est remplacé en entier."""
        bare = text.strip()
        if not bare or bare.lower() in NEUTRAL or bare == PII_REMOVED:
            return text
        if kind == PHONE:
            return self._rule_phone(text)
        if re.fullmatch(EMAIL_RE, bare) or re.fullmatch(GUEST_RE, bare):
            return text.replace(bare, self.value("email", bare), 1)
        # « smtp:x@evil.example » : le type reste, l'adresse a le jeton qu'elle a sans lui.
        if typed := re.match(r"\s*(?:smtp|sip):(?=\S+@)", text, re.IGNORECASE):
            return typed[0] + self.recipient(kind, text[typed.end():], pieces)
        if (m := RECIPIENT_RE.match(text) or _NAMED_RE.match(text)) and m["name"].strip():
            name, bracket = m["name"].strip(), m.start("type") - 1
            shown = self.value("email", name) if re.fullmatch(EMAIL_RE, name) else self._rule_name(kind, name)
            return text[:bracket].replace(name, shown, 1) + self.text(text[bracket:], device_lines=False)
        masked = self.text(text, device_lines=False)
        if not re.search(r"\w", re.sub(_ADDRESS_RE, "", TOKEN_RE.sub("", masked))):
            return masked
        if not pieces or not re.search(_ADDRESS_RE, text):
            return text.replace(bare, self._rule_name(kind, bare), 1)
        out = []
        for i, part in enumerate(re.split(f"({_ADDRESS_RE})", text)):
            name = part.strip(_AROUND)
            if i % 2:
                out.append(self.text(part, device_lines=False))
            else:
                out.append(part.replace(name, self._rule_name(kind, name), 1) if name and name.lower() not in ADDRESS_TYPES else part)
        return "".join(out)

    def _device(self, text: str) -> str:
        """Appareil que le Détail nomme : son identifiant quand il n'a pas de nom, ou « non disponible » sans l'un ni l'autre. Chacun a
        l'étiquette qu'il a dans les autres tableaux et le JSON."""
        bare = text.strip()
        if not bare or bare.lower() in NEUTRAL or bare in (NO_DEVICE_NAME, PII_REMOVED):
            return text
        return text.replace(bare, self.token("guid" if re.fullmatch(GUID_RE, bare) else "host", bare), 1)

    def changes(self, text: str) -> str:
        """Colonne « Propriétés modifiées » : un numéro et le nom d'un appareil y sont masqués d'après leur champ, comme dans le JSON, même
        d'un seul mot ou au format national."""
        def mask(phone, said: str) -> str:
            if said.strip() == NO_DEVICE_NAME:
                return said
            return self._rule_phone(said) if phone else self._device(said)
        text = _LISTED_RE.sub(lambda m: m[1] + mask(m["phone"], m["said"]), text)
        return _CHANGE_RE.sub(lambda m: m[1] + "".join(p if i % 2 or not re.search(r"\w", p) else mask(m["phone"], p)
                                                       for i, p in enumerate(re.split(r'( → |"+)', m["said"]))), text)

    def _rule_phone(self, text: str) -> str:
        """Destinataire d'un SMS : ses numéros, et le nom qui les accompagne. « [MOBILE:…] » garde son type. Un numéro et son extension
        (« +1 4255551234x5678 ») ont une seule étiquette, celle du JSON."""
        if _EXTENDED_RE.fullmatch(text.strip()):
            return text.replace(text.strip(), self.token("phone", text.strip()), 1)
        m = RECIPIENT_RE.match(text)
        if m and re.search(r"\d{4}", m["address"]):
            return self._rule_phone(text[:m.start("type") - 1]) + text[m.start("type") - 1:m.start("address")] \
                + _PHONE_PART_RE.sub(lambda p: self.token("phone", p[0]), text[m.start("address"):])
        if re.search(r"\w", _PHONE_PART_RE.sub("", text)):  # un nom, seul ou à côté d'un numéro
            return self.recipient(PERSON, text)
        return _PHONE_PART_RE.sub(lambda p: self.token("phone", p[0]), text)

    def field(self, value) -> str:
        """Valeur d'un champ de règle dans un tableau (details.Value) : chaque morceau de words masqué d'après kind."""
        if value.kind == DESCRIPTION:
            cited = [w for kind, piece in value.words for w in self.cited_words(kind, piece)]
            return self.text_with_words(value, cited)
        if value.kind == DEVICE:
            return "".join(self._device(p) if not i % 2 else p for i, p in enumerate(value.words))
        if value.kind == MIXED:
            return "".join({DEVICE: self._device, PHONE: self._rule_phone}[kind](p) if kind else p for kind, p in value.words)
        mask = {WORDS: self.address_word, PATTERNS: self.address_pattern}.get(
            value.kind, lambda piece: self.recipient(value.kind, piece, pieces=True))
        return "".join(p if i % 2 else mask(p) for i, p in enumerate(value.words))

    def address_pattern(self, text: str) -> str:
        """Motif qu'une règle cherche dans une adresse, remplacé en entier comme un mot."""
        return self.address_word(text, _PATTERN_RE)

    def address_word(self, text: str, shape: re.Pattern = _WORD_RE) -> str:
        """Mot qu'une règle cherche dans une adresse, ou nom d'un seul mot d'un de ses champs : WORD_n, le même dans
        tout le dossier. Une adresse et un domaine précédé de « @ » gardent leur jeton habituel ; un domaine écrit
        seul, s'il est déjà connu du dossier (« evil.example » et « marie.dupont » ont la même forme)."""
        before, word, after = shape.fullmatch(text).groups()
        if not word:
            return text
        with self._lock:
            if re.fullmatch(EMAIL_RE, word) or re.fullmatch(GUEST_RE, word):
                shown = self.value("email", word)
            elif re.fullmatch("@" + DOMAIN_RE, word):
                shown = "@" + self.token("domain", word[1:])
            elif _canon("word", word) not in self.tokens["word"] and self._knows_domain(word):
                shown = self.token("domain", word)
            else:
                shown = self.token("word", word)
        return before + shown + after

    def _knows_domain(self, text: str) -> bool:
        return (_canon("domain", text) in self.tokens["domain"]
                or "domain" in self._candidates.get(_fold(text), ((), ""))[0])

    def text_with_words(self, text: str, words) -> str:
        """Texte libre où les mots des champs d'une règle (cited_words) prennent aussi leur jeton : la Description
        de cette règle. Un mot qui fait partie d'un nom connu, d'une adresse ou d'un chemin Exchange n'en est pas
        séparé : c'est le tout qui est masqué, sinon « Dupont » resterait de « Marie Dupont »."""
        found = {w for word in words if (w := _WORD_RE.fullmatch(word)[2])}
        if not found:
            return self.text(text, device_lines=False)
        alone = "|".join((r"(?<![^\W_])" if w[0].isalnum() else "") + re.escape(w)
                         + (r"(?![^\W_])" if w[-1].isalnum() else "") for w in sorted(found, key=len, reverse=True))
        with self._lock:
            known = {self.originals.get(t, "") for k in NAME_KINDS if not self._kept(k) for t in self.tokens[k].values()}
            known |= {name for kinds, name in self._candidates.values() if any(not self._kept(k) for k in kinds)}
        names = [n for n in known if any(w.lower() in n.lower() and w.lower() != n.lower() for w in found)]
        whole = "".join(rf"(?i:{re.escape(n)})(?![^\W_])|" for n in sorted(names, key=len, reverse=True))
        # (?=…) : « '@evil.example » n'est pas une adresse, son guillemet n'est pas un nom de compte.
        rx = re.compile(rf"(?:{EXDN_RE}|{whole}{GUEST_RE}|(?=[._%+'-]*[A-Za-z0-9]){EMAIL_RE})|(?P<word>(?i:{alone}))")
        out, at = [], 0
        for m in rx.finditer(text):
            if m["word"] is not None:
                out += [self.text(text[at:m.start()], device_lines=False), self.address_word(m["word"])]
                at = m.end()
        return "".join([*out, self.text(text[at:], device_lines=False)])

    def value(self, kind: str, value):
        """Anonymise une valeur de colonne au type connu."""
        if value is None or value == "":
            return value
        text = str(value)
        if kind == "session_key":
            if text.startswith("nosession:"):
                rest = text[len("nosession:"):]
                ip, _, day = rest.rpartition(":")
                ip_part = self.token("ip", ip) if ip else ""
                return f"nosession:{ip_part}:{day}"
            return self.token("guid", text) if re.fullmatch(GUID_RE, text) else self.text(text)
        if kind == "email" and "@" not in text:
            return self.text(text)
        if kind == "email" and (guest := re.fullmatch(GUEST_RE, text.strip())):
            with self._lock:  # même forme et même jeton qu'en texte libre
                return self._guest(guest["guest_local"], guest["guest_ext"], guest["guest_domain"], text.strip())
        if kind == "ip":
            try:
                ipaddress.ip_address(text)
            except ValueError:
                return self.text(text)
        if kind == "guid" and not re.fullmatch(GUID_RE, text):
            return self.text(text)
        if kind == "host" and text == PII_REMOVED:
            return text  # aucune donnée, et le sens « poste hors du tenant » doit rester lisible
        return self.token(kind, text)

    # --- texte libre -------------------------------------------------------
    def text(self, text, hosts: bool = True, ips: bool | None = None, device_lines: bool = True, files: bool = True):
        """Texte libre pseudonymisé. hosts=False : les noms d'appareil relevés ou connus n'y sont
        pas remplacés (colonne user_agent, qui porte le modèle et l'OS, jamais le nom d'un poste).
        ips=False : aucune IP n'y est cherchée, un numéro de version en a la forme (navigateur,
        user agent) ; par défaut, ips suit hosts.
        Une ligne qui commence par un libellé de DEVICE_LINE_LABELS suit les deux exceptions, sauf
        device_lines=False (colonne autre que le Détail) ; lignes séparées par « \\n » ou « <br> ».
        files=False : aucun nom de fichier n'y est cherché (FILELESS)."""
        if text is None or not isinstance(text, str) or text == "":
            return text
        ips = hosts if ips is None else ips
        if hosts and device_lines and any(label in text for label in FILELESS_LINES):
            parts = LINE_SEP_RE.split(text)
            return "".join(part if i % 2 else self._text(part, *((False, False) if part.startswith(DEVICE_LINE_LABELS)
                                                                 else (True, ips)), files and not part.startswith(FILELESS_LINES))
                           for i, part in enumerate(parts))
        return self._text(text, hosts, ips, files)

    def _text(self, text: str, hosts: bool, ips: bool, files: bool) -> str:
        with self._lock:
            def repl(m: re.Match) -> str:
                if m.group("exdn"):
                    return self.token("guid", m.group("exdn"))
                if m.group("guid"):
                    return self.token("guid", m.group("guid"))
                if found := m.group("user_id"):
                    return m[0] if self._kept("guid") else f"user_{self.token('guid', _dashed(found))}"
                if m.group("guest"):
                    return self._guest(m["guest_local"], m["guest_ext"], m["guest_domain"], m["guest"])
                if m.group("sp_prefix"):
                    prefix, suffix = m["sp_prefix"], ""
                    for end in ("-my", "-admin"):
                        if prefix.lower().endswith(end) and len(prefix) > len(end):
                            prefix, suffix = prefix[:-len(end)], prefix[-len(end):]
                            break
                    tenant = prefix if TOKEN_RE.fullmatch(prefix) else self.token("tenant", prefix)
                    return f"{tenant}{suffix}{m['sp_host']}"
                if m.group("onms"):
                    return self.token("domain", m["onms"])
                if m.group("phone"):
                    return self.token("phone", m["phone"])
                if m.group("email"):
                    # Clé d'annotation OData d'un enregistrement Graph (« RecordType@odata.type ») :
                    # ni une adresse ni un domaine.
                    if m.group("email").rpartition("@")[2].lower().startswith("odata."):
                        return m.group("email")
                    if self._own_token(m.group("email")):
                        return m.group("email")
                    return self.token("email", m.group("email"))
                cand = m.group("ip6") or m.group("ip4")
                if not ips:
                    return cand
                try:
                    ipaddress.ip_address(cand)
                except ValueError:
                    return cand
                return self.token("ip", cand)  # laissée en clair : token rend cand

            # D'abord les sites : le nom d'un site qui est aussi celui d'un groupe garde le jeton du site.
            out = SITE_RE.sub(lambda m: m[1] + self.site(m[2]), text)
            if files and "file" not in self.keep:
                out = self._files.sub(out, self._file)
            out = SCAN_RE.sub(repl, out)
            out = ONEDRIVE_RE.sub(lambda m: m.group(1) + self.onedrive_owner(m.group(2)), out)
            return self._known_words(out, hosts)

    def _linked(self, segment: str) -> str | None:
        """Adresse connue qui correspond à un segment OneDrive, ou None.

        Adresse et segment s'y écrivent avec tout caractère ni lettre ni chiffre remplacé par
        « _ », et sont comparés sans la casse : « alice_contoso-group_com » et
        « alice_contoso_group_com » sont liés tous deux à alice@contoso-group.com. Adresses
        connues : la table du dossier, celles de la copie en cours et celles du relevé.
        """
        flat = {_flat(a): a for a in (*self.tokens["email"], *self._addresses)}
        return flat.get(_flat(segment).lower())

    def onedrive_owner(self, segment: str) -> str:
        """Segment « personal/<segment> » : jeton de l'adresse connue qui lui correspond, sinon PERSON_n."""
        if OWN_SEGMENT_RE.fullmatch(segment):
            return segment
        address = self._linked(segment)
        if address is None:
            return self.token("person", segment)
        if "email" in self.keep:
            return segment
        user, _, dom = self.token("email", address).partition("@")
        return f"{user}_{dom.replace('.', '_')}"

    def site(self, name: str) -> str:
        """Nom d'un site, pris dans une adresse : SITE_n, qui ne masque le même mot nulle part ailleurs."""
        return name if re.fullmatch(r"SITE_\d+", name) else self.token("site", name)

    def _own_token(self, address: str) -> bool:
        """« USER_n@contoso.com » produit avec le domaine en clair : une seconde passe ne le reprend pas."""
        if "domain" not in self.keep:
            return False
        local, _, domain = address.rpartition("@")
        if not re.fullmatch(r"USER_\d+", local):
            return False
        original = next((orig for tok, orig in self.originals.items() if tok.partition("@")[0] == local), None)
        return original is not None and original.rpartition("@")[2].lower() == domain.lower()

    def _known_words(self, text: str, hosts: bool = True) -> str:
        """Domaines, personnes, groupes et hôtes connus ou relevés, remplacés comme mots entiers,
        puis le nom du client, remplacé quand il n'est collé à aucune lettre ni chiffre.

        Un texte relevé (learn) reçoit son jeton à sa première apparition. Son type est le
        premier de PRIORITY qui n'est pas laissé en clair, parmi ceux sous lesquels il est
        relevé ou connu ; s'ils le sont tous, il reste en clair. hosts=False : un texte dont
        ce type est « host » n'est pas remplacé.
        """
        kinds = ("domain", *NAME_KINDS)
        state = (tuple(len(self.tokens[k]) for k in kinds), len(self._candidates))
        cached = self._words_cache.get(hosts)
        if cached is None or cached[0] != state:
            # Texte (sans la casse) → types sous lesquels il est relevé ou a déjà un jeton.
            found: dict[str, tuple[set[str], str]] = {k: (set(v[0]), v[1]) for k, v in self._candidates.items()}
            for kind in kinds:
                for key, token in self.tokens[kind].items():
                    orig = self.originals.get(token, key)
                    found.setdefault(_fold(orig), (set(), orig))[0].add(kind)
            words, clients = {}, {}
            for key, (types, orig) in found.items():
                kind = next((k for k in PRIORITY if k in types and not self._kept(k)), None)
                if kind is None or (kind == "host" and not hosts):
                    continue
                (clients if kind == "tenant" else words)[key] = (kind, orig)
            rx = crx = None
            if words:
                # Un nom est masqué même collé à une extension ou devant un domaine (« CV Bruno Petit.pdf », « finance.pirate.net ») ; un
                # domaine suivi d'un autre n'est plus le sien.
                pattern = "|".join(f"(?:{re.escape(o)}{DOMAIN_END if kind == 'domain' else ''})" for kind, o in sorted(
                    set(words.values()), key=lambda w: len(w[1]), reverse=True))
                # Une adresse laissée en clair l'est en entier : ni son nom de compte ni son domaine ne sont remplacés.
                whole = rf"(?P<whole>{GUEST_RE}|{EMAIL_RE})|" if "email" in self.keep else ""
                rx = re.compile(rf"{whole}(?<![\w-])(?:{pattern})(?![\w-])", re.IGNORECASE)
            if clients:
                names = "|".join(r"[^\S\r\n]+".join(map(re.escape, o.split()))
                                 for o in sorted({o for _, o in clients.values()}, key=len, reverse=True))
                protect = TOKEN_PART_RE
                if "email" in self.keep:  # adresse laissée en clair : entière, avec son segment OneDrive lié
                    protect += (r"|[A-Za-z0-9._%+'-]+(?i:#EXT#)@" + DOMAIN_RE + "|" + EMAIL_RE
                                + r"|(?P<od>(?i:-my\.sharepoint\.com(?:/:[a-z]+:/[a-z])?/personal/|\.sharepoint\.com/:[a-z]+:/p/))(?P<seg>[^/\s?#&\"'<>|\\]+)")
                crx = re.compile(rf"(?P<prot>{protect})|(?<![^\W_])(?P<name>{names})(?![^\W_])", re.IGNORECASE)
            cached = self._words_cache[hosts] = (state, rx, crx, words)
        _, rx, crx, words = cached

        def repl(m: re.Match) -> str:
            hit = None if m.groupdict().get("whole") else words.get(_fold(m.group(0)))
            return self.token(*hit) if hit else m.group(0)

        def client(m: re.Match) -> str:
            if m.group("name") is not None:
                return self.token("tenant", m.group("name"))  # forme vue en premier
            if m.groupdict().get("seg") is not None and self._linked(m.group("seg")) is None:
                return m.group("od") + crx.sub(client, m.group("seg"))  # segment non lié : masqué
            return m.group(0)
        if rx is not None:
            text = rx.sub(repl, text)
        if crx is not None:
            text = crx.sub(client, text)
        return text

    # --- lignes ---------------------------------------------------------
    def note_addresses(self, rows: list[dict]) -> None:
        """Adresses des lignes, connues pour lier un segment OneDrive."""
        with self._lock:
            for row in rows:
                for val in row.values():
                    for v in (val if isinstance(val, list) else [val]):
                        if isinstance(v, str) and "@" in v:
                            self._addresses.update(a.lower() for a in re.findall(EMAIL_RE, v))

    def mentions(self, fragment: str, values=()) -> bool:
        """Un mot de fragment (3 caractères au moins) se trouve dans une valeur masquée : jeton déjà
        donné, nom ou adresse relevés, ou l'une de values."""
        words = [w for w in fragment.lower().split() if len(w) >= 3]
        known = [orig for kind in TOKEN_KINDS if not self._kept(kind) for token in self.tokens[kind].values()
                 if (orig := self.originals.get(token))]
        known += [name for kinds, name in self._candidates.values() if not all(self._kept(k) for k in kinds)]
        known += [] if "file" in self.keep else [name for name, _ in self._files.names.values()]
        known += [] if "email" in self.keep else self._addresses
        hidden = "\n".join([*known, *values]).lower()
        return any(w in hidden for w in words)

    def rows(self, rows: list[dict], schema: dict[str, str] | None = None) -> list[dict]:
        schema = schema or {}
        # La passe des adresses précède celle des segments OneDrive : une adresse d'une ligne
        # suivante est déjà connue quand le chemin d'une ligne précédente est pseudonymisé.
        self.note_addresses(rows)
        out = []
        for row in rows:
            new = {}
            for col, val in row.items():
                rule = {"hosts": col != "user_agent", "ips": col not in AGENT_COLUMNS, "device_lines": col == "detail", "files": col not in FILELESS}
                if col in schema:
                    new[col] = self.value(schema[col], val)
                elif isinstance(val, str):
                    new[col] = self.text(val, **rule)
                elif isinstance(val, list):
                    new[col] = [self.text(v, **rule) if isinstance(v, str) else v for v in val]
                else:
                    new[col] = val
            out.append(new)
        return out

    # --- ré-identification ----------------------------------------------
    def reidentify(self, text: str) -> str:
        users = {tok.partition("@")[0]: orig for tok, orig in self.originals.items() if tok.startswith("USER_")}

        def flat(m: re.Match, segment: bool) -> str:
            orig = users.get(m.group(1))
            if orig is None:
                return m.group(0)
            return _flat(orig) if segment else orig.replace("@", "_")
        # Segment OneDrive lié (« personal/USER_1_DOMAIN_1 », ou « USER_1_contoso_example » au domaine en clair),
        # restitué sous la forme de la correspondance (_linked).
        text = re.sub(r"(?:(?<=/personal/)|(?<=:/p/))(USER_\d+)_[A-Za-z0-9_-]+", lambda m: flat(m, True), text)
        # Adresse d'invité (« USER_4_DOMAIN_3#EXT#@… ») : seul « @ » de l'adresse d'origine devient « _ ».
        text = re.sub(r"\b(USER_\d+)_[A-Za-z0-9._-]+(?=(?i:#EXT#)@)", lambda m: flat(m, False), text)
        text = re.sub(r"\buser_(ID_\d+)\b", lambda m: f"user_{self.originals[m[1]].replace('-', '')}" if m[1] in self.originals else m[0], text)
        text = TOKEN_RE.sub(lambda m: self.originals.get(m.group(0), m.group(0)), text)
        # Copie au domaine laissé en clair : « USER_n@contoso.com ».
        return re.sub(r"\b(USER_\d+)@(?=[A-Za-z0-9-]+\.)[A-Za-z0-9.-]+",
                      lambda m: users.get(m.group(1), m.group(0)), text)
