"""Les mots que lit l'utilisateur : opérations, étiquettes, « L'attaquant ? », et les manques sans jargon.

 Un nom français est une traduction pour lire : les filtres envoyés à
Microsoft et ce qui est enregistré gardent les noms d'origine. De même, plain() change une phrase au moment de la montrer, jamais dans collection.json."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

import yaml

from .details import DATE_RE
from .timeutil import parse_utc

MOTS = Path(__file__).parent / "web" / "static" / "nouveau" / "mots.json"
RULES = tuple(Path(__file__).parent / "rules" / name for name in ("sessions", "account"))
FRENCH = "_fr"  # colonne du nom français d'une opération, à côté de celle du nom d'origine : « operation_fr », « operation »
ORIGINAL = "Nom chez Microsoft"
OPERATIONS = {"operation": None, "activity": ("entra_audit", "entry_audit")}  # colonnes qui portent une opération, et leurs tableaux (tous : None)


@lru_cache(maxsize=1)
def mots() -> dict:
    return json.loads(MOTS.read_text(encoding="utf-8"))


# --- Opérations -------------------------------------------------------------------------------------------------------------

def operation(name: str | None) -> str | None:
    """Nom français d'une opération de Microsoft ; à défaut, le nom reçu."""
    return mots()["operations"].get(name, name) if name else name


def both(name: str) -> str:
    """Les deux noms dans une même cellule : « Règle de boîte créée (New-InboxRule) »."""
    said = operation(name)
    return name if said == name else f"{said} ({name})"


def is_operation(table: str, column: str) -> bool:
    return column in OPERATIONS and (OPERATIONS[column] is None or table in OPERATIONS[column])


def with_names(table: str, columns: list[str]) -> list[str]:
    """Colonnes d'un tableau, le nom français de chaque opération juste avant son nom d'origine."""
    out: list[str] = []
    for c in columns:
        if is_operation(table, c) and c + FRENCH not in columns:
            out.append(c + FRENCH)
        out.append(c)
    return out


def named(row: dict) -> dict:
    """La ligne avec le nom français de ses opérations."""
    return {**row, **{c + FRENCH: operation(row[c]) for c in OPERATIONS if isinstance(row.get(c), str)}}


# --- « L'attaquant ? » --------------------------------------------------------------------------------------------------------

def attribution(code: str) -> str:
    return mots()["attributions"].get(code, code)


# --- Résultat d'une lecture ----------------------------------------------------------------------------

def result(status: str | None) -> str:
    """« Lu, rien trouvé » et « Échec » ne se confondent pas ; une lecture coupée par un arrêt n'a pas de résultat."""
    return mots()["resultats"].get(status or "", status or "")


def headers(table: str) -> dict[str, str]:
    """Titres des colonnes d'un tableau."""
    return mots()["releve"] if table == "extraction" else {}


# --- Étiquettes ---------------------------------------------------------------------------------------------------------------

@lru_cache(maxsize=1)
def rule_labels() -> dict[str, str]:
    """Nom de chaque règle, d'après son fichier ; une règle sans nom n'y est pas."""
    found = (yaml.safe_load(p.read_text(encoding="utf-8")) for folder in RULES for p in sorted(folder.glob("*.yaml")))
    return {r["id"]: r["label"] for r in found if r.get("label")}


def label(rule_id: str) -> str:
    """Nom d'une étiquette ; à défaut son identifiant, plutôt que rien."""
    return mots()["etiquettes"].get(rule_id) or rule_labels().get(rule_id, rule_id)


# --- Ce qu'un échec veut dire ------------------------------------------------------------------

@dataclass(frozen=True)
class Cause:
    """why : la raison, sans majuscule ni point, à mettre après « n'a pas été lu : » ; todo : quoi faire, une phrase ou rien."""
    why: str
    todo: str = ""


AGAIN = "Renvoyez la demande."
REFUSED = Cause("Microsoft a refusé", "Lisez sa réponse ci-dessous, et vérifiez les droits chez le client.")
_ROLES = re.compile(r"rôle attendu : ([^)]+)\)")
_LAST_TRY = re.compile(r"(?:— Repli : |second essai, par Exchange : )", re.DOTALL)
# Aucune réponse reçue : noms des exceptions de graph.TRANSIENT_ERRORS, que porte la raison enregistrée, et phrases de l'outil.
_SILENT = re.compile(r"\b(?:(?:Connect|Read|Write|Pool)Timeout|(?:Connect|Read|Write|Close|Network)Error|TimeoutException|RemoteProtocolError)\b|aucune réponse d'Exchange|powershell\.exe a quitté")
_CAUSES = [
    (re.compile("AADSTS50076"), lambda exo: Cause(f"le compte d'enquête doit valider sa MFA{' pour Exchange' if exo else ''}", "Renvoyez la demande et validez la MFA dans la fenêtre qui s'ouvre.")),
    (re.compile("AADSTS70008"), lambda exo: Cause("la fenêtre de connexion a expiré", "Renvoyez la demande et connectez-vous dans la fenêtre qui s'ouvre.")),
    (re.compile("Connexion interactive en échec"), lambda exo: Cause("la connexion du compte d'enquête a échoué", "Renvoyez la demande et connectez-vous dans la fenêtre qui s'ouvre.")),
    (re.compile("module EXO absent|Module ExchangeOnlineManagement absent"), lambda exo: Cause("le module Exchange manque sur ce poste", "Installez le module ExchangeOnlineManagement, puis renvoyez la demande.")),
    (re.compile("Licence requise|Erreur de licence"), lambda exo: Cause("la licence du client ne le permet pas", "Rien à faire tant que la licence ne change pas.")),
    (re.compile("Exchange local"), lambda exo: Cause("la boîte est sur un serveur du client, que l'outil ne lit pas", "Rien à faire dans l'outil.")),
    (re.compile("Compte Entra en échec|Compte introuvable parmi"), lambda exo: Cause("la fiche du compte n'a pas été lue", AGAIN)),
    (_SILENT, lambda exo: Cause("Microsoft n'a pas répondu", AGAIN)),
    (re.compile(r"HTTP 429|trop de requêtes"), lambda exo: Cause("Microsoft a trop de demandes en cours", "Attendez quelques minutes, puis renvoyez la demande.")),
    (re.compile(r"HTTP 5\d\d"), lambda exo: Cause("Microsoft a eu une erreur interne", AGAIN)),
    (re.compile("a échoué chez Microsoft"), lambda exo: Cause("la recherche a échoué chez Microsoft", AGAIN)),
]


def cause(reason: str | None) -> Cause:
    """Ce que veut dire la raison enregistrée d'un échec, d'après son dernier essai. Une réponse que l'outil ne connaît pas est un refus de Microsoft,
    jamais une cause devinée : un 403 sans rôle connu n'en dit pas plus."""
    text = reason or ""
    last = _LAST_TRY.split(text)[-1]
    exchange = last != text or "Exchange" in text
    if m := _ROLES.search(last):
        roles = [r.strip() for r in re.split(r"[|,]", m[1]) if r.strip() and r.strip() != "None"]
        listed = roles[0] if len(roles) == 1 else f"l'un de ces rôles : {', '.join(roles[:-1])} ou {roles[-1]}" if roles else ""
        return Cause("le compte d'enquête n'a pas le rôle nécessaire", f"Demandez au client {'le rôle ' if len(roles) == 1 else ''}{listed}." if roles else "Voyez les droits chez le client.")
    return next((said(exchange) for pattern, said in _CAUSES if pattern.search(last)), REFUSED)


# Ce qui n'a pas été lu, dans une phrase : « Les méthodes MFA n'ont pas été lues ».
_UNREAD = {
    "Licences du tenant": ("les licences du client", "lues"), "Compte Entra": ("la fiche du compte", "lue"), "Connexions": ("les connexions", "lues"), "Audit Entra": ("l'audit Entra", "lu"),
    "Connexions de l'audit unifié": ("les connexions de l'audit unifié", "lues"), "Méthodes d'authentification": ("les méthodes MFA", "lues"), "Appareils du compte": ("les appareils du compte", "lus"),
    "Consentements": ("les applications autorisées", "lues"), "Applications": ("les noms des applications", "lus"), "Rôles du compte": ("les rôles du compte", "lus"),
    "Domaines du client": ("les domaines du client", "lus"), "Type de la boîte": ("le type de la boîte", "lu"), "Règles de la boîte": ("les règles de la boîte", "lues"),
    "Transfert de la boîte": ("le transfert de la boîte", "lu"), "Permissions de la boîte": ("les permissions de la boîte", "lues"), "Audit de la boîte": ("les réglages d'audit de la boîte", "lus"),
    "Historique de persistance": ("l'historique de persistance", "lu"), "Effacement des traces": ("l'effacement des traces", "lu"), "État du compte": ("l'état du compte", "lu"),
    "Boîte aux lettres": ("la boîte aux lettres", "lue"), "Activité": ("l'activité pendant l'attaque", "lue"), "Point d'entrée": ("le point d'entrée", "lu"),
    "Sessions cherchées par identifiant": ("les sessions malveillantes", "lues"), "Applications cherchées": ("ce que font les applications", "lu"),
    "Suivi des messages": ("le suivi des messages", "lu"), "Fichiers partagés": ("les accès aux fichiers partagés", "lus"), "Sessions": ("les sessions malveillantes", "lues"),
}


def unread_name(name: str) -> str:
    return _UNREAD.get(name, (name, "lu"))[0]


def not_read(names: list[str], how: str = "", asked: bool = False) -> str:
    """« Les règles de la boîte n'ont pas été lues » ; plusieurs : « N'ont pas été lus : les règles de la boîte, l'audit Entra ». asked : « demandées »."""
    said = [_UNREAD.get(n, (n, "lu")) for n in dict.fromkeys(names)]
    if len(said) > 1:
        return f"N'ont pas été lus{how} : {', '.join(what for what, _ in said)}"
    what, read = said[0]
    read = f"demandé{read[2:]}" if asked else read
    verb = "n'ont" if read.endswith("s") else "n'a"
    return f"{what[0].upper()}{what[1:]} {verb} pas été {read}{how}"


# --- Manques sans jargon --------------------------------------------------------------------------------------------------------

_ISO = r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"
_KEPT = r"Rétention de (\d+) jours(?: \(((?:[^()]|\([^()]*\))*)\))? : "
_CUSTOM = "sauf politique de rétention personnalisée, non lue par l'outil"
_CUSTOM_SAID = "Une durée choisie par le client peut être plus longue : l'outil ne la lit pas."
_GUESTS = r"accès d'invités, anonymes et de comptes sans E5 : \d+ jours seulement"
_OTHERS = r"(\d+) jours pour les autres services que [^:]*: leurs données ne sont disponibles que depuis (\S+)"


def _whose(basis: str | None) -> str:
    """Ce que la durée suppose, quand l'outil ne l'a pas lu ; la licence, elle, ne se dit pas en code."""
    if basis and re.search(r"licences inconnues|plans du compte non lus", basis):
        return " (licences pas lues : durée la plus courte supposée)"
    return f" ({basis})" if basis and basis.startswith("commandes ") else ""


def _kept(m: re.Match) -> str:
    return f"Microsoft garde {m[1]} jours{_whose(m[2])}. Rien avant le {m[3]}"


def _maybe(m: re.Match) -> str:
    return f"Microsoft garde {m[1]} jours{_whose(m[2])}. Avant le {m[3]}, il peut en manquer"


# Phrases écrites par collect.py, et les mêmes sans jargon. Une date y est un signe, remis en clair à la fin.
_DATE = "\ue000\\d+\ue001"
_SAID = [
    (re.compile(rf"{_KEPT}(?:période demandée depuis {_DATE}, )?données disponibles depuis ({_DATE})"), _kept),
    (re.compile(rf"{_KEPT}(?:période demandée depuis|plus ancien partage le) {_DATE}, couverture garantie depuis ({_DATE})"), _maybe),
    (re.compile(_OTHERS), lambda m: f"Teams et les autres services : {m[1]} jours seulement, rien avant le {m[2]}"),
    (re.compile(rf"(?:^| ; ){_GUESTS}"), lambda m: ". " * m[0].startswith(" ; ") + m[0].removeprefix(" ; ").replace("accès", "Accès", 1)),
    (re.compile(rf" ; {re.escape(_CUSTOM)}\.?"), lambda m: f". {_CUSTOM_SAID}"),
    (re.compile(r" ; (?=Teams et les autres services : )"), lambda m: ". "),
    (re.compile(r"API principale en échec : "), lambda m: "Lu au second essai, par Exchange ; premier essai : "),
    (re.compile(r"API principale : (.*?) — repli Search-UnifiedAuditLog retiré par", re.DOTALL),
     lambda m: f"{m[1].rstrip('.')}. Pas de second essai par Exchange : Microsoft a retiré Search-UnifiedAuditLog par"),
    (re.compile(r"API principale : (.*?) — Repli : (?:ExoError: )?", re.DOTALL), lambda m: f"premier essai : {m[1].rstrip('.')} ; second essai, par Exchange : "),
]
_RETIRED = re.compile(r"(a retiré Search-UnifiedAuditLog) par Microsoft")
_TOOL = re.compile(rf"{_KEPT}(?:(?:période demandée depuis|plus ancien partage le) {_ISO}, )?(?:données disponibles|couverture garantie) depuis {_ISO}"
                   rf"|leurs données ne sont disponibles que depuis {_ISO}|(?:^|(?<= ))Du {_ISO} au {_ISO} : |Connexions antérieures à {_ISO}"
                   rf"|Tranches Graph depuis {_ISO} \([^)]*\) ; couverture garantie depuis {_ISO}|tranche {_ISO} → {_ISO}|{_ISO}/{_ISO} \(\d+ résultats\)"
                   rf"|période vide : début {_ISO}, fin {_ISO}")


def plain(text: str):
    """La phrase sans code interne, sans nom de licence ni date technique ; ce que Microsoft a répondu y reste tel quel. Rend un periods.Said : l'écran
    met ses dates à l'heure choisie."""
    from .periods import Said  # periods lit, par account, des modules que lit celui-ci

    dates: list[tuple[str, str]] = []  # (texte écrit, date)

    def sign(shown: str, at: str) -> str:
        dates.append((shown, at))
        return f"\ue000{len(dates) - 1}\ue001"

    def signed(piece: str) -> str:
        """Seules les dates d'une phrase de l'outil : une réponse de Microsoft peut en porter."""
        return _TOOL.sub(lambda m: re.sub(_ISO, lambda d: sign(f"{parse_utc(d[0]):%d/%m/%Y %H:%M} UTC", d[0]), m[0]), piece)
    out, at = "", 0
    for a, b, iso in getattr(text, "dates", ()):
        out += signed(text[at:a]) + sign(text[a:b], iso)
        at = b
    out += signed(text[at:])
    for pattern, said in _SAID:
        out = pattern.sub(said, out)
    out = _RETIRED.sub(r"\1", out)
    shown, places = "", []
    for i, piece in enumerate(re.split("\ue000(\\d+)\ue001", out)):
        if i % 2:
            written, iso = dates[int(piece)]
            if DATE_RE.fullmatch(iso):
                places.append((len(shown), len(shown) + len(written), iso))
            piece = written
        shown += piece
    return Said(shown, places)
