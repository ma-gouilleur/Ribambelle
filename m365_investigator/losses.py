"""Ce que les pages, les exports et les copies disent d'un fichier source illisible ou modifié
.

Un fichier perdu touche un tableau de deux façons : les lignes que la base garde n'ont plus leur
original, et on les compte ; les éléments lus directement dans raw/ manquent, et on nomme le fichier.
Seuls les fichiers utiles au tableau sont nommés.
"""

from __future__ import annotations

import duckdb

from . import account, db, detections, exports, integrity, ms_exports, synthesis
from .case import Case
from .raw_records import Noted

_PERSISTENCE = {"mailbox_rules", "mailbox_forwarding", "mailbox_permissions", "account_mfa", "account_devices", "account_oauth",
                "ual_persistence", "ual_tenant", "entra_audit"}
# Sources dont un tableau lit ses éléments dans raw/ : sans leur fichier, des lignes manquent. Un tableau absent tire
# toutes ses lignes de la base, qui les garde.
ELEMENTS: dict[str, set[str]] = {
    "account_persistance": _PERSISTENCE,
    "account_admin": {"account_roles", "ual_persistence", "ual_tenant", "entra_audit"},
    "account_securite": {"ual_persistence", "ual_tenant", "entra_audit"},
    "timeline": {"ual_persistence", "ual_tenant", "entry_ual", "account_mfa", "account_devices", "account_oauth", "account_user"},
    "entry_mails": {"entry_ual", "entry_trace"},
    "entry_teams": {"entry_ual"},
    "exfiltration_forwarding": {"mailbox_forwarding"},
    "exfiltration_shared": {"shared_ual"},
    "synthesis_devices": {"account_devices"},
    "applications_events": {"ual_persistence", "ual_tenant", "entry_ual"},
}
# Ce que les copies pour LLM portent en plus du tableau, et que les fichiers exportés n'ont pas : les licences et ce que les
# journaux prouvent avec le rapport d'extraction, le bloc « Compte Entra » avec l'onglet Compte.
ENTRA_BLOCK = "account_entra"
COPIED: dict[str, set[str]] = {"extraction": {"account_user", "licenses", "mailbox_audit"}, ENTRA_BLOCK: {"account_user"},
                               **dict.fromkeys(("applications_events", "applications_others"), {"account_apps", "account_oauth", "entra_audit"})}

# Tableaux et onglets dont la copie porte des étiquettes : son en-tête dit les règles non évaluées
#.
FLAGGED = {"sessions", "signins", synthesis.COUNTRIES}
FLAGGED_TABS = {"sessions", "synthese"}


def _source(rel: str) -> str:
    return rel.split("/")[1]


class Losses:
    """Fichiers illisibles et modifiés d'un dossier au moment d'une page, d'un export ou d'une copie.

    noted : ce que le calcul des lignes a lu, et n'a pas pu lire (raw_records.noting_unreadable) ; le contrôle léger
    (présence, taille, date) donne le reste.
    """

    def __init__(self, case: Case, noted: Noted):
        self.case, self.noted = case, noted
        found = integrity.check(case)
        self.broken = {rel: s["reason"] for rel, s in found.items() if s["state"] != "modified"}
        self.broken |= {f["file"]: f["reason"] for f in noted}
        self.changed = {rel for rel, s in found.items() if s["state"] == "modified"}

    def _refs(self, table: str, rows: list[dict]) -> list[set[str]]:
        """Pages d'où vient chaque ligne ; une session ou un échec regroupe celles de ses connexions."""
        if not (self.broken or self.changed) or not rows:
            return []
        return [{ref.partition("#")[0] for ref in refs if ref} for refs in ms_exports.refs_of(self.case, table, rows)]

    def missing(self, table: str, copied: bool = False) -> list[dict]:
        """Fichiers illisibles qui portaient des éléments du tableau, ou de sa copie."""
        sources = ELEMENTS.get(table, set()) | (COPIED.get(table, set()) if copied else set())
        return [{"file": rel, "reason": reason} for rel, reason in sorted(self.broken.items()) if _source(rel) in sources]

    def missing_lines(self, table: str) -> list[str]:
        """Section incomplète d'une page."""
        return [f"Fichier illisible : {f['file']} ({f['reason']}). Des éléments manquent dans ce tableau."
                for f in self.missing(table)]

    def copy_questions(self, table: str) -> list[str]:
        """Copie incomplète : demande de confirmation, puis en-tête."""
        return [f"Fichier illisible : {f['file']} ({f['reason']}). Les éléments qu'il contient manquent dans la copie."
                for f in self.missing(table, copied=True)]

    def original_lines(self, table: str, rows: list[dict]) -> list[str]:
        """Lignes gardées par la base dont l'original ne se lit pas."""
        touched = [pages & set(self.broken) for pages in self._refs(table, rows)]
        n = sum(1 for pages in touched if pages)
        if not n:
            return []
        files = ", ".join(f"{rel} ({self.broken[rel]})" for rel in sorted(set().union(*touched)))
        return [f"{n} {'ligne' if n == 1 else 'lignes'} dont l'original ne se lit pas : {files}."]

    def modified_lines(self, tables: dict[str, list[dict]], read: bool = False, copied: bool = False) -> list[str]:
        """Fichiers modifiés que ces tableaux utilisent, ou leurs copies. read : une page entière, avec tout ce
        qu'elle a lu."""
        used = {rel for table, rows in tables.items() for pages in self._refs(table, rows) for rel in pages}
        sources = set().union(*(ELEMENTS.get(t, set()) | (COPIED.get(t, set()) if copied else set()) for t in tables))
        used |= {rel for rel in self.noted.read if read or _source(rel) in sources}
        return [modified_line(rel) for rel in sorted(used & self.changed)]

    def page_lines(self, table: str, rows: list[dict]) -> list[str]:
        """Bandeau d'une page qui n'a qu'un tableau."""
        return self.original_lines(table, rows) + self.modified_lines({table: rows}, read=True)

    def section_lines(self, table: str, rows: list[dict]) -> list[str]:
        return self.missing_lines(table) + self.original_lines(table, rows)

    def copy_lines(self, table: str, rows: list[dict]) -> list[str]:
        """En-tête d'une copie de tableau."""
        return self.copy_questions(table) + self.original_lines(table, rows) + self.modified_lines({table: rows}, copied=True)

    def export_notices(self, table: str, rows: list[dict]) -> list[str]:
        """Annonces d'un export, les mêmes dans le navigateur et dans la CLI."""
        refs = self._refs(table, rows)
        named = set().union(*refs) if refs else set()
        found = [{"file": rel, "reason": reason} for rel, reason in self.broken.items()
                 if rel in named or _source(rel) in ELEMENTS.get(table, ())]
        return (exports.unreadable_notices(found, [sorted(pages) for pages in refs]) + self._domains_line(rows)
                + self.modified_lines({table: rows}))

    def _domains_line(self, rows: list[dict]) -> list[str]:
        """Une ligne exportée dit « externe » sans la liste des domaines du client, dont le fichier est perdu."""
        if not any(r.get("without_domains") for r in rows) or not (lost := account.domains_lost(self.case)):
            return []
        return [f"Fichier illisible : {lost.rel} ({lost.reason}). Il donne les domaines du client : sans lui, un transfert ou "
                "un accès peut être dit externe à tort."]


def modified_line(rel: str) -> str:
    return f"Fichier modifié depuis la collecte : {rel}. Son contenu n'est peut-être plus celui de Microsoft."


def record_lines(case: Case, ref: str) -> list[str]:
    """Mention de la copie d'un enregistrement dont le fichier a été modifié."""
    rel = ref.partition("#")[0]
    return [modified_line(rel)] if integrity.sources(case).get(rel, {}).get("state") == "modified" else []


# --- Règles non évaluées ------------------------------------------------------

def unevaluated(case: Case) -> str | None:
    """« Règles non évaluées : … », la même phrase dans le bandeau de 2 Sessions et dans les copies pour LLM ; None quand
    toutes l'ont été. Les règles d'une connexion peuvent ne l'être que pour une partie des connexions."""
    try:
        runs = db.query(case, "SELECT rule_id, status, reason FROM detection_runs ORDER BY rule_id")
    except duckdb.CatalogException:
        return None
    if not runs:  # aucune base
        return None
    parts = [f"{detections.rule_text(r['rule_id'])} ({detections.reason_said(r['reason'])})" for r in runs if r["status"] != "evaluated"]
    if why := _signals_unread(case, {r["rule_id"] for r in runs}):
        parts.append(f"{', '.join(map(detections.rule_text, detections.SIGNIN_RULES))} ({why})")
    return f"Règles non évaluées : {' ; '.join(parts)}" if parts else None


def _signals_unread(case: Case, known: set[str]) -> str:
    if not known & set(detections.SIGNIN_RULES):  # base d'une version précédente
        cause = integrity.upgrade_blocked(case)
        return ("la base de ce dossier vient d'une version précédente de l'outil, et n'a pas "
                + (f"pu être mise à jour : {cause}" if cause else "encore été mise à jour"))
    unread = db.unread_signals(case)
    out = []
    if n := sum(unread.pop("ual", {}).values()):
        out.append(f"{n} {'connexion lue' if n == 1 else 'connexions lues'} dans l'audit unifié, qui n'a pas ces informations")
    kept = {page: n for pages in unread.values() for page, n in pages.items()}
    if n := sum(kept.values()):
        lost = integrity.sources(case)
        names = ", ".join(f"{rel} ({lost[rel]['reason']})" if rel in lost else rel for rel in kept)
        out.append(f"{n} {'connexion' if n == 1 else 'connexions'} que la base garde d'un fichier illisible, {names}")
    return " ; ".join(out)


def flagged_lines(case: Case) -> list[str]:
    """Ligne d'en-tête d'une copie qui porte des étiquettes."""
    return [text] if (text := unevaluated(case)) else []
