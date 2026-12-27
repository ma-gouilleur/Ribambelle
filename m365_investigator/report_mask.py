"""Rapport anonymisé : les règles, les codes et les choix « Laisser en clair » des copies pour LLM.

Les lignes sont masquées avant de faire les feuilles, d'après leur colonne, puis chaque cellule est relue, comme dans
tables.table_lines. Les enregistrements Microsoft sont masqués comme « Copier le JSON pour LLM » : ils donnent le JSON brut, les
listes d'une feuille et les mises en forme Microsoft.
"""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import replace

from . import account, applications, calls, details, launches, llm_copies, tables
from .anonymize import AGENT_COLUMNS, DEVICE_LINE_LABELS, FILELESS, FILELESS_LINES, SCHEMAS, Pseudonymizer

FILELESS_LABELS = {label.removesuffix(" : ") for label in FILELESS_LINES}
AGENT_LABELS = {label.removesuffix(" : ") for label in DEVICE_LINE_LABELS}  # leur valeur porte un modèle et une version, jamais un nom
KEPT = ("raw_ref", "n_signins", "session")  # clés d'une ligne qui ne sont jamais écrites, ou n'ont rien à masquer


class Remembering(Pseudonymizer):
    """Pseudonymizer qui retient les textes déjà masqués : le même revient dans l'audit unifié, dans Exfiltration, dans la Timeline
    et dans leur JSON. Un nom, un domaine ou une adresse appris depuis (state) remet tout en question."""

    def __init__(self, *args):
        super().__init__(*args)
        self._told: dict[tuple, str] = {}
        self._as_of: tuple | None = None

    def text(self, text, hosts: bool = True, ips: bool | None = None, device_lines: bool = True, files: bool = True):
        if not isinstance(text, str) or not text:
            return text
        if (now := self.state()) != self._as_of:
            self._told, self._as_of = {}, now
        key = (str(text), hosts, ips, device_lines, files)
        if key not in self._told:
            out = super().text(text, hosts, ips, device_lines, files)
            if self.state() != now:
                return out
            self._told[key] = out
        return self._told[key]


class MaskedRecords:
    """Mêmes lectures que raw_records.RawRecords, enregistrements masqués."""

    def __init__(self, records, ps: Pseudonymizer, apps: Collection[str]):
        """apps : applications.names."""
        self._records, self._ps, self._apps = records, ps, apps
        self._made: dict[str, dict] = {}

    def get(self, ref: str | None) -> dict | None:
        if ref not in self._made:
            record = self._records.get(ref)
            if record is None:
                return None
            self._made[ref] = llm_copies.mask_record(self._ps, record, ref.split("/")[1], self._apps)
        return self._made[ref]

    def lost(self, ref: str | None) -> str | None:
        return self._records.lost(ref)


def _field(ps: Pseudonymizer, label: str | None, text: str) -> str:
    """Valeur d'une information du Détail."""
    if getattr(text, "kind", None):  # champ d'une règle : masqué d'après son type
        return ps.text(ps.field(text), device_lines=False)
    known, files = label not in AGENT_LABELS, label not in FILELESS_LABELS
    return ps.text(ps.text(text, known, device_lines=False, files=files), known, device_lines=False, files=files)


def detail(ps: Pseudonymizer, text: str | None) -> str | None:
    """Détail masqué, et chacune de ses parts : les feuilles en font des colonnes, le PDF y compare les lignes."""
    if not text:
        return text
    shown = ps.text(ps.text(details.map_fields(text, ps.field)))
    # Une coupure faite avant le masque ne se retrouve pas après : le texte entier est masqué à part.
    entire = account.whole_permissions(text)
    whole = None if entire == text else ps.text(ps.text(details.map_fields(details.Detail(entire, details.of(text)), ps.field)))
    parts = [details.Part(p.label, None if p.value is None else _field(ps, p.label, p.value),
                          tuple((name, _field(ps, p.label, v)) for name, v in p.fields),
                          tuple(tuple((name, _field(ps, None, v)) for name, v in item) for item in p.items)) for p in details.of(text)]
    out = details.Detail(shown, [replace(p, label=p.label and ps.text(p.label, device_lines=False)) for p in parts])
    out.whole = whole
    return out


def rows(ps: Pseudonymizer, table: str | None, found: list[dict], columns: list[str]) -> list[dict]:
    """Lignes dont ces colonnes sont masquées ; toute autre clé disparaît, sauf KEPT."""
    columns = [c for c in columns if c not in KEPT]
    first = ps.rows([{c: ps.changes(r[c]) if c == "modified_properties" and isinstance(r.get(c), str) else r.get(c) for c in columns if c != "detail"}
                     for r in found], SCHEMAS.get(table))

    def again(column: str, value):
        if isinstance(value, str):
            return ps.text(value, hosts=column != "user_agent", ips=column not in AGENT_COLUMNS, device_lines=False, files=column not in FILELESS)
        return [again(column, v) for v in value] if isinstance(value, list) else value
    return [{**{c: again(c, v) for c, v in a.items()}, **({"detail": detail(ps, r.get("detail"))} if "detail" in columns else {}),
             **{k: r[k] for k in KEPT if k in r}} for r, a in zip(found, first)]


def section(ps: Pseudonymizer, s):
    """Section du rapport, masquée."""
    from .report import SOURCES  # report importe ce module

    if s.title == SOURCES:  # adresses des sources : rien du client
        return s
    found = s.rows
    if s.table is None:  # le nom d'un site ne se reconnaît pas dans un texte : masqué d'après sa place
        found = [{**r, "value": r["value"].replace(r["address"], applications.masked_address(ps, r["address"]), 1)} if r.get("address") else r for r in found]
        return replace(s, rows=rows(ps, None, found, [c.id for c in s.columns]))
    # Identifiants, comptes et filtres : masqués d'après leur champ, avant d'être réunis en texte (tables.llm_text).
    if s.table == "launches":
        found = [{**r, **launches.flat(r["launch"], tables.status_label, lambda v: ps.token("guid", v))} for r in found]
    elif s.table == "calls":
        found = [{**r, **calls.row(calls.masked(ps, r["call"]))} for r in found]
    out = rows(ps, s.table, found, [*s.shape.screen, *s.shape.technical])
    if s.table == "launches":
        out = [{**r, "launch": {k: o["launch"][k] for k in ("label", "outcome", "requested", "period", "missing", "asks_microsoft")}} for r, o in zip(out, found)]
    return replace(s, rows=out)


def masked(report, ps: Pseudonymizer):
    """Vue du rapport où tout est masqué (report.View)."""
    from .report import View  # report importe ce module

    keep = [tables.KIND_LABELS[k] for k in tables.KIND_LABELS if k in ps.keep]
    hidden = [tables.KIND_LABELS[k] for k in tables.KIND_LABELS if k not in ps.keep]
    first = []
    for name, value in report.first_page():
        kind = {"Domaine": "domain", "Compte": "email"}.get(name)
        first.append((name, ps.token(kind, value) if kind else value if name in ("Tableaux sans aucune ligne", "Fuites") else ps.text(value)))
        if name == "Niveau":
            first += [("Masqué", ", ".join(hidden) or "rien"), ("Laissé en clair", ", ".join(keep) or "rien"),
                      ("Peuvent rester en clair", tables.may_stay_clear(ps.keep))]
    logs = [section(ps, s) for s in report.logs]
    same = {id(a): b for a, b in zip(report.logs, logs)}
    sections = [same.get(id(s)) or section(ps, s) for s in report.sections]
    said = "\n".join(str(v) for s in sections for r in s.rows for v in r.values()) + "\n".join(str(v) for _, v in first)
    at = next(i for i, (name, _) in enumerate(first) if name == "Compte") + 1
    first[at:at] = [("Adresses du compte", line) for line in tables.same_account(report.case, ps, said)]
    return View(report.case, report.level, first, logs, sections,
                section(ps, report.activity) if report.activity else None, MaskedRecords(report.records, ps, applications.names(report.case)))
