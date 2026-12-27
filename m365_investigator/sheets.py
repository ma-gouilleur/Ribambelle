"""Écriture d'une feuille d'export en CSV ou en .xlsx.

Le CSV garde la valeur exacte, pour un script. Le .xlsx est fait pour être lu dans
Excel : dates, libellés, en-tête figé, filtres ; un texte n'y devient jamais une formule.
"""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from datetime import datetime

from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Alignment, Font
from openpyxl.utils import get_column_letter

from . import countries
from .timeutil import parse_utc

MAX_CELL = 32767  # unités UTF-16 d'une cellule Excel
MAX_ROWS = 1_048_576
DATE_FORMAT = "yyyy-mm-dd hh:mm:ss"
# Caractères qu'un fichier .xlsx ne peut pas contenir : contrôles, demi-codets isolés, U+FFFE et U+FFFF.
_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_FORMULA = ("=", "+", "-", "@")


class SheetError(ValueError):
    """Export impossible dans ce type de fichier ; le message est montré à l'utilisateur."""


@dataclass(frozen=True)
class Column:
    id: str  # unique dans la feuille ; nom de la colonne en CSV outil
    header: str
    kind: str = "text"  # text, date, country, json
    codes: dict | None = None  # libellé de chaque code, en .xlsx outil


@dataclass
class Sheet:
    title: str
    columns: list[Column]
    rows: list[dict] = field(default_factory=list)  # {id de colonne: valeur}


def csv_value(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        return ", ".join(csv_value(v) for v in value)
    return str(value)


def csv_bytes(sheet: Sheet, delimiter: str, header: str = "id") -> bytes:
    """CSV en UTF-8 avec BOM. header : « id » (noms stables) ou « header » (en-têtes Microsoft)."""
    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=delimiter, lineterminator="\r\n")
    writer.writerow([getattr(c, header) for c in sheet.columns])
    for row in sheet.rows:
        writer.writerow([csv_value(row.get(c.id)) for c in sheet.columns])
    return ("\ufeff" + buf.getvalue()).encode("utf-8", "replace")


def excel_text(text: str) -> str:
    """Texte accepté par Excel : caractères interdits remplacés, longueur limitée avec une mention."""
    text = _ILLEGAL.sub("\ufffd", text.replace("\r\n", "\n").replace("\r", "\n"))
    data = text.encode("utf-16-le")
    if len(data) // 2 <= MAX_CELL:
        return text
    mention = f"… [coupé : {len(text)} caractères au total, valeur entière dans l'export CSV]"
    return data[: (MAX_CELL - len(mention)) * 2].decode("utf-16-le", "ignore") + mention


def _date(value) -> datetime | None:
    try:
        return parse_utc(str(value)).replace(tzinfo=None)
    except ValueError:
        return None


def _shown(column: Column, value):
    """Valeur d'une cellule .xlsx : date, nombre ou texte ; None pour une cellule vide."""
    if value is None or value == "" or value == []:
        return None
    if column.kind == "date" and (date := _date(value)) is not None and date.year >= 1900:
        return date
    if isinstance(value, bool):
        return column.codes.get(value, "oui" if value else "non") if column.codes else "oui" if value else "non"
    if isinstance(value, (list, tuple)):
        return excel_text(", ".join(str(_shown(column, v)) for v in value))
    if column.codes and value in column.codes:
        return column.codes[value]
    if isinstance(value, (int, float)) and abs(value) < 10**15:
        return value
    text = str(value)
    return excel_text(countries.display(text) if column.kind == "country" else text)


def _title(text: str, used: set[str]) -> str:
    base = re.sub(r"[\[\]:*?/\\]", " ", text)[:31].strip("' ") or "Export"
    name, n = base, 2
    while name.lower() in used:
        name, n = f"{base[:27]} ({n})", n + 1
    used.add(name.lower())
    return name


def xlsx_bytes(sheets: list[Sheet]) -> bytes:
    book = Workbook(write_only=True)
    used: set[str] = set()
    for sheet in sheets:
        if len(sheet.rows) >= MAX_ROWS:
            raise SheetError(f"{len(sheet.rows)} lignes : plus qu'une feuille Excel n'en contient. Choisir le CSV.")
        _write(book.create_sheet(_title(sheet.title, used)), sheet)
    buf = io.BytesIO()
    book.save(buf)
    return buf.getvalue()


def _write(ws, sheet: Sheet) -> None:
    styles = {}
    for name, args in {"text": {}, "quoted": {"quotePrefix": True}, "date": {"number_format": DATE_FORMAT},
                       "head": {"font": Font(bold=True)}}.items():
        cell = WriteOnlyCell(ws)
        cell.alignment = Alignment(wrap_text=True, vertical="top")
        for attr, value in args.items():
            setattr(cell, attr, value)
        styles[name] = cell._style

    def make(value, style=None):
        if value is None:
            return None
        cell = WriteOnlyCell(ws)
        if isinstance(value, str):
            # Type posé à la main : openpyxl ferait une formule de « = », une erreur de « #N/A ».
            cell._value, cell.data_type = value, "s"
            cell._style = styles[style or ("quoted" if value.startswith(_FORMULA) else "text")]
        else:
            cell.value = value
            cell._style = styles["date" if isinstance(value, datetime) else "text"]
        return cell

    shown = [[_shown(c, row.get(c.id)) for c in sheet.columns] for row in sheet.rows]
    widths = []
    for i, column in enumerate(sheet.columns):
        longest = max((max(map(len, str(r[i]).split("\n"))) for r in shown[:500] if r[i] is not None), default=0)
        widths.append(min(max(len(column.header) + 4, longest + 2, 8), 60))
        ws.column_dimensions[get_column_letter(i + 1)].width = widths[-1]
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(sheet.columns))}{len(shown) + 1}"
    ws.append([make(excel_text(c.header), "head") for c in sheet.columns])
    for n, row in enumerate(shown, start=2):
        # Hauteur posée d'après les autres colonnes : le JSON brut, replié, n'étire pas la ligne.
        lines = max((sum(len(part) // widths[i] + 1 for part in value.split("\n"))
                     for i, value in enumerate(row) if isinstance(value, str) and sheet.columns[i].kind != "json"),
                    default=1)
        ws.row_dimensions[n].height = min(15 * lines, 409)
        ws.append([make(v) for v in row])
