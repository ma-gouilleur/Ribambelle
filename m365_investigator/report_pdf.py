"""Fichier PDF d'un rapport du dossier.

Une page HTML sans script, dont tout texte est échappé, imprimée par le navigateur du poste sans fenêtre ni réseau. Les lignes
identiques y sont regroupées, avec leur nombre et leurs heures ; sous une ligne regroupée, chaque fichier ou objet de mail distinct
est nommé. La comparaison porte sur les parts du Détail, jamais sur son texte : un objet choisi par l'attaquant peut y imiter un
libellé.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from collections import Counter
from dataclasses import dataclass
from functools import partial
from html import escape
from pathlib import Path

from . import activity_parsers as parsers
from . import countries, details, detections, exports, llm_copies, words
from .account import whole_permissions
from .sheets import Column, _date

BROWSERS = tuple(Path(os.environ.get(var) or "C:/") / rel for var in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")
                 for rel in ("Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe"))
WAIT = 300  # secondes laissées au navigateur : 391 pages en ont pris 50
PREFIX = "m365-rapport-"
EXCEL = "Choisir Excel, qui fonctionne sans {}."
NO_BROWSER = f"Ni Edge ni Chrome sur ce poste : le PDF ne peut pas être créé. {EXCEL.format('eux')}"
FAILED = "Le PDF n'a pas pu être créé : {}. " + EXCEL.format("lui")


class PdfError(Exception):
    """PDF impossible ; le message est montré à l'utilisateur."""


# --- Lignes regroupées --------------------------------------------------------------------------------------------------------

@dataclass
class Line:
    """Ligne d'une section : ses cellules, le nombre de lignes qu'elle réunit, et le texte écrit dessous."""
    cells: list[str]
    count: int = 1
    objects: str = ""


@dataclass(frozen=True)
class Named:
    """Ce qu'un événement nomme : parts du Détail qui ne comptent pas dans la comparaison. name, folder, site : leurs libellés ;
    items : liste dont chaque élément en nomme un ; silent : ce qui n'est même pas donné sous la ligne, l'Excel l'a."""
    ignored: tuple[str, ...]
    name: str | None = None
    items: str | None = None
    silent: tuple[str, ...] = ()


_FILE = Named(("Fichier", "Dossier", "Site"), "Fichier")
_MAIL = Named(("Objet", "Message-ID", "Dossier"), "Objet")
_FAMILIES = {
    **dict.fromkeys((parsers._file, parsers._file_sync, parsers._copy, parsers._link_used, parsers._sharing), _FILE),
    **dict.fromkeys((parsers._send, parsers._create_or_update), _MAIL),
    parsers._mail_items_accessed: Named(("Opérations agrégées",), items="Messages"),
    parsers._delete_or_move: Named(("Dossier",), items="Éléments"),
    parsers._message_bind: Named(("Message",), items="Message"),
    parsers._attachment_access: Named((), items="Pièce jointe ouverte"),
    parsers._teams: Named(("Message",), silent=("Messages",)), parsers._teams_link: Named(("Message",)),
}


def _family(operation: str | None) -> Named:
    parser = parsers.PARSERS.get(operation or "")
    return _FAMILIES.get(parser.func if isinstance(parser, partial) else parser, Named(()))


Place = tuple[str, str, str]  # (nom, dossier, site)


def _split(operation: str | None, detail: str | None) -> tuple[list[details.Part], list[Place]]:
    """(parts comparées, ce que l'événement nomme)."""
    family, kept, own, places = _family(operation), [], {}, []
    for part in details.of(detail):
        if part.label == family.items and (part.items or part.fields):
            for item in part.items or (part.fields,):
                f = dict(item)
                name = f.get("Objet") or f.get("Élément") or f.get("Message") or ("" if family.items == "Pièce jointe ouverte" else "sans objet")
                places.append((name, f.get("Dossier") or "", ""))
        elif part.label in family.silent:
            continue
        elif part.label in family.ignored and part.value is not None:
            own[part.label] = part.value
        else:
            kept.append(part)
    if family.name and own.keys() - {"Message-ID"}:
        places.append((own.get(family.name) or "sans nom", own.get("Dossier") or "", own.get("Site") or ""))
    elif own.get("Dossier"):  # dossier d'origine d'un déplacement : celui de ses éléments sans dossier
        places = [(name, folder or own["Dossier"], site) for name, folder, site in places]
    return kept, places


def _part_text(part: details.Part) -> str:
    head = part.label or ""
    if part.value is not None:
        return f"{head} : {part.value}" if head else str(part.value)
    inner = ["  " + (f"{name} : {v}" if name else str(v)) for name, v in part.fields]
    inner += ["  " + " — ".join(f"{name} : {v}" if name else str(v) for name, v in item) for item in part.items]
    return "\n".join([head, *inner] if head else inner)


def number(n: int) -> str:
    return f"{n:,}".replace(",", " ")


def _listed(places: list[Place]) -> str:
    """Chaque élément distinct et son nombre, réunis par dossier."""
    counted, by_place = Counter(places), {}
    for (name, folder, site), n in counted.items():
        by_place.setdefault((folder, site), []).append(f"{name} ({number(n)})")
    lines = [f"{' — '.join(filter(None, where))} : {' · '.join(names)}" if any(where) else " · ".join(names) for where, names in by_place.items()]
    return "\n".join([_distinct(len(counted)) + " :", *lines])


def _distinct(n: int) -> str:
    return f"{number(n)} {'élément distinct' if n == 1 else 'éléments distincts'}"


# Colonnes comparées de chaque tableau, en plus des parts du Détail. session : la session de l'événement, même quand la section ne
# la montre pas. Une colonne de l'écran qui n'y est pas donne ses valeurs distinctes.
_EVENT = ("operation", "actor", "ip", "session", "malicious", "attribution")
_COMPARED: dict[str, tuple[str, ...]] = {
    "activity": ("operation", "upn", "ip", "session_id", "attribution"),
    "entra_audit": ("activity", "category", "service", "initiated_by", "ip", "target_details", "result", "modified_properties", "attribution"),
    **{f"account_{name}": (*_EVENT, "category", "photo") for name in ("persistance", "admin", "propagation", "securite")},
    **{f"exfiltration_{name}": _EVENT for name in ("mails_read", "mails_sent", "files", "sharing", "teams", "ediscovery", "forms", "shared")},
    "timeline": (*_EVENT, "session_key"),
    "entry_mails": ("kind", "ip", "sender", "trace_status", "note", "attribution"),
    "entry_teams": ("ip", "conversation", "members", "attribution"),
    "entry_audit": ("activity", "category", "result", "initiated_by", "ip", "targets", "attribution"),
}
_TIME = {"entry_mails": "read_ts_utc"}
_HIDDEN = {"message_id", "session_key"}  # identifiants : ils sont dans l'Excel
_MESSAGE = ("subject", "folder", "received_ts_utc")  # Mails lus : ce que la comparaison ignore
UNIFIED = "Audit unifié"
CHANGES = {"verified": "constaté dans le journal d'audit", "unverified": "non vérifié"}  # labels.js, CHANGE_LABELS


def _text(table: str | None, column: Column, row: dict) -> str:
    """Valeur d'une cellule, entière, écrite comme dans l'Excel. Les deux noms d'une opération, qui y ont chacun leur colonne, sont ici dans la même."""
    if column.id.endswith(words.FRENCH):
        name = row.get(column.id.removesuffix(words.FRENCH))
        return words.both(name) if name else ""
    value = row.get(column.id)
    if value is None or value == "" or value == []:
        return ""
    if column.id == "flags":
        value = detections.shown(value)
    if column.kind == "country":
        return countries.display(value, row.get("n_signins")) or ""
    if column.kind == "date" and (at := _date(value)) is not None:
        return f"{at:%Y-%m-%d %H:%M:%S}"
    if isinstance(value, (list, tuple)):
        return ", ".join(str((column.codes or {}).get(v, v)) for v in value)
    if isinstance(value, bool) or column.codes and value in column.codes:
        return str((column.codes or {}).get(value, "oui" if value is True else "non" if value is False else value))
    return str(value)


def _same(value):
    return tuple(value) if isinstance(value, list) else value


def _key(table: str, row: dict) -> tuple[tuple, list[Place]]:
    if table == "signins":
        return tuple(_same(row.get(c)) for c in llm_copies.GROUP_BY), []
    kept, places = _split(row.get("operation"), row.get("detail")) if "detail" in row else ([], [])
    if table == "entry_mails":
        places = [(row.get("subject") or "sans objet", row.get("folder") or "", "")]
    return (*(_same(row.get(c)) for c in _COMPARED[table]), tuple(kept)), places


def table(section) -> tuple[list[str], list[Line]]:
    """(en-têtes, lignes) d'une section du rapport."""
    if section.table is None:
        return [c.header for c in section.columns], [Line([_text(None, c, r) for c in section.columns]) for r in section.rows]
    name = section.table
    columns = [c for c in exports.screen_columns(name, section.shape) if c.id not in _HIDDEN and not words.is_operation(name, c.id)]
    if name != "signins" and name not in _COMPARED:
        return [c.header for c in columns], [Line([_text(name, c, r) for c in columns]) for r in section.rows]
    time_ = _TIME.get(name, "ts_utc")
    columns = [c for c in columns if c.id != time_]
    if name == "timeline":  # deux lignes que seul leur auteur sépare doivent se distinguer
        columns.append(Column("actor", "Par"))
    groups: dict[tuple, list[dict]] = {}
    named: dict[tuple, list[Place]] = {}
    for row in section.rows:
        if name == "signins" and "flags" not in section.shape.screen:
            row = {**row, "flags": None}
        key, places = _key(name, row)
        groups.setdefault(key, []).append(row)
        named.setdefault(key, []).extend(places)
    when = Column(time_, "", "date")
    lines = []
    for key, found in groups.items():
        times = sorted(filter(None, (_text(name, when, r) for r in found)))
        head = [number(len(found)), times[0] if times else "", times[-1] if len(found) > 1 and times else ""]
        single, places = len(found) == 1, named[key]
        cells = [_cell(name, c, found, single, key) for c in columns]
        objects = "" if single or not places else (f"{_distinct(len(set(places)))} : voir « {UNIFIED} »." if name == "timeline" else _listed(places))
        lines.append((times[0] if times else "", Line([*head, *cells], len(found), objects)))
    return ["Nombre", "Première heure", "Dernière heure", *(c.header for c in columns)], [line for _, line in sorted(lines, key=lambda x: x[0])]


def _cell(name: str, column: Column, found: list[dict], single: bool, key: tuple) -> str:
    if column.id == "detail":
        said = found[0].get("detail")
        return (getattr(said, "whole", None) or whole_permissions(said)) if single else "\n".join(_part_text(p) for p in key[-1])
    values = list(dict.fromkeys(_text(name, column, r) for r in found))
    if len(values) > 1 and name == "entry_mails" and column.id in _MESSAGE:
        return "dates différentes" if column.kind == "date" else "voir dessous"
    return "\n".join(filter(None, values))


# --- Page HTML --------------------------------------------------------------------------------------------------------------

_CSS = """
@page { size: A4 landscape; margin: 11mm 9mm 13mm; @bottom-right { content: "Page " counter(page) " / " counter(pages); font: 7pt "Segoe UI", sans-serif; color: #555; } }
* { box-sizing: border-box; }
body { margin: 0; font: 6.5pt/1.35 "Segoe UI", Arial, sans-serif; color: #1a1a1a; }
h1 { font-size: 17pt; margin: 0 0 5mm; }
h2 { font-size: 11pt; margin: 7mm 0 2mm; break-after: avoid; }
h3 { font-size: 8.5pt; margin: 4mm 0 1mm; break-after: avoid; }
p { margin: 0 0 2mm; }
.cover { break-after: page; font-size: 9pt; }
.cover ol { columns: 2; padding-left: 0; list-style: none; }
.cover a { color: inherit; text-decoration: none; }
table { border-collapse: collapse; width: 100%; table-layout: fixed; }
thead { display: table-header-group; }
th, td { border: .3pt solid #b5b5b5; padding: .6mm 1mm; text-align: left; vertical-align: top; white-space: pre-wrap; overflow-wrap: anywhere; }
th { background: #ececec; font-weight: 600; }
tr { break-inside: avoid; }
tr.objects { break-inside: auto; }
tr.objects td { background: #f7f7f7; padding-left: 6mm; }
.kv th { width: 45mm; }
.kv tr { break-inside: auto; }
.cover .kv th { width: 60mm; }
"""
_POLICY = "default-src 'none'; style-src 'unsafe-inline'"
_ROOM = 215  # caractères d'une ligne de la page


def _usual(lengths: list[int]) -> int:
    """Longueur que quatre valeurs sur cinq ne dépassent pas ; une cellule vide ne dit rien de sa colonne."""
    known = sorted(n for n in lengths if n)
    return known[int(len(known) * 0.8)] if known else 0


def _widths(headers: list[str], lines: list[Line]) -> str:
    """Largeur de chaque colonne : d'abord ses mots entiers, en-tête compris, puis ce qui reste d'après la longueur de ses valeurs."""
    least, wanted = [], []
    for i, header in enumerate(headers):
        cells = [line.cells[i] for line in lines[:2000]]
        word = _usual([max(map(len, c.split()), default=0) for c in cells])
        least.append(max(*(len(w) + 1 for w in header.split()), min(word, 16)) + 2)
        wanted.append(max(0, min(_usual([max(map(len, c.split("\n"))) for c in cells]), 70) + 2 - least[-1]))
    spare = max(0, _ROOM - sum(least))
    share = spare / sum(wanted) if sum(wanted) else 0
    out = [a + b * share for a, b in zip(least, wanted)]
    return "".join(f'<col style="width:{100 * w / sum(out):.2f}%">' for w in out)


def _table_html(headers: list[str], lines: list[Line]) -> str:
    body = []
    for line in lines:
        body.append("<tr>" + "".join(f"<td>{escape(c)}</td>" for c in line.cells) + "</tr>")
        if line.objects:
            body.append(f'<tr class="objects"><td colspan="{len(headers)}">{escape(line.objects)}</td></tr>')
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    return f"<table><colgroup>{_widths(headers, lines)}</colgroup><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def _pairs_html(pairs: list[tuple[str, str]]) -> str:
    return '<table class="kv"><tbody>' + "".join(f"<tr><th>{escape(k)}</th><td>{escape(v)}</td></tr>" for k, v in pairs) + "</tbody></table>"


def _launches_html(section) -> str:
    """Un bloc par lancement, avec ce que l'écran montre une fois déplié : connexion, permissions, résultats, recherches, envois."""
    columns, out = exports.screen_columns("launches", section.shape), []
    for row in section.rows:
        texts = {c.id: (c.header, _text("launches", c, row)) for c in columns}
        launch, (header, said) = row["launch"], texts["changes"]
        code = said.split("\n")[0].partition(" — ")[0]
        texts["changes"] = (header, CHANGES.get(code, code) + said[len(code):])
        if launch["asks_microsoft"] and not texts["account"][1]:
            texts["account"] = (texts["account"][0], "non disponible")
        end = f" → {texts['finished_utc'][1]}" if texts["finished_utc"][1] else ""
        pairs = [texts[c] for c in ("outcome", "reason")]
        if launch["requested"]:
            pairs.append(("Sources demandées", ", ".join(launch["requested"])))
        if launch["period"]:
            pairs.append(("Période", " → ".join(launch["period"][k] for k in ("from_utc", "to_utc"))))
        pairs += [texts[c.id] for c in columns if c.id not in ("started_utc", "finished_utc", "task", "outcome", "reason")]
        if "calls" in launch["missing"]:
            pairs.append(("Détail des appels", "non enregistré à ce lancement"))
        out.append(f"<h3>{escape(texts['started_utc'][1] + end)} — {escape(launch['label'])}</h3>{_pairs_html([p for p in pairs if p[1]])}")
    return "".join(out)


def html(view) -> str:
    """Page à imprimer d'une vue du rapport (report.View)."""
    title = f"Rapport du dossier {view.case.info.case_id}"
    when = Column("value", "", "date")
    pairs = [(name, _text(None, when, {"value": value})) for name, value in view.first]
    merged: dict[str, list[str]] = {}
    for name, value in pairs:
        merged.setdefault(name, []).append(value)
    contents = "".join(f'<li><a href="#s{n}">{n}. {escape(s.title)}</a></li>' for n, s in enumerate(view.sections, 1))
    parts = [f'<div class="cover"><h1>{escape(title)}</h1>{_pairs_html([(k, chr(10).join(v)) for k, v in merged.items()])}'
             + (f"<h2>Sommaire</h2><ol>{contents}</ol><p>Toutes les heures sont en UTC.</p>" if contents else "") + "</div>"]
    for n, s in enumerate(view.sections, 1):
        body = _launches_html(s) if s.table == "launches" else _table_html(*table(s))
        parts.append(f'<h2 id="s{n}">{n}. {escape(s.title)}</h2>{f"<p>{escape(s.note)}</p>" if s.note else ""}{body}')
    return (f'<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="{_POLICY}">'
            f"<title>{escape(title)}</title><style>{_CSS}</style></head><body>{''.join(parts)}</body></html>")


# --- Impression ----------------------------------------------------------------------------------------------------------------------------

def browser() -> Path | None:
    return next((p for p in BROWSERS if p.is_file()), None)


def command(exe: Path, folder: Path, page: Path, pdf: Path) -> list[str]:
    """Navigateur sans fenêtre, au profil jetable. Tout ce qu'il demanderait au réseau part vers un relais qui n'existe pas."""
    return [str(exe), "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions",
            "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-default-apps",
            "--proxy-server=http://127.0.0.1:9", "--proxy-bypass-list=<-loopback>", "--host-resolver-rules=MAP * ~NOTFOUND",
            f"--user-data-dir={folder / 'profil'}", "--no-pdf-header-footer", f"--print-to-pdf={pdf}", page.as_uri()]


def _stop(process: subprocess.Popen) -> None:
    """Arrête le navigateur et les processus qu'il a lancés."""
    if process.poll() is None:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True, check=False)
    if process.poll() is None:
        process.kill()
    process.wait(10)


def _remove(folder: Path) -> None:
    """Supprime le répertoire temporaire ; le navigateur, à peine fini, peut encore tenir un fichier de son profil."""
    for _ in range(50):
        shutil.rmtree(folder, ignore_errors=True)
        if not folder.exists():
            return
        time.sleep(0.2)


def print_pdf(text: str) -> bytes:
    """PDF d'une page HTML ; PdfError s'il ne peut pas être fait."""
    if (exe := browser()) is None:
        raise PdfError(NO_BROWSER)
    folder = Path(tempfile.mkdtemp(prefix=PREFIX))
    try:
        page, pdf = folder / "rapport.html", folder / "rapport.pdf"
        page.write_text(text, encoding="utf-8", errors="replace")
        process = subprocess.Popen(command(exe, folder, page, pdf), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            process.wait(WAIT)
        except subprocess.TimeoutExpired:
            raise PdfError(FAILED.format("le navigateur n'a pas répondu")) from None
        finally:
            _stop(process)
        body = pdf.read_bytes() if pdf.exists() else b""
        if not body.startswith(b"%PDF"):
            raise PdfError(FAILED.format("le navigateur n'a rien rendu"))
        return body
    except OSError as exc:
        raise PdfError(FAILED.format(f"{type(exc).__name__}")) from None
    finally:
        _remove(folder)

