"""Ce qui manque à un rapport du dossier : une phrase par cas.

Les lectures et les recherches viennent du calcul de « Que récupérer ? » (periods.gaps) ;
s'y ajoutent les fichiers, les journaux et les applications. Une ligne que l'analyste n'a pas demandée à la collecte est un manque ; une
extraction jamais lancée n'en est pas un.
"""

from __future__ import annotations

from collections.abc import Collection

from . import applications, calls, db, geo_online, integrity, journals, notices, periods, words
from .case import Case
from .config import Config
from .losses import Losses, modified_line
from .raw_records import Noted
from .timeutil import parse_utc, utcnow

NOTHING = "Rien ne manque."
KEPT = "Ce que Microsoft n'avait plus"  # à part, avec les mêmes phrases


def _files(case: Case, cfg: Config, noted: Noted) -> list[str]:
    """Fichiers du dossier illisibles ou modifiés, base qui n'est pas à jour. noted : ce que la lecture du rapport a rencontré."""
    lost = Losses(case, noted)
    out = [f"Fichier de l'outil illisible : {p['file']} ({p['reason']}). Ce qu'il contient manque." for p in case.tool_problems()]
    if integrity.stale(case):
        out.append(integrity.STALE_TEXT)
    elif db.outdated(case):
        cause = integrity.upgrade_blocked(case, cfg)
        out.append("La base de ce dossier vient d'une version précédente de l'outil" + (f", et n'a pas pu être mise à jour : {cause}." if cause else "."))
    broken = {**lost.broken, **dict(geo_online.unreadable_files(case))}
    out += [f"Fichier illisible : {rel} ({reason}). Des éléments, ou leur enregistrement d'origine, manquent." for rel, reason in sorted(broken.items())]
    return out + [modified_line(rel) for rel in sorted(lost.changed)]


def lines(case: Case, cfg: Config, noted: Noted, shown: Collection[str]) -> tuple[list[str], list[str]]:
    """(tous les manques, sauf ceux du détail des appels ; ce que Microsoft n'avait plus), sans jargon. noted : ce que la lecture du rapport a rencontré ; shown : événements de l'audit unifié du
    rapport."""
    found = periods.gaps(periods.Periods(case, cfg, utcnow()))
    unread, kept = applications.gap_lines(case, shown)
    # Les mêmes phrases qu'à l'écran, sans lien ; la réponse de Microsoft y reste citée.
    missing = [*(notices.quoted(n) for n in notices.of_gaps(g for g in found if g.filed and not g.limits)), *unread, *_files(case, cfg, noted), *notices.of_journals(case)]
    kept = [*(g.text for g in found if g.filed and g.limits), *kept]
    return [words.plain(t) for t in {str(t): t for t in missing}.values()], [words.plain(t) for t in {str(t): t for t in kept}.values()]


def call_lines(case: Case, launched: list[dict]) -> list[str]:
    """Lancements dont le détail des appels n'a pas été enregistré, est incomplet ou est illisible."""
    out = []
    for launch in launched:
        if launch["task"] not in calls.TASKS or launch["nothing_sent"]:
            continue
        head = f"{launch['label']} du {parse_utc(launch['started_utc']):%d/%m/%Y %H:%M}"
        log = case.read_log(launch["log"]) if launch["log"] else None
        found = calls.read(case, log) if log else {"recorded": False, "incomplete": None, "unreadable": None}
        if not found["recorded"]:
            out.append(f"{head} : détail des appels non enregistré à ce lancement.")
        if found["incomplete"]:
            out.append(f"{head} : {found['incomplete'][0].lower()}{found['incomplete'][1:]}")
        if found["unreadable"]:
            out.append(f"{head} : détail des appels illisible ({found['unreadable']}).")
    return out
