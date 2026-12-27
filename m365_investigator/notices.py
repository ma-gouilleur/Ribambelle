"""Ce qu'un avertissement dit : ce qui manque, ce que cela change, et où aller.

Les phrases de l'outil sont écrites par les modules qui savent ; elles sont récrites ici, à l'affichage. Rien n'est changé dans le dossier. Une phrase n'a ni
code d'erreur, ni chemin de fichier, ni nom interne : ils sont dans detail, avec la réponse de Microsoft.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from . import entry, journals, lines, words
from .case import Case
from .details import Dated
from .periods import Said, filed, for_screen

LOST, WITHOUT_ORIGINAL, MODIFIED = "lost", "original", "modified"
TO_FILES, TO_JOURNALS = ("fichiers", "Voir Fichiers du dossier"), ("journaux", "Voir Journaux actifs")


@dataclass(frozen=True)
class Notice:
    """text : la phrase ; link : (page, mots du lien) ; detail : ce qui ne se lit pas d'abord, sous name ; files : [(fichier, motif, sorte)]."""
    text: str
    link: tuple[str, str] | None = None
    detail: tuple[str, ...] = ()
    name: str = "Voir le détail"
    files: tuple[tuple[str, str, str], ...] = field(default=())

    def as_dict(self) -> dict:
        return {**for_screen(self.text), "link": self.link and {"to": self.link[0], "text": self.link[1]}, "detail": [for_screen(t) for t in self.detail], "detail_name": self.name, "files": [list(f) for f in self.files]}


def _many(n: int, one: str, more: str) -> str:
    return f"{n} {more if n > 1 else one}"


def _cap(text: str) -> str:
    return Said(text[:1].upper() + text[1:], getattr(text, "dates", ()))


def _listed(names: list[str]) -> str:
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} et {names[-1]}"


# --- Fichiers abîmés ----------------------------------------------------------------------------------------------------------------------------------

_LOST = re.compile(r"Fichier illisible : (raw/\S+|\S+\.json\S*) \((.*?)\)\. (?:Des éléments|Les éléments).*", re.DOTALL)
_ORIGINAL = re.compile(r"(\d+) lignes? dont l'original ne se lit pas : (.*)\.", re.DOTALL)
_ONE = re.compile(r"(\S+) \(([^()]*(?:\([^()]*\)[^()]*)*)\)")
_MODIFIED = re.compile(r"Fichier modifié depuis la collecte : (\S+)\. Son contenu.*", re.DOTALL)


def _files(texts: list[str]) -> tuple[list[tuple[str, str, str]], int, list[str]]:
    """([(fichier, motif, sorte)], lignes affichées sans leur original, les autres phrases)."""
    found, rows, others = {}, 0, []
    for text in texts:
        if m := _LOST.fullmatch(text):
            found[(m[1], LOST)] = m[2]
        elif m := _ORIGINAL.fullmatch(text):
            rows += int(m[1])
            for rel, why in _ONE.findall(m[2]):
                found[(rel, WITHOUT_ORIGINAL)] = why
        elif m := _MODIFIED.fullmatch(text):
            found[(m[1], MODIFIED)] = "modifié depuis la collecte"
        else:
            others.append(text)
    return [(rel, why, kind) for (rel, kind), why in found.items()], rows, others


def _files_notice(found: list[tuple[str, str, str]], rows: int) -> list[Notice]:
    if not found:
        return []
    broken, changed = {f[0] for f in found if f[2] != MODIFIED}, {f[0] for f in found if f[2] == MODIFIED}
    said = []
    if broken:
        what = [*(["des éléments manquent ici"] if any(f[2] == LOST for f in found) else []), *([f"{_many(rows, 'ligne est affichée', 'lignes sont affichées')} sans {'leur' if rows > 1 else 'son'} enregistrement d'origine"] if rows else [])]
        said.append(f"{_cap(' et '.join(what))} : {_many(len(broken), 'fichier du dossier est abîmé', 'fichiers du dossier sont abîmés')}.")
    if changed:
        said.append(f"{_many(len(changed), 'fichier du dossier a été modifié', 'fichiers du dossier ont été modifiés')} depuis la collecte : {'son' if len(changed) == 1 else 'leur'} contenu n'est peut-être plus celui de Microsoft.")
    return [Notice(" ".join(said), TO_FILES, files=tuple(found))]


def each_file(found: Iterable[Iterable[str]]) -> list[Notice]:
    """Synthèse : chaque fichier abîmé une seule fois, quel que soit le nombre de pages qui en dépendent."""
    kinds: dict[str, set[str]] = {}
    for rel, _, kind in found:
        kinds.setdefault(rel, set()).add(kind)
    out = []
    for rel, mine in kinds.items():
        name = words.mots()["fichiers_de"].get(rel.split("/")[1] if rel.startswith("raw/") else "", "")
        what = f"Un fichier « {name} »" if name else "Un fichier du dossier"
        out.append(Notice(f"{what} est abîmé : des éléments, ou leur enregistrement d'origine, manquent." if mine - {MODIFIED}
                          else f"{what} a été modifié depuis la collecte : son contenu n'est peut-être plus celui de Microsoft.", TO_FILES))
    return out


# --- Les autres limites d'une page ----------------------------------------------------------------------------------------------------------------------

_RULES = "Règles non évaluées : "
_NO_ACTIVITY = "aucune activité extraite"
_IN_UNIFIED = re.compile(r"(\d+) connexions? lues? dans l'audit unifié, qui n'a pas ces informations")
_IN_LOST = re.compile(r"(\d+) connexions? que la base garde d'un fichier illisible, .*", re.DOTALL)
_UNPROVEN = re.compile(rf"(Mails lus|Recherches){re.escape(journals.NOTICE.format(''))}")
_LIST = re.compile(r"La liste peut être incomplète, pas lu : (.*)\.")
_FAILED = re.compile(r"(?P<what>[^:]{3,60}) : (?:erreur|accès refusé \(rôle\)|licence absente)(?: — (?P<reason>.*))?", re.DOTALL)
_MACHINE = re.compile(r"AADSTS|HTTP \d{3}|ExoError|raw/|[A-Za-z]+Error: ")


def _rules(text: str) -> list[Notice]:
    """« Règles non évaluées : A, B (raison) ; C (raison) » : une phrase par raison."""
    out, groups = [], {}
    for part in re.findall(r"([^()]+?) \(((?:[^()]|\([^()]*\))*)\)(?: ; |$)", text.removeprefix(_RULES)):
        groups.setdefault(part[1], []).extend(n.strip() for n in part[0].split(", "))
    for why, names in groups.items():
        one = len(names) == 1
        first = f"L'étiquette « {names[0]} »" if one else f"{len(names)} étiquettes, dont {_listed([f'« {n} »' for n in names[-2:]])},"
        cannot = f"{first} {'n' + chr(39) + 'a pas pu être calculée' if one else 'n' + chr(39) + 'ont pas pu être calculées'}"
        detail, name = (() if one else tuple(names)), "Voir lesquelles"
        need = "elle a" if one else "elles ont"
        if why == _NO_ACTIVITY:
            out.append(Notice(f"{cannot} : {need} besoin de l'activité.", ("demander?ligne=activite", "La demander"), detail, name))
        elif m := _IN_UNIFIED.fullmatch(why):
            out.append(Notice(f"{cannot} pour {_many(int(m[1]), 'connexion', 'connexions')} : Microsoft n'y donne pas ces informations. Rien à faire.", None, detail, name))
        elif m := _IN_LOST.fullmatch(why):
            out.append(Notice(f"{cannot} pour {_many(int(m[1]), 'connexion', 'connexions')} : leur fichier est abîmé.", TO_FILES, (*detail, why), name))
        elif "version précédente" in why:
            out.append(Notice(f"{cannot} : ce dossier vient d'une version précédente de l'outil.", TO_FILES, (*detail, why), name))
        else:
            out.append(Notice(f"{cannot} : un fichier de référence de l'outil n'a pas pu être lu." if re.search(r"ipinfo|liste|blacklist|référence|introuvable|absent", why, re.IGNORECASE) else f"{cannot}.",
                              None, (*detail, why), name))
    return out


def _source_notice(case: Case, text: str) -> list[Notice]:
    if text.startswith(_RULES):
        return _rules(text)
    if m := _LIST.fullmatch(text):
        unread = {"Consentements": "l'état du compte", "Audit Entra": "l'audit Entra", "Connexions": "les connexions"}
        said = [unread.get(n, n) for n in m[1].split(", ")]
        verb = "n'a pas été lu" if len(said) == 1 and not said[0].startswith("les ") else "n'ont pas été lues" if len(said) == 1 else "n'ont pas été lus"
        keys = {"Consentements": lines.ACCOUNT, "Audit Entra": lines.AUDIT, "Connexions": lines.SIGNINS}
        return [Notice(f"La liste des applications peut être incomplète : {_listed(said)} {verb}.", (f"demander?ligne={','.join(keys[n] for n in m[1].split(', ') if n in keys)}", "Les demander"))]
    if text.startswith("Fichier illisible") or re.match("fichier illisible", text, re.IGNORECASE):
        return [Notice("Des éléments manquent ici : un fichier du dossier est abîmé.", TO_FILES, (text,))]
    if text.startswith("L'audit unifié était coupé"):
        return [Notice(text, TO_JOURNALS)]
    if m := _FAILED.fullmatch(text):
        return [Notice(f"{words.not_read([m['what']])} : {words.cause(m['reason']).why}.", ("demander", "Refaire la demande"), (words.plain(text),), "Voir la réponse de Microsoft")]
    if _UNPROVEN.search(text) or "Voir 1 Collecte." in text:
        return _journals(case, text)
    if _MACHINE.search(text):
        head = text.split(" : ")[0]
        return [Notice(f"{_cap(head) if not _MACHINE.search(head) else 'Une lecture'} : {words.cause(text).why}.", ("demander", "Refaire la demande"), (words.plain(text),), "Voir la réponse de Microsoft")]
    return [Notice(text)]


def _journals(case: Case, text: str) -> list[Notice]:
    """Journaux coupés, avec leurs dates, puis ce qu'un tableau vide laisse possible, avec la raison que l'outil connaît."""
    keys, out, said = {label: key for key, (label, _) in journals.NOTICES.items()}, [], text
    asked = [m[1] for m in _UNPROVEN.finditer(text)]
    said = _cut(_cut(said, _UNPROVEN), re.compile(r" ?Voir 1 Collecte\."))
    if said.strip(" ;"):
        out.append(Notice(_trimmed(said), TO_JOURNALS))
    return out + [Notice(why, TO_JOURNALS) for label in asked if (why := journals.unproven(case, keys[label]))]


def _cut(text: str, pattern: re.Pattern) -> Said:
    """La phrase sans ces morceaux, ses dates à leur place."""
    out, dates, at = "", [], 0
    spans = [m.span() for m in pattern.finditer(text)]
    for a, b in [*spans, (len(text), len(text))]:
        shift = len(out) - at
        dates += [(x + shift, y + shift, iso) for x, y, iso in getattr(text, "dates", ()) if at <= x and y <= a]
        out, at = out + text[at:a], b
    return Said(out, dates)


def _trimmed(text: str) -> Said:
    left = len(text) - len(text.lstrip(" ;"))
    kept = text.strip(" ;")
    return Said(kept, [(a - left, b - left, iso) for a, b, iso in getattr(text, "dates", ())])


# Phrases qui ne sont pas des limites d'une page : l'une rassure, l'autre est sur les lignes qu'elle concerne.
_ELSEWHERE = {entry.TEAMS_NOTE}


def of_page(case: Case, found: Iterable[tuple[str, list]]) -> list[Notice]:
    """Limites d'une page, [(phrase, places de ses dates)] : une par raison, et une seule pour tous ses fichiers abîmés."""
    from .readings import is_no_cut

    texts = [filed(Dated(t, [(a, b) for a, b in places])) for t, places in found if t and t not in _ELSEWHERE and not is_no_cut(t)]
    files, rows, others = _files(texts)
    out = [*_files_notice(files, rows), *(n for t in others for n in _source_notice(case, t))]
    return list({n.text: n for n in out}.values())


def copied(case: Case, found: Iterable[str]) -> list[str]:
    """Les mêmes phrases pour une copie : sans lien, la réponse de Microsoft citée après la phrase, et ce que nomme une liste. Un fichier abîmé y reste
    nommé : une copie n'a pas de page « Fichiers du dossier » où le chercher."""
    out: list[str] = []
    for text in map(str, found):
        named = _LOST.fullmatch(text) or _MODIFIED.fullmatch(text) or _ORIGINAL.fullmatch(text.split(" : ", 1)[-1]) or _ORIGINAL.fullmatch(text)
        out += [text] if named else [f"{n.text}{_quoted(n)}" for n in _source_notice(case, text)]
    return out


def quoted(n: Notice) -> str:
    """Un avertissement pour un fichier : la phrase, puis ce que son détail montre à l'écran."""
    if not n.detail:
        return n.text
    out, dates = str(n.text) + " " + ("Réponse de Microsoft" if "Microsoft" in n.name else "Un par un") + " : ", list(getattr(n.text, "dates", ()))
    for i, t in enumerate(n.detail):
        out += " ; " if i else ""
        dates += [(a + len(out), b + len(out), iso) for a, b, iso in getattr(t, "dates", ())]
        out += t.rstrip(".")
    return Said(out + ".", dates)


def of_journals(case: Case) -> list[str]:
    """Journaux qui ne prouvent rien, et coupures : journals.gap_lines, avec la raison que l'outil connaît pour les mails lus et les recherches."""
    out, (mail, searches), states = [], (journals.READ, journals.SEARCHES), {r["journal"]: r["state"] for r in journals.rows(case)}
    why = {journals.CUT: "le client n'enregistre pas ce journal", journals.UNREAD: "les réglages d'audit n'ont pas été lus, et l'outil ne sait pas si ce journal est enregistré"}
    for line in journals.gap_lines(case):
        name = next((j for j in journals.JOURNALS if line == journals.NOTICE.format(j)), None)
        if name is None:
            out.append(line)
        elif name == mail or name in searches:
            out.append(journals.unproven(case, "mails" if name == mail else "searches") or line)
        else:
            out.append(f"{name} : {why.get(states.get(name), "ce journal n'est peut-être pas enregistré en entier")}. Si rien n'est affiché, l'attaquant a quand même pu agir.")
    return list(dict.fromkeys(out))


def _quoted(n: Notice) -> str:
    said = [t.rstrip(".") for t in n.detail if "raw/" not in t]  # un chemin de fichier ne dit rien à qui lit une copie
    return f" {'Réponse de Microsoft' if 'Microsoft' in n.name else 'En détail'} : {' ; '.join(said)}." if said else ""


# --- Ce qui n'a pas été lu, toutes pages réunies ------------------------------------------------------------------------------------------------------------

def of_gaps(found: Iterable) -> list[Notice]:
    """Manques de periods.gaps : ceux qui ont la même raison font une phrase, dont le détail les nomme un par un."""
    out: list[Notice] = []
    groups: dict[tuple, list] = {}
    for g in found:
        if g.told is None:
            groups.setdefault(("", str(g.text)), []).append(g)
        else:
            groups.setdefault((g.told.kind, words.cause(g.told.reason) if g.told.kind == "failed" else g.told.reason), []).append(g)
    for (kind, why), some in groups.items():
        if not kind:
            text = words.plain(some[0].text)
            out.append(Notice(text) if not _MACHINE.search(text) else _source_or_plain(text))
            continue
        names, links = list(dict.fromkeys(g.told.what for g in some)), ",".join(dict.fromkeys(g.told.line for g in some if g.told.line))
        many, to = len(names) > 1, f"demander?ligne={links}" if links else "demander"
        listed = _listed([words.unread_name(n) for n in names])
        if kind == "failed":
            text = f"{_cap(why.why)} : {listed} n'ont pas été lus." if many else f"{words.not_read(names)} : {why.why}."
            out.append(Notice(text, (to, "Refaire la demande"), tuple(words.plain(g.text) for g in some), "Voir la réponse de Microsoft"))
        elif kind == "stopped":
            out.append(Notice(f"{_cap(listed)} n'ont pas été lus : {why}." if many else f"{words.not_read(names)} : {why}.", ("demander", "Reprendre la collecte"), tuple(words.plain(g.text) for g in some) if many else ()))
        elif kind == "named":
            for g in some:
                out.append(Notice(_renamed(g), ("demander", "Cocher ce nom")))
        else:
            out.append(Notice(f"{_cap(listed)} n'ont pas été demandés." if many else f"{words.not_read(names, asked=True)}.", (to, "Les demander" if many else "Le demander")))
    return out


def _renamed(g) -> Said:
    """« Les connexions de l'audit unifié n'ont pas été lues sous l'ancienne adresse `…`, du … au …. »"""
    old = "Pas cherché"
    head = words.not_read([g.told.what])
    move = len(head) - len(old)
    return Said(head + g.text.removeprefix(old), [(a + move, b + move, iso) for a, b, iso in getattr(g.text, "dates", ())])


def _source_or_plain(text: str) -> Notice:
    if m := _FAILED.fullmatch(text):
        return Notice(f"{words.not_read([m['what']])} : {words.cause(m['reason']).why}.", ("demander", "Refaire la demande"), (text,), "Voir la réponse de Microsoft")
    head = text.split(" : ")[0]
    return Notice(f"{_cap(head) if not _MACHINE.search(head) else 'Une lecture'} : {words.cause(text).why}.", ("demander", "Refaire la demande"), (text,), "Voir la réponse de Microsoft")
