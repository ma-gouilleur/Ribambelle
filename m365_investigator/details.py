"""Détail d'une ligne : le texte affiché, et la même information champ par champ.

Detail est une chaîne : l'écran, la copie LLM et la CLI la lisent comme avant. Ses
parts portent les valeurs d'origine, dont les exports font des colonnes et des
lignes sans redécouper le texte : un objet de mail
choisi par l'attaquant peut contenir « : », « — » ou un retour à la ligne.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Champs d'un groupe ou d'un élément : (sous-libellé, texte) ; None : la valeur du libellé lui-même.
Fields = tuple[tuple[str | None, str], ...]


class Value(str):
    """Texte affiché d'un champ (« oui », « délégué », retours à la ligne joints), qui garde la valeur de
    Microsoft quand elle diffère (`true`, `2`, retours à la ligne d'origine) : le CSV outil écrit celle-ci
   . Toute opération de chaîne rend un str simple, donc une phrase
    que l'outil compose garde son texte."""

    exact: str
    # Champ d'une règle qui porte un nom ou un mot d'adresse (anonymize.rule_field) : son type, et le même texte en
    # morceaux, un morceau puis un séparateur (anonymize.field_pieces). Une copie pour LLM y masque chaque morceau,
    # même un nom que le dossier ne connaît pas. Pour une
    # Description, words porte les (type, valeur) des champs de sa règle.
    kind: str | None
    words: tuple
    inline: bool  # la phrase écrit la valeur sans son libellé : elle y est cherchée à sa place, pas remplacée partout

    def __new__(cls, text: str, exact: str | None = None, kind: str | None = None, words: tuple = (), inline: bool = False) -> Value:
        self = super().__new__(cls, text)
        self.exact = text if exact is None else exact
        self.kind = kind
        self.words = words
        self.inline = inline
        return self


def exact(text: str) -> str:
    """Valeur de Microsoft d'un champ du Détail, ou son texte quand l'outil n'a rien traduit."""
    return getattr(text, "exact", text)


# Date et heure telles qu'un journal les écrit ; un jour sans heure n'en est pas une.
DATE_RE = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?")


class Dated(str):
    """Texte où l'outil a écrit des dates : dates donne la place de chacune, (début, fin). L'écran les montre en heure
    locale sans jamais chercher de date dans le texte lui-même, qui peut venir de Microsoft : un objet de mail, un
    paramètre."""

    dates: tuple[tuple[int, int], ...]

    def __new__(cls, text: str, dates=()) -> Dated:
        self = super().__new__(cls, text)
        self.dates = tuple(dates)
        return self


def when(text: str) -> str:
    """Une date écrite par l'outil ; un texte d'une autre forme reste un texte."""
    return Dated(text, ((0, len(text)),)) if DATE_RE.fullmatch(text) else text


def dated(*pieces: str) -> Dated:
    """Morceaux mis bout à bout, chacun avec la place de ses dates."""
    dates, at = [], 0
    for p in pieces:
        dates += [(at + a, at + b) for a, b in getattr(p, "dates", ())]
        at += len(p)
    return Dated("".join(pieces), dates)


def dated_join(separator: str, pieces) -> Dated:
    return dated(*(p for i, piece in enumerate(pieces) for p in ((separator, piece) if i else (piece,))))


def date_places(text) -> list[list[int]]:
    """Places des dates pour le navigateur, qui compte en unités UTF-16 : un émoji en vaut deux."""
    if not getattr(text, "dates", ()):
        return []
    units = lambda end: len(text[:end].encode("utf-16-le", "surrogatepass")) // 2  # noqa: E731
    return [[units(a), units(b)] for a, b in text.dates]


@dataclass(frozen=True)
class Part:
    """Une information du Détail. Une seule des trois formes est remplie."""

    label: str | None  # None : ligne sans libellé
    value: str | None = None
    fields: Fields = ()  # groupe : un champ par colonne
    items: tuple[Fields, ...] = ()  # liste : un élément par ligne


class Detail(Dated):
    parts: tuple[Part, ...]
    whole: str | None = None  # le même texte masqué, avec la liste entière des permissions, pour un PDF anonymisé (report_mask.detail)

    def __new__(cls, text: str, parts=()) -> Detail:
        self = super().__new__(cls, text, getattr(text, "dates", ()))
        self.parts = tuple(parts)
        return self


ADDRESS_RE = re.compile(r"[A-Za-z0-9._%+'-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}")


def _places(text: str, value: str, at: int = 0) -> list[int]:
    """Où value est écrite dans text, jamais à l'intérieur d'une adresse : un appareil nommé « alice » n'est pas le début de celle du compte
   . Entre deux mots d'abord ; à défaut, n'importe où."""
    inside = [m.span() for m in ADDRESS_RE.finditer(text) if len(m[0]) > len(value)]
    found = [m.start() for m in re.finditer(re.escape(value), text) if m.start() >= at and not any(a <= m.start() and m.end() <= b for a, b in inside)]
    whole = [i for i in found if not (text[i - 1:i].isalnum() and value[:1].isalnum() or text[i + len(value):][:1].isalnum() and value[-1:].isalnum())]
    return whole or found


def map_fields(text: str, mask) -> str:
    """Texte d'un Détail où mask remplace la valeur de chaque champ de règle (Value.kind)."""
    at = 0
    for part in of(text):
        for label, value in ((part.label, part.value), *part.fields):
            if not getattr(value, "kind", None):
                continue
            masked = mask(value)
            head = "" if label is None else f"{label} : "
            found = text.find(f"{head}{value}", at)  # parts dans l'ordre du texte
            if found < 0 and getattr(value, "inline", False):  # écrite dans une phrase, sans son libellé (security.Method)
                head, found = "", next(iter(_places(text, value, at)), -1)
            if found < 0:  # texte écrit autrement : la valeur est masquée partout plutôt que laissée en clair
                for i in reversed(_places(text, value)):
                    text = text[:i] + masked + text[i + len(value):]
                continue
            start = found + len(head)
            text = text[:start] + masked + text[start + len(value):]
            at = start + len(masked)
    return text


def of(text: str | None) -> tuple[Part, ...]:
    """Parts d'un Détail ; un texte simple est une ligne sans libellé."""
    if not text:
        return ()
    return text.parts if isinstance(text, Detail) else (Part(None, str(text)),)


def labelled(text: str, label: str, value) -> Detail:
    """Texte d'une seule information (« type mobile »), et son champ ; une Value garde sa valeur exacte."""
    return Detail(text, (Part(label, None if value is None else value if isinstance(value, Value) else str(value)),))


def join(separator: str, pieces) -> Detail:
    """Morceaux de Détail joints par separator ; un morceau vide ou absent est ignoré."""
    kept = [p for p in pieces if p]
    return Detail(dated_join(separator, kept), [part for p in kept for part in of(p)])


def extend(first: str | None, separator: str, second: str | None) -> str | None:
    """Deux Détails à la suite, textes et parts."""
    if not first or not second:
        return first or second
    return join(separator, (first, second))


def fields(*pairs) -> Fields:
    """Champs renseignés seulement."""
    return tuple((label, text) for label, text in pairs if text is not None and text.strip())
