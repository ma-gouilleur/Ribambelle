"""Commandes qui coupent, réduisent ou rétablissent l'enregistrement des journaux.

read rend ce qu'une commande change, réglage par réglage. Forme des enregistrements non vérifiée sur un dossier réel : un paramètre d'audit
dont la valeur n'est pas comprise est « valeur non lue », jamais une erreur ni une coupure devinée. Ce module ne lit aucun dossier.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import sources as sources_mod

CUT, RESTORED, RETENTION, UNREAD = "cut", "restored", "retention", "unread"
UNIFIED, TENANT, BYPASS, ENABLED = "unified", "tenant", "bypass", "enabled"  # clés de journals.SETTINGS
LISTS = ("AuditOwner", "AuditDelegate", "AuditAdmin")
DEFAULT_SET = "DefaultAuditSet"

# Paramètre d'un interrupteur, sans la casse : son réglage, et la valeur qui coupe.
_SWITCHES = {"unifiedauditlogingestionenabled": (UNIFIED, False), "auditdisabled": (TENANT, True), "auditbypassenabled": (BYPASS, True),
             "auditenabled": (ENABLED, False)}
_OF = {"set-adminauditlogconfig": (UNIFIED,), "set-organizationconfig": (TENANT,), "set-mailboxauditbypassassociation": (BYPASS,), "set-mailbox": (ENABLED,)}
_FAILED = ("fail", "timeout", "false")
_EMPTY = ("", "$null", "null", "none", "{}", "[]")
_HASH = re.compile(r"^@?\{\s*(?:add|remove)\s*=.*\}$", re.IGNORECASE | re.DOTALL)
_HASH_PART = re.compile(r"(add|remove)\s*=\s*(.*?)(?=(?:[;,]\s*)?(?:add|remove)\s*=|\}\s*$)", re.IGNORECASE | re.DOTALL)
_WORD = re.compile(r"[A-Za-z]+")


@dataclass(frozen=True)
class Change:
    """setting : UNIFIED, TENANT, BYPASS, ENABLED ou une des LISTS. actions : celles d'une liste. default : « -DefaultAuditSet ».
    said : l'interrupteur et sa valeur, tels que Microsoft les écrit ; raw : le même, quand l'outil n'en comprend pas la valeur."""
    kind: str
    setting: str | None = None
    actions: tuple[str, ...] = ()
    default: bool = False
    said: str | None = None
    raw: str | None = None


def spec() -> dict:
    return sources_mod.load_sources()["audit_changes"]


def failed(audit: dict) -> bool:
    return str(audit.get("ResultStatus") or "").strip().casefold().startswith(_FAILED)


def parameters(audit: dict) -> dict[str, tuple[str, object]]:
    """{nom sans la casse: (nom, valeur)} ; Microsoft écrit le même paramètre avec des casses différentes."""
    return {str(p["Name"]).casefold(): (str(p["Name"]), p.get("Value")) for p in audit.get("Parameters") or [] if isinstance(p, dict) and p.get("Name")}


def boolean(value) -> bool | None:
    if isinstance(value, bool):
        return value
    text = value.strip().casefold().removeprefix("$") if isinstance(value, str) else ""
    return text == "true" if text in ("true", "false") else None


def _named(words: list[str]) -> tuple[str, ...] | None:
    """Actions, écrites comme Microsoft les nomme ; None si aucune n'est connue : ce n'est pas une liste d'actions."""
    known = {a.casefold(): a for a in spec()["known_actions"]}
    if words and not any(w.casefold() in known for w in words):
        return None
    return tuple(dict.fromkeys(known.get(w.casefold(), w) for w in words))


def _words(text: str) -> list[str] | None:
    """Mots d'une liste écrite en texte ; None si un morceau n'en est pas un (« System.Object[] »)."""
    pieces = [p.strip().strip("'\"").strip() for p in re.split(r"[,;|\n]", text.strip().removeprefix("@").strip().strip("(){}[]"))]
    pieces = [p for p in pieces if p]
    return pieces if all(_WORD.fullmatch(p) for p in pieces) else None


def _list(value) -> dict[str, tuple[str, ...]] | None:
    """{"whole": actions} d'une liste entière, {"add", "remove"} d'une modification ; None si la valeur n'est pas comprise."""
    if isinstance(value, dict):
        value = "@{" + ";".join(f"{k}={','.join(map(str, v)) if isinstance(v, list) else v}" for k, v in value.items()) + "}"
    if isinstance(value, list):
        value = ",".join(str(v) for v in value)
    if value is None or not isinstance(value, str):
        return {"whole": ()} if value is None else None
    text = value.strip()
    if text.casefold() in _EMPTY:
        return {"whole": ()}
    if _HASH.match(text):
        out: dict[str, tuple[str, ...]] = {}
        for how, said in _HASH_PART.findall(text):
            words = _words(said)
            if words is None or (named := _named(words)) is None:
                return None
            out[how.casefold()] = (*out.get(how.casefold(), ()), *named)
        return out
    words = _words(text)
    if words is None or (named := _named(words)) is None:
        return None
    return {"whole": named}


def _raw(name: str, value) -> Change:
    text = ", ".join(map(str, value)) if isinstance(value, list) else str(value)
    return Change(UNREAD, raw=f"{name} : {text}")


def _of_list(setting: str, name: str, value) -> list[Change]:
    found = _list(value)
    if found is None:
        return [_raw(name, value)]
    if "whole" in found:
        listed = {a.casefold() for a in found["whole"]}
        lost = tuple(a for a in spec()["default_actions"][setting] if a.casefold() not in listed)
        return [*([Change(CUT, setting, lost)] if lost else []), *([Change(RESTORED, setting, found["whole"])] if listed else [])]
    return [Change(kind, setting, found[how]) for how, kind in (("remove", CUT), ("add", RESTORED)) if found.get(how)]


def _of_default_set(name: str, value) -> list[Change]:
    """« -DefaultAuditSet Owner » remet les actions par défaut de cette liste."""
    sets = {k.casefold(): v for k, v in spec()["default_sets"].items()}
    text = ",".join(map(str, value)) if isinstance(value, list) else str(value or "")
    adding = re.fullmatch(r"@?\{\s*add\s*=(.*)\}", text.strip(), re.IGNORECASE | re.DOTALL)
    words = _words(adding[1] if adding else text)
    if not words or any(w.casefold() not in sets for w in words):
        return [_raw(name, value)]
    return [Change(RESTORED, sets[w.casefold()], tuple(spec()["default_actions"][sets[w.casefold()]]), default=True) for w in words]


def read(operation: str | None, audit: dict) -> list[Change]:
    """Ce que la commande change à l'audit ; aucune entrée pour une commande sans rapport (un quota, un transfert)."""
    op, params = str(operation or "").strip().casefold(), parameters(audit)
    if op.endswith("-unifiedauditlogretentionpolicy"):
        return [Change(RETENTION)]
    if op not in _OF:
        return []
    out: list[Change] = []
    lists = {n.casefold(): n for n in LISTS}
    for key, (name, value) in params.items():
        setting, cuts = _SWITCHES.get(key, (None, None))
        if setting in _OF[op]:
            state = boolean(value)
            out.append(_raw(name, value) if state is None else Change(CUT if state is cuts else RESTORED, setting, said=f"{name} : {value}"))
        elif op == "set-mailbox" and key in lists:
            out += _of_list(lists[key], name, value)
        elif op == "set-mailbox" and key == DEFAULT_SET.casefold():
            out += _of_default_set(name, value)
        elif op == "set-mailbox" and key.startswith("audit"):  # AuditLogAgeLimit : aucun effet documenté dans Exchange Online
            out.append(_raw(name, value))
    if op == "set-adminauditlogconfig" and not any(c.setting or c.raw for c in out):
        # Le journal d'administration lui-même est touché : sans l'interrupteur, l'outil ne sait pas dire comment.
        out.append(Change(UNREAD, raw=" ; ".join(f"{n} : {v}" for n, v in params.values() if n.casefold() != "identity") or "aucun paramètre"))
    return out


def operations() -> list[str]:
    """Commandes que read comprend, sans la casse."""
    return [*_OF, *(f"{verb}-unifiedauditlogretentionpolicy" for verb in ("new", "set", "remove"))]


def reduces(changes: list[Change]) -> bool:
    """La commande coupe ou réduit l'enregistrement, ou l'outil ne peut pas l'exclure."""
    return any(c.kind in (CUT, UNREAD) for c in changes)


# --- Coupures et rétablissements dans l'ordre des heures ------------------------------------------------------------------------

CUT_LABELS = {UNIFIED: "audit unifié coupé", TENANT: "audit des boîtes coupé pour tout le tenant", BYPASS: "compte exclu de l'audit des boîtes",
              ENABLED: "audit de la boîte réglé sur non", **dict.fromkeys(LISTS, "actions retirées de l'audit de la boîte")}
# (après une coupure connue, sans aucune coupure vue avant)
BACK_LABELS = {UNIFIED: ("audit unifié rétabli", "audit unifié activé"),
               TENANT: ("audit des boîtes rétabli pour tout le tenant", "audit des boîtes activé pour tout le tenant"),
               BYPASS: ("compte de nouveau audité", "compte audité"), ENABLED: ("audit de la boîte réglé sur oui",) * 2,
               **dict.fromkeys(LISTS, ("actions remises dans l'audit de la boîte", "actions ajoutées à l'audit de la boîte"))}
DEFAULTS_BACK = "actions par défaut remises"
UNKNOWN_BEFORE = ", état avant cette date inconnu"
RETENTION_LABEL, UNREAD_LABEL = "conservation de l'audit modifiée", "réglage d'audit modifié, valeur non lue"
FAILED_LABEL = " (échec)"


@dataclass
class Command:
    """Une commande du dossier. counts : elle vise le tenant ou la boîte du compte, et compte pour les périodes. labels : ses catégories ;
    cuts : celles à juger, avec le réglage qui choisit leur badge."""
    key: str
    ts_utc: str
    operation: str
    actor: str | None
    changes: list[Change]
    failed: bool = False
    counts: bool = True
    labels: list[str] = field(default_factory=list)
    cuts: list[tuple[str, str]] = field(default_factory=list)
    unknown_before: bool = False  # un réglage activé sans coupure vue avant


@dataclass
class Period:
    """Un réglage, ou une action d'une liste, qui n'enregistrait pas. end_utc : le rétablissement, ou None ; read_utc : la lecture qui l'a
    trouvé actif, quand aucun rétablissement ne l'a été."""
    setting: str
    action: str | None
    start_utc: str
    end_utc: str | None
    read_utc: str | None
    by: Command


def _parts(change: Change) -> list[tuple[str, str | None]]:
    return [(change.setting, a) for a in change.actions] if change.setting in LISTS else [(change.setting, None)]


def follow(commands: list[Command], readings: dict[tuple[str, str | None], str] | None = None) -> list[Period]:
    """Nomme chaque commande, et rend les périodes. readings : {réglage ou action: heure de la dernière lecture qui l'a trouvé actif}."""
    opened: dict[tuple[str, str | None], Command] = {}
    out: list[Period] = []
    for c in sorted(commands, key=lambda c: (c.ts_utc, c.key)):
        lost, back = [], []
        for change in c.changes:
            if change.kind == UNREAD:
                c.labels.append(UNREAD_LABEL)
                c.cuts.append((UNREAD, UNREAD_LABEL))
            elif change.kind == RETENTION:
                c.labels.append(RETENTION_LABEL)
                c.cuts.append((RETENTION, RETENTION_LABEL))
            elif change.kind == CUT:
                c.labels.append(CUT_LABELS[change.setting])
                c.cuts.append((change.setting, CUT_LABELS[change.setting]))
                lost += _parts(change)
            else:
                parts = _parts(change)
                known = c.counts and any(p in opened for p in parts)
                if not known and any(o.kind == CUT and o.setting == change.setting for o in c.changes):
                    continue  # liste redonnée sans une action : la ligne dit la coupure
                label = DEFAULTS_BACK if change.default else BACK_LABELS[change.setting][not known]
                c.labels.append(label if known else label + UNKNOWN_BEFORE)
                c.unknown_before |= not known and not c.failed
                back += parts
        c.labels = list(dict.fromkeys(c.labels))
        if c.failed or not c.counts:
            continue
        for p in lost:
            opened.setdefault(p, c)
        for p in back:
            if cut := opened.pop(p, None):
                out.append(Period(*p, cut.ts_utc, c.ts_utc, None, cut))
    for p, cut in opened.items():
        read = (readings or {}).get(p)
        out.append(Period(*p, cut.ts_utc, None, read if read and read > cut.ts_utc else None, cut))
    return sorted(out, key=lambda p: (p.start_utc, p.setting, p.action or ""))
