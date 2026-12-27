"""Ce qui reste à juger, et ce que l'attaquant a fait. Aucun HTML, aucune requête, rien d'écrit.

« À juger » : ce qu'une page signale et qui n'a pas de verdict. Un seul calcul, pour la Synthèse, pour le nombre à côté de chaque page et pour les
états des étapes (steps.py).
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from functools import cached_property

from . import account, activity, applications, countries, details, entry, exfiltration, identity, lines, mail_reads, notices, parts, periods, said, session_trail, tables, touched, words
from .activity_parsers import mail_recipients, same_command
from .case import Case
from .collect import DATA_STATUSES
from .config import Config
from .details import Dated, date_places, dated, when
from .normalize import ual_record
from .raw_records import RawRecords
from .timeutil import parse_utc

SESSION, ITEM = "s", "i"  # préfixe d'une clé de verdict, comme à l'écran


@dataclass
class Waiting:
    """Élément signalé sans verdict. pages : celles où sa ligne attend un verdict ; key : clé du verdict (« s:<session> », « i:<élément> »)."""
    key: str
    ts_utc: str | None
    operation: str | None
    detail: str | None
    flags: list[str]
    pages: set[str]
    page: str  # celle qui le montre le mieux
    open_key: str  # sa ligne dans cette page
    tab: str | None = None
    reasons: str | None = None
    ip: str | None = None
    more: dict = field(default_factory=dict)  # session : bornes, pays, connexions
    row: dict | None = None  # sa ligne dans sa page, pour que son détail soit le même dans la Synthèse

    def as_dict(self) -> dict:
        return {"key": self.key, "ts_utc": self.ts_utc, "operation": self.operation, "detail": self.detail, "flags": self.flags, "page": self.page, "tab": self.tab, "open": self.open_key, "reasons": self.reasons,
                "ip": self.ip, "dates": {"detail": date_places(self.detail), "reasons": date_places(self.reasons)}, "row": self.row and dict(self.row), **self.more}


def _same_verdict(case: Case, keys) -> dict[str, str]:
    """{clé: clé commune} d'une application et de ses consentements, qui n'ont qu'un verdict."""
    out = {}
    if any(k.startswith(("app:", "grant:", "event:")) for k in keys):
        for group in filter(None, applications.groups(case)):  # une application dont la page est perdue n'a plus de clé
            name = min(group, key=lambda k: (not k.startswith("app:"), k))
            out.update(dict.fromkeys(group, name))
    return out


@dataclass(frozen=True)
class Marks:
    """Étiquettes et verdicts des éléments du compte, pour les pages qui montrent un journal entier."""
    flags: dict[str, list[str]]
    reasons: dict[str, str]
    verdicts: dict[str, bool]
    same: dict[str, str]  # {clé dans l'audit unifié : celle du même événement dans l'audit Entra}

    def put(self, row: dict, key: str | None = None) -> dict:
        """row avec sa clé de verdict, son verdict et ses étiquettes ; une ligne qui n'est pas un événement n'en a pas."""
        key = key or row.get("item_key")
        if not key or not key.startswith("event:"):
            return row
        known = self.same.get(key, key)
        return {**row, "item_key": key, "malicious": self.verdicts.get(key, self.verdicts.get(known)), "flags": list(self.flags.get(known) or self.flags.get(key) or []),
                "reasons": self.reasons.get(known) or self.reasons.get(key)}


def marks(case: Case, cfg: Config) -> Marks:
    if not case.db_path.exists():
        return Marks({}, {}, {}, {})
    sections, same, _ = account.sections_and_context(case, cfg)
    rows = [r for s in sections.values() for r in s["rows"] if r["flags"]]
    return Marks({r["item_key"]: r["flags"] for r in rows}, {r["item_key"]: r["reasons"] for r in rows if r["reasons"]}, account.verdicts(case, same), same)


def app_flags(case: Case, cfg: Config) -> dict[str, list[str]]:
    """{clé d'une application: étiquettes de ses consentements} : son verdict est aussi le leur."""
    seen, out = marks(case, cfg).flags, {}
    for group in applications.groups(case) if seen else ():
        if found := sorted({f for key in group for f in seen.get(key) or []}):
            out.update({key: found for key in group if key.startswith("app:")})
    return out


def waiting(case: Case, cfg: Config, sections: dict | None = None, sorties: dict | None = None) -> list[Waiting]:
    """Dans l'ordre des dates, les éléments sans date à la fin ; un élément que deux pages montrent n'y est qu'une fois. sections, sorties :
    account.view et exfiltration.view, quand l'appelant les a déjà."""
    if not case.db_path.exists():
        return []
    found: dict[str, Waiting] = {}
    for r in tables.get_rows(case, "sessions"):
        if r["flags"] and r["malicious"] is None:
            found[r["session_key"]] = Waiting(f"{SESSION}:{r['session_key']}", r["first_ts_utc"], None, None, list(r["flags"]), {"sessions", "chronologie"}, "sessions", r["session_key"],
                                              ip=r["top_ip"], more={k: r[k] for k in ("last_ts_utc", "countries", "n_signins", "top_os", "top_device")})
    sections = account.view(case, cfg) if sections is None else sections
    rows = [(name, r) for name, s in sections.items() for r in s["rows"] if r.get("flags") and r.get("malicious") is None]
    apps = applications.waiting(case)
    common = _same_verdict(case, [r["item_key"] for _, r in rows] + [a.key for a in apps]) if rows or apps else {}
    shown_apps = {common.get(a.key, a.key) for a in applications.listed(case)} if common else set()

    def add(key: str, item: Waiting) -> None:
        same = found.setdefault(common.get(key, key), item)
        same.pages |= item.pages
        same.flags += [f for f in item.flags if f not in same.flags]

    for name, r in rows:
        add(r["item_key"], Waiting(f"{ITEM}:{r['item_key']}", r["ts_utc"], r["operation"], r["detail"], list(r["flags"]), {"changements", *(["chronologie"] if r["ts_utc"] else [])},
                                   "changements", r["item_key"], name, r["reasons"], r["ip"], row=r))
        if (app := common.get(r["item_key"], "")).startswith("app:") and app in shown_apps:  # le consentement signale aussi son application
            found[app].pages.add("applications")
    for a in apps:
        add(a.key, Waiting(f"{ITEM}:{a.key}", a.authorized_utc, a.name, None, [], {"applications"}, "applications", a.key))
    sorties = exfiltration.view(case, cfg) if sorties is None else sorties
    for name, s in sorties.items():
        for shared, r in [*((False, r) for r in s["rows"]), *((True, r) for r in s.get("shared_rows") or [])]:
            if r.get("highlight") and r.get("malicious") is None:
                add(r["item_key"], Waiting(f"{ITEM}:{r['item_key']}", r["ts_utc"], r["operation"], r["detail"], [], {"sorties"}, "sorties", r["item_key"], "shared" if shared else name, ip=r["ip"], row=r))
    keys = {k.removeprefix("event:"): w for k, w in found.items() if k.startswith("event:")}
    if keys:  # les mêmes événements, dans les pages qui montrent un journal entier
        for page, sql in (("actions", "SELECT id FROM activity_ual UNION SELECT id FROM entra_audit"), ("entra", "SELECT id FROM entra_audit")):
            for r in activity._query(case, sql):
                if (w := keys.get(r["id"])) is not None and w.flags:
                    w.pages.add(page)
        attacked = {r["event_id"] for r in activity.timeline(case, cfg)["rows"]} if any("actions" in w.pages for w in keys.values()) else set()
        window = entry.frame(case, cfg).window if any("entra" in w.pages for w in keys.values()) else None
        for ident, w in keys.items():
            if ident not in attacked:
                w.pages.discard("actions")
            if window and "entra" in w.pages and w.ts_utc and parse_utc(w.ts_utc) < window[1]:
                w.pages.add("entree")
    return sorted(found.values(), key=lambda w: (w.ts_utc is None, w.ts_utc or "", w.key))


def per_page(items: list[Waiting]) -> dict[str, int]:
    """Nombre à côté de chaque page : ses éléments à juger. « Journal Entra brut » est un onglet de « Changements du compte », qui les compte déjà."""
    out: dict[str, int] = {}
    for w in items:
        for page in w.pages - {"entra"}:
            out[page] = out.get(page, 0) + 1
    return out


# --- Ce que l'attaquant a fait ------------------------------------------------------------------------------------------------------------

OK, NOTHING, UNREAD = "ok", "nothing", "unread"
BY_ATTACKER = frozenset(("session", "linked", "ip", "app", "time"))  # « Oui » ou « Sans doute »
OPENED, DOWNLOADED = ("FileAccessed", "FileAccessedExtended", "FilePreviewed"), ("FileDownloaded", "FileSyncDownloadedFull", "FileSyncDownloadedPartial")
# Sortes de ce qui est jugé malveillant, dans l'ordre où elles se disent : (un, plusieurs, catégories de account._row ou de security).
_KINDS = (("règle de boîte", "règles de boîte", ("règle de boîte",)), ("transfert", "transferts", ("transfert",)), ("accès à la boîte", "accès à la boîte", ("permission de boîte",)),
          ("méthode MFA", "méthodes MFA", ("méthode MFA",)), ("appareil", "appareils", ("appareil",)), ("consentement", "consentements", ("consentement", "rôle d'application")),
          ("rôle", "rôles", ("rôle d'annuaire",)))
_RULES, _BOX = ("new-inboxrule", "set-inboxrule", "enable-inboxrule", "updateinboxrules"), ("set-mailbox",)


FIRST = 10  # lignes de « Qu'a-t-il laissé derrière lui ? » avant de compter les autres
_RULE_NAME = re.compile(r"^règle « (.*) »(?: \(désactivée\))?$", re.DOTALL)


@dataclass
class Fact:
    """Une ligne sous une question : sa date, le fait, son détail ; bad : à voir d'abord."""
    ts: str | None
    text: Dated | str
    detail: Dated | str = ""
    bad: bool = False

    def as_dict(self) -> dict:
        return {"ts": self.ts, "text": self.text, "text_dates": date_places(self.text), "detail": self.detail, "detail_dates": date_places(self.detail), "bad": self.bad}


@dataclass
class Told:
    """Une question de la Synthèse et ses faits. state : OK, NOTHING (rien trouvé) ou UNREAD (pas lu) ; partly : lu en partie ; missed : ce que l'outil sait
    reconnaître et n'a pas vu, dans des données lues en entier ; unjudged : éléments de ses pages qui attendent un verdict ; page et ask : où le voir, et
    la ligne de « Demander des données » à quoi il manque quelque chose."""
    key: str
    title: str
    facts: list[Fact]
    page: str
    state: str = OK
    partly: bool = False
    ask: str | None = None
    query: str = ""  # onglet et filtre de la page liée
    missed: list[str] = field(default_factory=list)
    unjudged: int = 0

    def as_dict(self) -> dict:
        return {"key": self.key, "title": self.title, "facts": [f.as_dict() for f in self.facts], "page": self.page, "state": self.state, "partly": self.partly, "ask": self.ask, "query": self.query,
                "missed": self.missed, "unjudged": self.unjudged}


def _many(n: int, one: str, more: str) -> str:
    return f"{n} {more if n > 1 else one}"


def _listed(parts_: list[str]) -> str:
    return parts_[0] if len(parts_) == 1 else f"{', '.join(parts_[:-1])} et {parts_[-1]}"


def _countries(rows: list[dict]) -> str:
    """Pays des sessions, dans l'ordre où l'attaquant y est passé."""
    seen = dict.fromkeys(re.sub(r" \(\d+\)$", "", c) for r in rows for c in (r["countries"] or "").split(", ") if c)
    return ", puis ".join(countries.display(c) for c in seen) if seen else "inconnu"


def _missing_in(spans: list[parts.Interval], read: list[parts.Interval]) -> bool:
    return any(parts.outside(span, read) for span in spans if span[0] < span[1])


def _partly(facts: list[Fact], partly: bool, last: bool = False) -> list[Fact]:
    """Lu en partie : dit en deux mots, sur la première ligne, ou la dernière."""
    if partly and facts:
        fact = facts[-1 if last else 0]
        fact.text = dated(fact.text, ", lu en partie")
    return facts


# Réactions d'un client, comme « Cherché, pas trouvé » les nomme.
_REACTIONS = {"sessions_revoked": "sessions révoquées", "password_changed": "mot de passe changé", "password_reset": "mot de passe réinitialisé par un administrateur",
              "password_self_service": "mot de passe réinitialisé en libre-service", "password_local": "mot de passe changé dans l'AD local", "disabled": "compte désactivé"}


class Story:
    """Calculée d'après les verdicts, sans IA : chaque nombre est celui qu'on compte dans la page liée, une fois filtrée."""

    def __init__(self, case: Case, cfg: Config, now: datetime, running, sections: dict, sorties: dict, left: list[Waiting] = ()):
        self.case, self.cfg, self.sections, self.sorties, self.waiting = case, cfg, sections, sorties, left
        self.p, self.trails = periods.Periods(case, cfg, now, running), session_trail.Trails(case, cfg)
        self.bad = sorted((r for r in tables.get_rows(case, "sessions") if r["malicious"] is True), key=lambda r: r["first_ts_utc"])
        self.ranges = [(r.start, r.end) for r in activity.plan(case, cfg)["ranges"]]
        # Ce que l'activité a vraiment lu, sans ce que Microsoft n'avait plus.
        found, known = self.p.found[periods.ACTIVITY], parts.union(self.p.known(periods.ACTIVITY))
        self.activity_read = periods._available(found, known) if known else []
        self.activity_asked = bool(known)

    # --- morceaux ---
    def _signins(self, start: datetime | None, end: datetime | None) -> bool:
        """Les connexions n'ont pas toutes été lues entre ces dates."""
        period = self.p.period
        return period is None or _missing_in([(start or period[0], end or period[1])], self.trails.signins_read)

    def _attacker(self, section: str) -> list[dict]:
        return [r for r in self.sorties[section]["rows"] if r["attribution"] in BY_ATTACKER and r["malicious"] is not False]

    def _activity_line(self, key: str, title: str, facts: list[Fact], page: str, query: str) -> Told:
        partly = _missing_in(self.ranges, self.activity_read)
        if not self.activity_asked:
            return Told(key, title, [], page, UNREAD, ask="activity", query=query)
        if partly and facts:
            facts[0].text = f"Au moins {facts[0].text}, lu en partie"
        return Told(key, title, facts, page, OK if facts else NOTHING, partly, "activity" if partly else None, query)

    # --- questions ---
    @cached_property
    def reaction(self):
        """Première réaction sûre du client après l'arrivée de l'attaquant."""
        first = parse_utc(self.bad[0]["first_ts_utc"])
        return min((r for r in self.trails.reactions if r.why is None and r.at > first), key=lambda r: r.at, default=None)

    def presence(self) -> Told:
        """Quand était-il là ?"""
        times = [(s["ts_utc"], s["country_code"]) for r in self.bad for s in self.trails.signins.get(r["session_key"], [])]
        first, last = min(r["first_ts_utc"] for r in self.bad), max(r["last_ts_utc"] for r in self.bad)
        place = lambda ts: next((countries.display(c) for t, c in times if t == ts and c), "pays inconnu")  # noqa: E731
        facts = [Fact(first, "Première connexion", place(first)), Fact(last, "Dernière connexion", place(last)), Fact(None, _many(len(self.bad), "session", "sessions"), f"Pays : {_countries(self.bad)}")]
        partly = self._signins(None, None)
        return Told("presence", "Quand était-il là ?", _partly(facts, partly), "sessions", OK, partly, "signins" if partly else None, "garder=malicious:Malveillant")

    def entry(self) -> Told:
        """Comment est-il entré ?"""
        first = self.bad[0]
        signins = sorted(self.trails.signins.get(first["session_key"], []), key=lambda s: s["ts_utc"])
        start = next((s for s in signins if s["success"]), signins[0] if signins else None)
        flags, at = {f.split(":")[0] for f in first["flags"] or []}, first["first_ts_utc"]
        ways = (("device_code", ", par un code d'appareil", "code d'appareil"), ("ropc", ", par un mot de passe envoyé directement", "mot de passe envoyé directement, sans page de connexion"))
        how = next((text for flag, text, _ in ways if flag in flags), "")
        ips = {s["ip"] for s in signins if s["ip"]}
        failed = sorted((s for rows in self.trails.signins.values() for s in rows if s["success"] is False and s["ts_utc"] < at and s["ip"] in ips), key=lambda s: s["ts_utc"])
        facts = [Fact(failed[0]["ts_utc"], _many(len(failed), "échec de connexion", "échecs de connexion"), f"avant, depuis la même IP, {', '.join(sorted({s['ip'] for s in failed}))}")] if failed else []
        facts.append(Fact(at, f"Première connexion{how}", _countries([{"countries": start["country_code"] if start else first["countries"]}])))
        partly = self._signins(None, parse_utc(at))
        # L'audit unifié ne dit pas ces façons d'entrer : leur absence n'y prouve rien.
        told = not partly and start is not None and start.get("source") == "graph_signins"
        return Told("entry", "Comment est-il entré ?", _partly(facts, partly), "entree", OK, partly, "signins" if partly else None, missed=[name for flag, _, name in ways if flag not in flags] if told else [])

    def client(self) -> Told:
        """Qu'a fait le client pour l'arrêter ? Toutes ses réactions, puis si l'accès est coupé."""
        base, title = {"page": "sessions", "query": "garder=malicious:Malveillant"}, "Qu'a fait le client pour l'arrêter ?"
        start = parse_utc(self.bad[0]["first_ts_utc"])
        found = sorted((r for r in self.trails.reactions if r.at > start), key=lambda r: r.at)
        facts = [Fact(r.ts, _REACTIONS[r.category].capitalize() if r.category != "password_local" else session_trail._AFTER[r.category][1], f"peut venir de l'attaquant : {r.why}" if r.why else "") for r in found]
        whole = self.p.period is not None and not _missing_in([(start, self.p.period[1])], self.p.available(("entra_audit",))[1])
        seen = {r.category for r in found}
        missed = [name for c, name in _REACTIONS.items() if c not in seen] if whole else []
        if self.reaction is None:
            facts.append(Fact(None, "Aucune réaction du client trouvée" + ("" if whole else ", lu en partie")))
            return Told("client", title, facts, **base, partly=not whole, ask=None if whole else "entra_audit", missed=missed)
        r, uses = self.reaction, []
        for s in self.bad:
            uses += [u for u in self.trails._uses(s["session_key"]) if u.at > r.at]
        if uses:
            last = max(uses, key=lambda u: u.at)
            facts.append(Fact(last.ts, "Accès peut-être encore ouvert", dated(f"Une session malveillante a encore servi, {session_trail.later(last.at - r.at)} après ", session_trail._what(r)), True))
            return Told("client", title, facts, **base, missed=missed)
        after, partly, ask = (r.at, self.p.period[1]) if self.p.period else None, False, None
        for s in self.bad if after and after[0] < after[1] else ():
            for line in session_trail.JOURNAL_LINES:
                if _missing_in([after], self.trails._read(line, s["session_key"], [s["first_ts_utc"], s["last_ts_utc"]])):
                    partly, ask = True, ask or ("signins" if line == session_trail.CONNECTIONS else "sessions")
        facts.append(Fact(None, "L'accès est-il coupé ? On ne sait pas, lu en partie") if partly else Fact(None, dated("Aucune utilisation vue après le ", when(r.ts))))
        return Told("client", title, facts, **base, partly=partly, ask=ask, missed=missed)

    def _creations(self, rows: dict[str, dict]) -> dict[str, str]:
        """{règle relevée: événement qui l'a créée}, d'après leur nom ; un nom vide, ou porté deux fois, ne relie rien."""
        def named(r: dict) -> str | None:
            if r["item_key"].startswith("rule:"):
                return (m[1] if (m := _RULE_NAME.match(r["operation"] or "")) else "").strip() or None
            op, said_ = same_command(r["operation"]), {p.label: p.value for p in details.of(r["detail"])}
            created = op == "new-inboxrule" or op == "updateinboxrules" and str(said_.get("Opération") or "").strip().casefold() in ("addmailboxrule", "create")
            return (said_.get("Règle") or "").strip() or None if created else None
        states, events = {}, {}
        for key, r in rows.items():
            if name := named(r):
                (states if key.startswith("rule:") else events).setdefault(name, []).append(key)
        return {found[0]: events[name][0] for name, found in states.items() if len(found) == 1 and len(events.get(name, ())) == 1}

    def kept(self) -> Told:
        """Qu'a-t-il laissé derrière lui ? Ce qui est jugé malveillant dans « Changements du compte » et « Applications autorisées ». Un consentement et son
        application font une ligne, comme une règle et l'événement qui l'a créée. Un envoi ou un partage n'y est jamais."""
        every = {r["item_key"]: r for name in account.SECTIONS if name != "propagation" for r in self.sections[name]["rows"]}
        rows = {k: r for k, r in every.items() if r["malicious"] is True}
        apps = [a for a in applications.rows(self.case) if a["malicious"] is True]
        common = _same_verdict(self.case, [*rows, *(a["item_key"] for a in apps)])
        judged = {common.get(k, k): r for k, r in rows.items()}
        for a in apps:
            judged.pop(common.get(a["item_key"], a["item_key"]), None)
        for state, event in self._creations(every).items():
            if state in judged and event in judged:
                judged.pop(state)
        facts, kinds = [], []
        for r in judged.values():
            one = next(((one, more) for one, more, categories in _KINDS if r["category"] in categories or one == "règle de boîte" and str(r["operation"]).lower() in _RULES
                        or one == "transfert" and str(r["operation"]).lower() in _BOX and any(p.label == "Transfert" for p in details.of(r["detail"]))), ("autre changement", "autres changements"))
            what, who = said.short(r["operation"], r["detail"])
            name = one[0] if one[0] != "autre changement" else words.operation(r["operation"]) or "Changement"
            facts.append(Fact(r["ts_utc"], name[0].upper() + name[1:], dated(what, f", {who}") if who else what))
            kinds.append(one)
        for a in apps:
            facts.append(Fact(a["authorized_utc"], f"Application « {a['name']} »", ", ".join(a.get("permissions") or [])))
            kinds.append(("application", "applications"))
        order = sorted(range(len(facts)), key=lambda i: (facts[i].ts is None, facts[i].ts or "", i))
        facts, kinds = [facts[i] for i in order], [kinds[i] for i in order]
        if len(facts) > FIRST:
            left = Counter(kinds[FIRST:])
            facts = [*facts[:FIRST], Fact(None, _many(len(kinds) - FIRST, "autre", "autres"), _listed([_many(n, *k) for k, n in left.items()]))]
        left = [w for w in self.waiting if w.pages & {"changements", "applications"}]
        asked = {r["line"]: r for r in lines.view(self.case, self.p.now)["lines"]}
        looked = (lines.AUDIT, lines.ACCOUNT, lines.MAILBOX, lines.PERSISTENCE)
        never = [x for x in looked if asked[x]["state"] in ("never", "not_requested") or asked[x]["failed"] and not asked[x]["read_utc"] and not asked[x]["covered"]]
        short = [x for x in looked if x not in never and (asked[x]["failed"] or asked[x]["never"] or asked[x]["stopped"] or asked[x]["missing"])]
        attack = (min(a for a, _ in self.ranges), max(b for _, b in self.ranges)) if self.ranges else None
        if attack and lines.AUDIT not in (*never, *short) and _missing_in([attack], self.p.available(("entra_audit",))[1]):
            short.append(lines.AUDIT)
        title, page = "Qu'a-t-il laissé derrière lui ?", "changements"
        if not facts and not left and len(never) == len(looked):
            return Told("kept", title, [], page, UNREAD, ask=never[0])
        partly, ask = bool(never or short), next(iter([*short, *never]), None)
        if left:
            facts.append(Fact(None, f"Pas encore jugé : {_many(len(left), 'élément', 'éléments')}"))
        elif partly and facts:
            facts.append(Fact(None, "D'autres sont possibles"))
        query = "garder=malicious:Malveillant" if judged or apps else ""
        return Told("kept", title, _partly(facts, partly, last=True), page, OK if facts else NOTHING, partly, ask, query, unjudged=len(left))

    def read(self) -> Told:
        """Qu'a-t-il lu ou pris ?"""
        audits = [(r["item_key"], self._audit(r)) for r in self._attacker("mails_read") if r["operation"] in (mail_reads.READ, mail_reads.MESSAGE_BIND)]
        mails, folders = mail_reads.total(audits)
        files = self._attacker("files")
        opened, taken = sum(r["operation"] in OPENED for r in files), sum(r["operation"] in DOWNLOADED for r in files)
        facts = [Fact(None, _many(mails, "mail lu", "mails lus"))] if mails else []
        facts += [Fact(None, _many(opened, "fichier ouvert", "fichiers ouverts"))] if opened else []
        facts += [Fact(None, _many(taken, "fichier téléchargé", "fichiers téléchargés"))] if taken else []
        facts += [Fact(None, _many(folders, "dossier de mails synchronisé", "dossiers de mails synchronisés"), "sur son poste : Microsoft ne dit pas quels mails")] if folders else []
        return self._activity_line("read", "Qu'a-t-il lu ou pris ?", facts, "sorties", "")

    def _audit(self, row: dict) -> dict:
        found = self._records.get(row["raw_ref"])
        return ual_record(found)["audit"] if found else {}

    @cached_property
    def _records(self) -> RawRecords:
        return RawRecords(self.case)

    def sent(self) -> Told:
        """Qu'a-t-il envoyé ?"""
        audits, who = [self._audit(r) for r in self._attacker("mails_sent")], identity.of(self.case)
        subjects = Counter(s for a in audits if (s := (a.get("Item") or {}).get("Subject")))
        people, short = set(), False
        for a in audits:
            named, announced = mail_recipients(a)
            people |= {touched.address_of(address).casefold() if address else name.casefold() for name, address in named if not (address and who.is_account(touched.address_of(address)))}
            short = short or not named or (announced or 0) > len(named)
        text = _many(len(audits), "mail envoyé", "mails envoyés") + (f" à {'au moins ' if short else ''}{_many(len(people), 'personne', 'personnes')}" if people else "")
        subject, n = subjects.most_common(1)[0] if subjects else (None, 0)
        about = "" if subject is None else f"objet « {subject} »" if n == len(audits) else f"dont {n} avec l'objet « {subject} »"
        return self._activity_line("sent", "Qu'a-t-il envoyé ?", [Fact(None, text, about)] if audits else [], "sorties", "onglet=mails_sent")

    def lines(self) -> list[dict]:
        return [t.as_dict() for t in (self.presence(), self.entry(), self.client(), self.kept(), self.read(), self.sent())] if self.bad else []


# --- Données manquantes --------------------------------------------------------------------------------------------------------------------

def missing(case: Case, cfg: Config, now: datetime, running) -> dict:
    """{"asks" : ce qui n'a pas été lu, "kept" : ce que Microsoft n'avait plus}, toutes pages réunies."""
    p = periods.Periods(case, cfg, now, running)
    found = periods.gaps(p)
    said = periods.mention(p, found)
    return {"asks": [n.as_dict() for n in notices.of_gaps(g for g in found if not g.limits and g.text)], "kept": periods._pieces([said]) if said else []}


# Une section vide parce que rien n'a été demandé : son onglet le dit, ce n'est pas une limite.
_NOTHING_YET = re.compile("pas encore extrait|non extrait|aucune extraction|cocher|aucune activité extraite|aucune session malveillante", re.IGNORECASE)
ONLINE = "Pays et réseau des connexions sans pays chez Microsoft : la réponse la plus donnée par les services en ligne."


def activity_state(case: Case) -> str:
    """« read » : l'activité a été lue, même en partie ; « failed » : demandée, et rien n'a pu être lu ; « never » : jamais demandée."""
    if case.tool_problem("activity.json"):
        return "failed"
    found = [i["status"] for x in (case.read_activity() or {}).get("extractions") or [] for i in x["intervals"]]
    return "read" if set(found) & set(DATA_STATUSES) else "failed" if found else "never"


def limits(case: Case, page: str, data: dict) -> list[dict]:
    """[{"text", "dates"}] : limites des journaux et fichiers perdus qui touchent une page, d'après sa réponse (web/app.py). La page et la Synthèse, qui
    réunit celles de toutes les pages, disent ainsi les mêmes phrases."""
    out: list[tuple[str, list]] = [(f"Fichier illisible : {f['file']} ({f['reason']}). Les éléments qu'il contient manquent ici.", []) for f in data.get("unreadable") or []]
    out += [(t, []) for t in data.get("lost") or []]

    def section(s: dict, warnings: str = "warnings", notice: str = "notice") -> None:
        out.extend((t, []) for t in [*(s.get("limits") or []), *(s.get(warnings) or [])])
        if (said := s.get(notice)) and not _NOTHING_YET.search(said):
            out.append((said, (s.get("dates") or {}).get(notice) or []))
    if page == "sessions":
        out.append((data["unevaluated"], []))
        for s in data["synthesis"]["tables"].values():
            section(s)
        if any(d["geo_basis"] == "online_majority" for d in data["detections"]):
            out.append((ONLINE, []))
    elif page == "account":
        for s in data["sections"].values():
            section(s)
    elif page == "entry":
        out.append((data["alert"], []))
        for name in ("mails", "teams", "failures", "audit"):
            section(data["sections"][name])
    elif page == "exfiltration":
        for s in (s for s in data.values() if isinstance(s, dict) and "rows" in s):
            section(s)
            section({k: v for k, v in s.items() if k.startswith("shared_")}, "shared_warnings", "shared_notice")
    elif page == "activity":
        out.append((data["report_lost"], []))
        section(data | {"limits": None, "dates": {"notice": data["notice_dates"]}})
    elif page == "applications":
        out += [(data["incomplete_text"], []), (data["notice"], data["notice_dates"])]
    return [n.as_dict() for n in notices.of_page(case, {t: places for t, places in out if t}.items())]


def view(case: Case, cfg: Config, now: datetime, running=()) -> dict:
    """La Synthèse : l'histoire, ce qui reste à juger, ce qui manque."""
    if not case.db_path.exists():
        return {"story": [], "malicious": 0, "waiting": [], **missing(case, cfg, now, running)}
    sections, sorties = account.view(case, cfg), exfiltration.view(case, cfg)
    left = waiting(case, cfg, sections, sorties)
    story = Story(case, cfg, now, running, sections, sorties, left)
    judged = sum(r["malicious"] is True for name, s in sections.items() if name != "propagation" for r in s["rows"])
    return {"story": story.lines(), "malicious": len(story.bad), "judged": judged, "waiting": [w.as_dict() for w in left], **missing(case, cfg, now, running)}
