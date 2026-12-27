"""Qui est le compte enquêté : ses adresses, ses renommages, ses anciens comptes.

 Un seul calcul, que lisent les pages, la collecte, les exports et la ligne de commande : lire la fiche ou un renommage
après une extraction corrige les pages sans rien redemander."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Collection, Iterable, Iterator
from contextlib import nullcontext
from dataclasses import dataclass

import duckdb

from . import audit_changes, db, security, tenant_search
from . import sources as sources_mod
from .case import Case, ToolFileError, noting_held
from .details import join
from .normalize import guid_of, ual_keys, ual_record, ual_session_ids
from .raw_records import Noted, UnreadableRawFile, note_unreadable, noting_unreadable, read_json, replay, tolerant_records
from .timeutil import iso_or_none, parse_utc, run_iso, run_order

FILE = "identity.json"
BASE, FORMER, MAIL, ALIAS, RETIRED, ID = "base", "former", "mail", "alias", "retired", "id"
RETIRED_NOTE = "alias retiré"
PREVIOUS_ACCOUNT, OTHER_ACCOUNT, UNVERIFIED = "ancien compte, même adresse", "autre compte, même adresse", "compte non vérifié"
_MENTION = re.compile(rf"(?:^| ; )({PREVIOUS_ACCOUNT}|{OTHER_ACCOUNT}, vu depuis le [\d/]+|{UNVERIFIED})$")
DELETED, GONE = "deleted", "gone"  # clé « gone » de l'entrée account_user : parmi les comptes supprimés, ou introuvable
GONE_TEXT = "compte introuvable, supprimé définitivement ou depuis plus de 30 jours"
_PREFIXED = re.compile(r"([0-9a-f]{32})(.+@.+)", re.IGNORECASE)


@dataclass(frozen=True)
class Rename:
    """L'adresse principale a changé. at : heure de l'audit ; sinon entre les deux lectures de la fiche qui l'encadrent."""
    old: str
    new: str
    at: str | None = None
    after: str | None = None
    before: str | None = None
    actor: str | None = None

    @property
    def until(self) -> str:
        """Fin de l'usage de l'ancienne adresse, au plus tard."""
        return self.at or self.before

    @property
    def domain_only(self) -> bool:
        """Sans auteur, et seul change ce qui suit l'arobase : sans doute un changement de domaine du client."""
        (one, _, before), (two, _, after) = self.old.rpartition("@"), self.new.rpartition("@")
        return self.at is not None and self.actor is None and one == two and before != after


@dataclass(frozen=True)
class Name:
    """Un nom sous lequel chercher le compte dans l'audit unifié. key : l'adresse, ou « id ». also : la seconde mention d'une adresse
    qui est à la fois une ancienne adresse et celle de la messagerie."""
    key: str
    kind: str
    rename: Rename | None = None
    also: str | None = None

    @property
    def checked(self) -> bool:
        return self.kind in (BASE, FORMER, MAIL)


class Identity(tenant_search.Account):
    """typed : adresse du dossier ; users : [(heure de lecture, fiche)] de tous ses comptes, la plus ancienne d'abord ; seen : [(identifiant, adresse, premier, dernier)] des
    connexions ; chosen : identity.json."""

    # Plus ancien événement que le dossier a de l'audit unifié ; le même, des seuls services que Microsoft garde moins longtemps (Teams…).
    oldest: str | None = None
    oldest_short: str | None = None

    def __init__(self, typed: str, users: list[tuple[str, dict]] = (), seen: Collection[tuple[str, str | None, str, str]] = (), chosen: dict | None = None,
                 changes: Iterable[dict] = (), mailbox: str | None = None):
        self.typed, self.chosen = typed.strip().lower(), chosen or {}
        users = list(users)
        self.read_utc, self.user = users[-1] if users else (None, None)
        self.account_id = guid_of((self.user or {}).get("id")) or guid_of(self.chosen.get("account_id"))
        if self.account_id is None and not self.user:  # sans fiche, le compte de la connexion la plus récente
            self.account_id = max(((last, i) for i, _, _, last in seen if i), default=(None, None))[1]
        self.ids = {self.account_id} - {None}
        self.base = self._principal(self.user) or self.typed
        super().__init__(self.base, self.user, mailbox)
        self.renames = self._renames(users, changes)
        self.former: dict[str, Rename] = {r.old: r for r in self.renames if r.old != self.base}
        self.primary = {self.base, *self.former}
        # Un autre identifiant qui a eu l'une de ces adresses : la même personne, dont le client a supprimé puis recréé le compte.
        known = [(i, address, first, last) for i, address, first, last in seen if i]
        known += [(guid_of(u.get("id")), self._principal(u), at, at) for at, u in users if guid_of(u.get("id"))]
        self.previous: dict[str, tuple[str, str]] = {}
        self._under: dict[str, dict[str, str]] = {}  # le même identifiant → {adresse: première fois}
        for i, address, first, last in known:
            if self.account_id and i != self.account_id and self.clean(address, {i}) in self.primary:
                self.saw(i, first, last, self.clean(address, {i}))
        self.sessions: dict[str, str] = {}  # session des connexions, sans la casse → identifiant
        self.numbers: dict[str, str] = {}  # numéro interne → identifiant auquel un événement l'a relié
        self.addresses |= {self.typed, *self.former}
        # Alias d'une fiche lue plus tôt, que la dernière n'a plus.
        older = {self.clean(a) for _, u in users[:-1] if guid_of(u.get("id")) in self.ids for a in self.addresses_of(u)}
        self.retired = older - {self.clean(a) for a in self.addresses} - {self.base}
        self.addresses |= self.retired
        self.names |= self.ids

    def saw(self, ident: str, first: str, last: str, address: str) -> None:
        """Un ancien compte, vu à ces heures sous cette adresse."""
        self.ids.add(ident)
        self.names.add(ident)
        self._place(ident, first, last, address)

    def _place(self, ident: str, first: str, last: str, address: str) -> None:
        a, b = self.previous.get(ident, (first, last))
        self.previous[ident] = min(a, first), max(b, last)
        under = self._under.setdefault(ident, {})
        under[address] = min(under.get(address, first), first)

    def newcomer(self, ident: str) -> str | None:
        """Première fois qu'un autre compte a été vu, quand il n'a eu une ancienne adresse qu'après que le compte enquêté l'a quittée ; None pour un
        ancien compte."""
        under = self._under.get(ident) or {}
        after = all(address in self.former and parse_utc(first) > parse_utc(self.former[address].until) for address, first in under.items())
        return min(under.values()) if under and after else None

    @property
    def newcomers(self) -> dict[str, str]:
        return {i: first for i in self.previous if (first := self.newcomer(i))}

    def _mention_of(self, others: Iterable[str]) -> str:
        """Mention d'un événement de ces autres comptes."""
        firsts = [self.newcomer(i) for i in others]
        return f"{OTHER_ACCOUNT}, vu depuis le {parse_utc(min(firsts)):%d/%m/%Y}" if firsts and all(firsts) else PREVIOUS_ACCOUNT

    @staticmethod
    def _principal(user: dict | None) -> str | None:
        """Adresse principale d'une fiche, sans l'identifiant que Microsoft met devant celle d'un compte supprimé."""
        address, own = str((user or {}).get("userPrincipalName") or "").strip().lower(), str((user or {}).get("id") or "").replace("-", "").lower()
        return (address.removeprefix(own) if own else address) or None

    def clean(self, address: str | None, ids: Collection[str] = ()) -> str:
        """L'adresse sans la casse, ni l'identifiant de son compte supprimé ; tout autre début de chiffres en fait partie."""
        text = str(address or "").strip().lower()
        m = _PREFIXED.fullmatch(text)
        return m[2] if m and guid_of(m[1]) in {*self.ids, *ids} else text

    def shown(self, text):
        """Un texte affiché, sans le préfixe d'un compte supprimé."""
        if not isinstance(text, str) or "@" not in text:
            return text
        for i in self.ids:
            text = re.sub(re.escape(i.replace("-", "")) + r"(?=[^\s@]+@)", "", text, flags=re.IGNORECASE)
        return text

    def readable(self, audit: dict) -> dict:
        """Un enregistrement de l'audit unifié dont l'adresse visée n'a plus ce préfixe ; le même objet quand elle ne l'a pas."""
        named = audit.get("ObjectId")
        shown = self.shown(named)
        if shown == named:
            return audit
        targets = [{**t, "ID": self.shown(t.get("ID"))} if isinstance(t, dict) else t for t in audit.get("Target") or []]
        return {**audit, "ObjectId": shown, **({"Target": targets} if targets else {})}

    def _renames(self, users: list[tuple[str, dict]], changes: Iterable[dict]) -> list[Rename]:
        found: list[Rename] = []
        for c in sorted(changes, key=lambda c: (c["ts_utc"] or "", c["actor"] is None)):
            ids, names = c["ids"], {c["old"], c["new"]}
            if c["old"] == c["new"] or not (self.account_id in ids if ids and self.account_id else names & self.addresses):
                continue
            again = next((r for r in found if (r.old, r.new) == (c["old"], c["new"]) and abs((parse_utc(r.at) - parse_utc(c["ts_utc"])).total_seconds()) <= 300), None)
            if again is None:  # un renommage est écrit dans les deux journaux
                found.append(Rename(c["old"], c["new"], at=c["ts_utc"], actor=c["actor"]))
        mine = [(at, self._principal(u)) for at, u in users if self.account_id and guid_of(u.get("id")) == self.account_id and self._principal(u)]
        for (after, old), (before, new) in zip(mine, mine[1:]):
            if old != new and not any((r.old, r.new) == (old, new) and r.at and r.at <= before for r in found):  # déjà dit par l'audit
                found.append(Rename(old, new, after=after, before=before))
        return sorted(found, key=lambda r: r.until)

    # --- Adresses ---
    @property
    def mail(self) -> str | None:
        """Adresse principale de messagerie, quand elle diffère du compte de base."""
        user = self.user or {}
        marked = next((str(p)[5:] for p in user.get("proxyAddresses") or [] if str(p).startswith("SMTP:")), None)
        found = str(marked or user.get("mail") or "").strip().lower() or None
        return found if found != self.base else None

    @property
    def aliases(self) -> list[str]:
        others = {self.clean(a) for a in self.addresses if "@" in a}
        return sorted(others - {self.base, self.mail, *self.former, *self.retired})

    @property
    def aliases_read(self) -> bool:
        """Une fiche lue par une version précédente n'a pas ce champ : ses alias ne sont pas « aucun »."""
        return "proxyAddresses" in (self.user or {})

    @property
    def deleted_utc(self) -> str | None:
        return iso_or_none((self.user or {}).get("deletedDateTime"))

    def listed(self) -> list[Name]:
        """Noms sous lesquels chercher ; sans fiche lue, le compte de base seul."""
        out = [Name(self.base, BASE)]
        if self.user is None:
            return out
        latest = sorted(self.former.values(), key=lambda r: r.until, reverse=True)
        out += [Name(r.old, FORMER, r, MAIL if r.old == self.mail else None) for r in latest]
        if self.mail and self.mail not in self.former:
            out.append(Name(self.mail, MAIL))
        out += [Name(a, ALIAS) for a in self.aliases] + [Name(a, RETIRED) for a in sorted(self.retired)]
        return out + ([Name(ID, ID)] if self.account_id else [])

    def name(self, key: str) -> Name | None:
        return next((n for n in self.listed() if n.key == key.strip().lower()), None)

    # --- À qui est un événement ---
    def is_account(self, address: str | None, ident: str | None = None) -> bool:
        """Cette personne est le compte. Un autre identifiant l'emporte sur un alias ; sous le compte de base ou une ancienne adresse, c'est
        celui d'un ancien compte."""
        ident, address = guid_of(ident) or guid_of(address), self.clean(address)
        if ident in self.ids or address in self.primary:
            return True
        return address in self.addresses and not (ident and self.ids)

    def did(self, audit: dict | None, address: str | None) -> bool:
        """Le compte a fait cet événement de l'audit unifié."""
        address = self.clean(address)
        if address in self.primary:
            return True
        found = self.key(audit or {})
        return found is True or found is None and (guid_of(address) in self.ids or address in self.addresses)

    def initiated(self, record: dict) -> bool:
        """Le compte a fait cet événement de l'audit Entra."""
        user = (record.get("initiatedBy") or {}).get("user") or {}
        return self.is_account(user.get("userPrincipalName") or (None if user.get("id") else user.get("displayName")), user.get("id"))

    def key(self, audit: dict) -> bool | None:
        """La clé d'un événement est celle du compte ou d'un ancien compte ; None quand elle ne permet pas de conclure."""
        ids, numbers = ual_keys(audit)
        if ids and self.ids:
            return bool(ids & self.ids)
        if numbers & self.numbers.keys():
            return True
        # Un autre numéro ne dit rien tant que celui du compte n'est pas connu.
        return False if numbers and self.account_id in self.numbers.values() else None

    def mention(self, audit: dict | None, address: str | None) -> str | None:
        """« ancien compte, même adresse », « autre compte, même adresse, vu depuis le … », « compte non vérifié », ou rien."""
        address, audit = self.clean(address), audit or {}
        if address in self.primary:
            if not self.previous:  # le cas ordinaire : rien à lire dans l'enregistrement
                return None
            ids, numbers = ual_keys(audit)
            if self.account_id is None or self.account_id in ids or self.account_id in {self.numbers.get(n) for n in numbers}:
                return None
            other = ids or numbers and (numbers & self.numbers.keys() or self.account_id in self.numbers.values())
            return self._mention_of([*ids, *(self.numbers[n] for n in numbers if n in self.numbers)]) if other else None
        return UNVERIFIED if address in self.addresses and self.key(audit) is not True else None

    def entra_mention(self, record: dict) -> str | None:
        """Le même pour l'audit Entra, qui donne toujours l'identifiant : l'ancien compte a fait l'événement, ou l'a subi."""
        user = (record.get("initiatedBy") or {}).get("user") or {}
        said = {guid_of(user.get("id")), *(guid_of(t.get("id")) for t in record.get("targetResources") or [] if isinstance(t, dict))}
        return self._mention_of(said & self.previous.keys()) if said & self.previous.keys() and self.account_id not in said else None

    def copy(self) -> Identity:
        """La même, qu'une recherche peut compléter sans changer celle que les pages lisent."""
        out = copy.copy(self)
        out.ids, out.names, out.numbers, out.previous = set(self.ids), set(self.names), dict(self.numbers), dict(self.previous)
        out._under = {i: dict(under) for i, under in self._under.items()}
        return out

    # --- Numéro interne ---
    def link(self, events: Iterable[tuple[str | None, str | None, dict]]) -> None:
        """events : (adresse, heure, enregistrement). Un numéro est relié à son identifiant par un événement qui donne les deux, ou par un événement
        dont la session est dans les connexions du compte (sessions)."""
        sessions = self.sessions
        loose: list[tuple[frozenset[str], str, str]] = []
        for address, ts, audit in events:
            ids, numbers = ual_keys(audit)
            under = self.clean(address) in self.primary
            if under and self.account_id and ts:
                for i in ids - {self.account_id}:
                    self.saw(i, ts, ts, self.clean(address))
            by = ids & self.ids or {sessions[s] for s in ual_session_ids(audit) if s in sessions} & self.ids if numbers else ()
            for n in numbers:
                for i in by:
                    self.numbers.setdefault(n, i)
            if under and numbers and ts:
                loose.append((numbers, ts, self.clean(address)))
        if self.account_id in self.numbers.values():  # sous l'adresse du compte, un autre numéro est celui d'un ancien compte
            for numbers, ts, address in loose:
                for n in numbers:
                    if (i := self.numbers.setdefault(n, f"n:{n}")) != self.account_id:
                        self._place(i, ts, ts, address)

    @property
    def previously(self) -> tuple[str, str] | None:
        """Du premier au dernier événement ou connexion d'un ancien compte."""
        spans = [span for i, span in self.previous.items() if not self.newcomer(i)]
        return (min(a for a, _ in spans), max(b for _, b in spans)) if spans else None


# --- Ce que le dossier dit -------------------------------------------------------------------------------------------------------------------

def choice(case: Case) -> dict | None:
    """{"account_id", "as_typed", "chosen_utc"}, le compte choisi quand l'adresse du dossier n'est à personne ; None sans choix."""
    return case.read_identity()


def mentioned(detail, mention: str | None):
    """Le Détail d'un événement, suivi de sa mention."""
    return join(" ; ", (detail, mention)) if mention else detail


def mention_in(note: str | None) -> str | None:
    """La mention que porte la fin d'une note."""
    return m[1] if (m := _MENTION.search(note or "")) else None


PREVIOUS_FLAG, OTHER_FLAG, UNVERIFIED_FLAG = FLAGS = "previous_account", "other_account", "unverified_account"


def signin_flags(who: Identity, s: dict) -> list[str]:
    """Étiquette d'une connexion de l'ancien compte, ou lue sous un alias dans l'audit unifié sans identifiant."""
    if s.get("user_id") in who.previous:
        return [OTHER_FLAG if who.newcomer(s["user_id"]) else PREVIOUS_FLAG]
    address = who.clean(s.get("upn"))
    return [UNVERIFIED_FLAG] if s.get("source") == "ual" and not s.get("user_id") and address in who.addresses - who.primary else []


def _rows(case: Case, sql: str) -> list[dict]:
    try:
        return db.query(case, sql)
    except (duckdb.Error, ToolFileError):  # base occupée, ou d'avant cette colonne
        return []


def _users(case: Case) -> list[tuple[str, dict]]:
    found = []
    for rel in sorted(case.pages(sources_mod.USER_SOURCE), key=lambda rel: (run_order(rel.split("/")[2]), rel)):
        try:
            page = read_json(case, rel)
        except UnreadableRawFile as exc:
            note_unreadable(exc)
            continue
        if isinstance(page, dict) and page.get("id"):
            found.append((run_iso(rel.split("/")[2]), page))
    return found


def _changed(record: dict, entra: bool) -> dict | None:
    """Renommage que dit une modification de fiche, {"ts_utc", "ids", "old", "new", "actor"}, ou None."""
    pair = next(((security._said(old), security._said(new)) for name, old, new in security.modified(record) if name.replace(" ", "").casefold() == "userprincipalname"), None)
    if not pair or not all(pair):
        return None
    if entra:
        ids = {guid_of(t.get("id")) for t in record.get("targetResources") or [] if isinstance(t, dict)}
        ts, actor = iso_or_none(record.get("activityDateTime")), db.audit_actor(record.get("initiatedBy"))
        actor = None if actor == "non disponible" else actor
        failed = str(record.get("result") or "").casefold().startswith("fail")
    else:
        u = ual_record({"auditData": record})
        ids = {guid_of(t.get("ID")) for t in record.get("Target") or [] if isinstance(t, dict)} | {guid_of(record.get("ObjectId"))}
        ts, actor, failed = u["ts_utc"], security.unified_actor(record) or (u["upn"] if "@" in str(u["upn"]) else None), audit_changes.failed(record)
    return None if failed or not ts else {"ts_utc": ts, "ids": ids - {None}, "old": pair[0].lower(), "new": pair[1].lower(), "actor": actor}


def renaming(record: dict) -> dict | None:
    """Renommage que dit un événement de l'audit Entra."""
    return _changed(record, True)


def _unified(case: Case) -> Iterator[tuple[str | None, str | None, str | None, dict]]:
    """(opération, auteur, heure, enregistrement) de tout l'audit unifié du dossier."""
    from .collect import ON_DEMAND  # collect lit ce module

    for table in ("activity_ual", "ual_records", "application_ual"):
        for r in _rows(case, f"SELECT operation, upn, ts_utc, audit_data FROM {table}"):
            yield r["operation"], r["upn"], r["ts_utc"], json.loads(r["audit_data"] or "{}")
    for rel in (rel for source in (*ON_DEMAND, "entry_ual") for rel in case.pages(source)):
        for _, record in tolerant_records(case, rel):
            u = ual_record(record)
            yield u["operation"], u["upn"], u["ts_utc"], u["audit"]


def _built(case: Case, seen: Collection[tuple[str, str | None, str, str]]) -> Identity:
    from .collect import KEPT_LONGER

    signins = _rows(case, "SELECT user_id, lower(upn) AS upn, lower(session_id) AS session_id, min(ts_utc) AS first, max(ts_utc) AS last FROM signins GROUP BY ALL")
    unified = list(_unified(case))
    changes = [_changed(rec, True) for rel in db.audit_pages(case) for _, rec in tolerant_records(case, rel) if security.same_name(rec.get("activityDisplayName")) == "update user"]
    changes += [_changed(audit, False) for operation, _, _, audit in unified if security.same_name(operation) == "update user"]
    found = Identity(case.info.upn, _users(case), [(r["user_id"], r["upn"], r["first"], r["last"]) for r in signins] + list(seen), choice(case), [c for c in changes if c],
                     tenant_search.mailbox_name(case))
    found.sessions = {r["session_id"]: r["user_id"] or found.account_id for r in signins if r["session_id"]}
    found.link((upn, ts, audit) for _, upn, ts, audit in unified)
    found.oldest = min((ts for _, _, ts, _ in unified if ts), default=None)
    found.oldest_short = min((ts for _, _, ts, audit in unified if ts and str(audit.get("Workload") or "").lower() not in KEPT_LONGER), default=None)
    return found


_KEPT: dict[str, tuple[tuple, Noted, Identity]] = {}  # dossier → (date et taille de ses fichiers, ce que la lecture a rencontré, identité)


def _stamp(case: Case) -> tuple:
    def of(path):
        try:
            st = path.stat()
        except OSError:
            return None
        return st.st_mtime_ns, st.st_size
    return case.info.upn, of(case.manifest_path), of(case.db_path), of(case.collection_path), of(case.root / FILE)


def of(case: Case, seen: Collection[tuple[str, str | None, str, str]] = ()) -> Identity:
    """L'identité du compte, relue seulement si le dossier a changé. seen : connexions qu'une collecte vient de lire, et que la base n'a pas encore."""
    key, stamp = str(case.root), (*_stamp(case), *seen)
    if (kept := _KEPT.get(key)) and kept[0] == stamp:
        replay(kept[1])
        return kept[2]
    # Ouvrir la base est presque tout ce que cette lecture coûte : une fois pour ses trois tables, celle de la page si elle l'a déjà ouverte.
    with noting_unreadable() as noted, noting_held() as held, nullcontext() if db.keeping() else db.kept_open():
        found = _built(case, seen)
    if held:  # rendu depuis, rien dans le dossier ne le dirait : la lecture suivante relit tout
        _KEPT.pop(key, None)
    else:
        _KEPT[key] = (stamp, noted, found)
    replay(noted)
    return found
