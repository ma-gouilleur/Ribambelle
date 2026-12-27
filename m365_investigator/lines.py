"""Lignes du bloc « Que récupérer ? » de 1 Collecte : où en est chacune, et ce que la cocher demande.

Une ligne est un groupe de sources. view dit l'état des six, pour la page ; choose dit quelles sources demander, et lesquelles relire
en entier, pour la route, la collecte et sa confirmation. Tout est calculé à la lecture, sans rien écrire.

« Demandée » se lit sur les entrées de collection.json, jamais sur le seul audit unifié, dont « non demandé » veut dire que les
connexions n'en avaient pas besoin."""

from __future__ import annotations

from collections.abc import Collection
from datetime import datetime, timedelta

from . import parts
from . import sources as sources_mod
from .case import FINISHED, Case, CaseError, collection_chain, collection_runs, finished_entry, signins_finished
from .collect import (ALL_SOURCES, DATA_STATUSES, DATED_SOURCES, NEEDED_FIRST, PERSISTENCE_SOURCE, RETRY_STATUSES, SIGNINS_PAIR, TENANT_SOURCE, capabilities_from_case,
                      gone_from_entra, graph_signins_reach, signins_search_spans, unread_sources, user_from_case, whole_sources)
from .timeutil import day, parse_utc, run_iso, run_order, to_iso

SIGNINS, AUDIT, ACCOUNT, MAILBOX, PERSISTENCE, TAMPERING = "signins", "entra_audit", "account", "mailbox", "persistence", "tampering"
LINES = {SIGNINS: ("licenses", sources_mod.USER_SOURCE, *SIGNINS_PAIR), AUDIT: ("entra_audit",), ACCOUNT: sources_mod.ACCOUNT_SOURCES,
         MAILBOX: sources_mod.MAILBOX_SOURCES, PERSISTENCE: (PERSISTENCE_SOURCE,), TAMPERING: (TENANT_SOURCE,)}
BASE = (SIGNINS, AUDIT, ACCOUNT, MAILBOX)
STATE_LINES = (ACCOUNT, MAILBOX)  # sans période : elles ne disent rien du passé
LABELS = {SIGNINS: "Connexions", AUDIT: "Audit Entra", ACCOUNT: "État du compte", MAILBOX: "Boîte aux lettres", PERSISTENCE: "Historique de persistance",
          TAMPERING: "Effacement des traces"}
DATED_LINES = (SIGNINS, AUDIT, PERSISTENCE, TAMPERING)
# Ce qu'une page dit d'une ligne jamais demandée ; le renvoi n'a de sens qu'à l'écran.
NOT_ASKED = {line: (f"{label} : non demandé{'e' if line == MAILBOX else ''}.", f"{'La' if line == MAILBOX else 'Le'} cocher dans 1 Collecte.")
             for line, label in LABELS.items() if line != SIGNINS}
# Statuts d'échec qu'une relance peut lever : ceux que compte l'étape 1.
REPAIRABLE = ("error", "denied_role")

LAUNCH, RESUME, PICK = "Lancer la collecte", "Reprendre la collecte", "Récupérer la sélection"
NO_SIGNINS = "Sans connexions lues, il n'y a ni sessions, ni plages, ni période : « Connexions » ne peut pas être décochée."
DATES_CHANGE = "Les dates changent : les connexions sont lues avec elles, « Connexions » ne peut pas être décochée."


def line_of(sid: str) -> str:
    return next(line for line, sids in LINES.items() if sid in sids)


def names(run: dict) -> list[str]:
    """Lignes qu'un lancement a demandées ; la ligne de commande n'en choisit pas, ses sources les disent. La fiche du compte sert à
    d'autres lignes que la sienne : seule, elle vaut pour « Connexions »."""
    asked = set(run.get("requested") or [])
    picked = run.get("lines")
    if picked is None:
        others = asked - {sources_mod.USER_SOURCE} or asked
        picked = [line for line, sids in LINES.items() if others & set(sids)]
    return [LABELS[line] for line in LINES if line in picked]


def asked_before(entry: dict | None) -> bool:
    """La source a été demandée par sa ligne, avec ou sans succès."""
    return entry is not None and entry["status"] != "not_requested" and not entry.get("before_search")


def _entries(report: dict | None) -> dict[str, dict]:
    return {e["source_id"]: e for e in (report or {}).get("sources") or []}


def never_asked(report: dict | None) -> list[str]:
    """Lignes dont aucune source n'a été demandée dans un dossier déjà collecté."""
    found = _entries(report)
    if not found and not collection_runs(report):
        return []
    return [line for line, sids in LINES.items() if not any(asked_before(found.get(sid)) for sid in sids)
            and not (line == PERSISTENCE and parts.of(report, PERSISTENCE_SOURCE))]


def lapsed_signins(case: Case, now: datetime) -> bool:
    """La relecture des connexions a échoué, et Entra n'a plus rien de la période que leur lecture gardée couvre : plus rien ne peut
    la rattraper."""
    found = _entries(case.read_collection())
    if not any(found.get(sid, {}).get("last_read") for sid in SIGNINS_PAIR) or pending(case) is not None:
        return False
    oldest, period = gone_from_entra(capabilities_from_case(case), now), case.collected_period()
    return oldest is not None and period is not None and parse_utc(period["to_utc"]) <= oldest


def lapses_utc(case: Case) -> datetime | None:
    """Heure où lapsed_signins deviendra vrai, sans qu'aucun fichier change ; None si cela ne doit pas arriver."""
    found, caps, period = _entries(case.read_collection()), capabilities_from_case(case), case.collected_period()
    days, _ = graph_signins_reach(caps)
    if period is None or days is None or not any(found.get(sid, {}).get("last_read") for sid in SIGNINS_PAIR):
        return None
    return parse_utc(period["to_utc"]) + timedelta(days=days)


def failed_sources(case: Case, now: datetime, statuses: Collection[str] = RETRY_STATUSES) -> list[str]:
    """Sources en échec, dans l'ordre de la collecte. Les réglages lus avant une recherche n'en sont pas, ni une relecture des
    connexions que rien ne peut plus rattraper."""
    found, gone = _entries(case.read_collection()), lapsed_signins(case, now)
    return [sid for sid in ALL_SOURCES if (e := found.get(sid)) and e["status"] in statuses and asked_before(e) and not (gone and sid in SIGNINS_PAIR)]


def ever_read(case: Case) -> bool:
    """Une source a déjà rendu quelque chose, même rien trouvé."""
    return any(e["status"] in DATA_STATUSES or e.get("last_read") for e in _entries(case.read_collection()).values())


def pending(case: Case) -> dict | None:
    """{"period", "bounds"} d'un changement de dates dont les connexions ont échoué : le dossier garde sa période d'avant, et la
    ligne se relance sur celle qui était demandée. None sinon."""
    report = case.read_collection()
    runs, found = collection_runs(report), _entries(report)
    failed = next((e for sid in SIGNINS_PAIR if (e := found.get(sid)) and e.get("last_read") and e["status"] not in (*FINISHED, "not_requested")), None)
    signins = found.get("signins")
    if failed is None or not signins.get("period"):
        return None
    launch = origin(runs, failed["run"])
    if launch is None or launch.get("mode") != "extend" or not launch.get("bounds"):
        return None
    return {"period": signins["period"], "bounds": launch["bounds"]}


def origin(runs: list[dict], run: str) -> dict | None:
    """Lancement que ce lancement continue : lui-même, ou celui que finissent ses reprises et ses rattrapages."""
    at = next((i for i, r in enumerate(runs) if r["run"] == run), None)
    while at and runs[at].get("mode") in ("resume", "failed_only"):
        at -= 1
    return None if at is None else runs[at]


def missing_periods(report: dict | None, sid: str, period: dict | None) -> list[list[str]]:
    """Périodes jamais demandées d'une source déjà lue, sans le recouvrement d'une prolongation : la page les dit."""
    if period is None or not (known := parts.covered(report, sid)):
        return []
    whole = parse_utc(period["from_utc"]), parse_utc(period["to_utc"])
    return [[to_iso(a), to_iso(b)] for a, b in parts.outside(whole, known)]


class Lines:
    """État des lignes d'un dossier. running : une collecte tourne, son lancement sans fin n'est pas un arrêt."""

    def __init__(self, case: Case, now: datetime, running: bool = False):
        self.case, self.now = case, now
        self.report = case.read_collection() or {}
        self.entries = _entries(self.report)
        self.collected = bool(self.entries or collection_runs(self.report))
        self.stopped = case.collection_unfinished() and not running
        self.read = case.signins_read()
        self.pending = None if self.stopped else pending(case)
        self.period = self._period()
        left = unread_sources(case) if case.collection_unfinished() else []
        self.unread, self.reading = ([], left) if running else (left, [])
        self.failed = failed_sources(case, now)
        self.never = never_asked(self.report)

    def _period(self) -> dict | None:
        """Période visée : celle de la collecte arrêtée ou du changement de dates en échec, sinon celle du dossier."""
        if self.stopped:
            return self.report.get("period")
        return self.pending["period"] if self.pending else self.case.collected_period()

    @property
    def changing(self) -> bool:
        """La collecte arrêtée changeait les dates, et n'a pas fini de lire les connexions."""
        chain = collection_chain(self.report)
        return self.stopped and bool(chain) and chain[0].get("mode") == "extend" and bool(set(SIGNINS_PAIR) & set(self.unread))

    def locked(self) -> str | None:
        """Raison pour laquelle « Connexions » ne se décoche pas."""
        return self.needs_signins(bool(self.pending))

    def needs_signins(self, changed: bool) -> str | None:
        return NO_SIGNINS if not self.read else DATES_CHANGE if changed or self.changing else None

    def _finished(self, sid: str) -> bool:
        if sid in SIGNINS_PAIR:
            return signins_finished(self.entries)
        return finished_entry(self.entries.get(sid)) is not None

    def wants(self, line: str, period: dict | None) -> dict[str, list[str]]:
        """Ce qui manque à une ligne pour cette période, par raison ; aucune : la ligne est complète."""
        sids = LINES[line]
        dated = [sid for sid in sids if sid in DATED_SOURCES and sid != "ual" and self._finished(sid)]
        failed = [sid for sid in sids if sid in self.failed]
        return {"stopped": [sid for sid in sids if sid in self.unread and sid not in failed], "failed": failed,
                "missing": [sid for sid in dated if missing_periods(self.report, sid, period)],
                "never": [sid for sid in sids if sid != "ual" and not asked_before(self.entries.get(sid)) and sid not in (*self.unread, *self.reading)
                          and not (sid == PERSISTENCE_SOURCE and parts.of(self.report, sid))]}

    def with_pair(self, wanted: set[str], changed: bool, period: dict) -> set[str]:
        """Les connexions et leur partie de l'audit unifié sont une seule lecture, redemandée en entier. Seule exception : l'une des deux a
        échoué à la première lecture, et l'autre est gardée."""
        mine = wanted & set(SIGNINS_PAIR)
        again = changed or not mine <= set(self.failed) or any(self.entries[sid].get("last_read") for sid in SIGNINS_PAIR if sid in self.entries)
        return wanted | set(SIGNINS_PAIR) if mine and (again or self._lost_since(mine, period)) else wanted

    def _lost_since(self, mine: set[str], period: dict) -> bool:
        """Entra n'a plus une partie de cette période, que la lecture gardée de l'audit unifié n'a pas : sans la redemander, elle
        manquerait."""
        caps = capabilities_from_case(self.case)
        if mine != {"signins"} or caps.has("entra_p1") is False and caps.has("entra_p2") is False:  # sans P1, tout vient déjà de lui
            return False
        lost, kept = signins_search_spans(period, [(period["from_utc"], period["to_utc"])], caps, self.now), self.entries.get("ual")
        read = kept["to_utc"] if kept and kept["status"] in DATA_STATUSES else None
        return any(read is None or parse_utc(end) > parse_utc(read) for _, end in lost)

    def whole(self, wanted: set[str], period: dict) -> set[str]:
        """Sources datées à relire en entier : rien ne manque à leurs lectures, ou l'arrêt a coupé une relecture entière. Les autres ne
        demandent que ce qui manque."""
        cut = whole_sources(self.report) & set(self.unread)
        return {sid for sid in wanted if sid in DATED_SOURCES and sid != "ual" and (sid in cut or not missing_periods(self.report, sid, period))}

    def _first_reading(self, sids: Collection[str]) -> bool:
        """La collecte en cours lit ces sources, il en reste, et aucune n'avait été lue avant elle : jusqu'à la dernière, la ligne n'est ni
        lue, ni non demandée."""
        mine = {r["run"] for r in collection_chain(self.report)}
        before = any((e := finished_entry(self.entries.get(sid))) and e.get("run") not in mine for sid in sids if sid not in NEEDED_FIRST)  # lues pour d'autres lignes aussi
        return any(sid in self.reading and not self._finished(sid) for sid in sids) and not before

    def _read_utc(self, sids: Collection[str]) -> str | None:
        """Heure de la lecture affichée de ces sources ; la plus ancienne quand elles n'ont pas été lues ensemble."""
        runs = [e["run"] for sid in sids if sid != "ual" and (e := finished_entry(self.entries.get(sid))) and e.get("run") and not e.get("before_search")]
        return run_iso(min(runs, key=run_order)) if runs else None

    def _note(self, line: str) -> str | None:
        if line != SIGNINS or not lapsed_signins(self.case, self.now):
            return None
        entry = next(e for sid in SIGNINS_PAIR if (e := self.entries.get(sid)) and e.get("last_read"))
        return (f"Relecture du {day(run_iso(entry['run']))} en échec ; Entra n'a plus cette période, la lecture du "
                f"{day(run_iso(entry['last_read']['run']))} est gardée.")

    def row(self, line: str) -> dict:
        from .readings import LABELS as SOURCES  # readings lit ce module

        found, sids = self.wants(line, self.period), LINES[line]
        why = self.locked() if line == SIGNINS else None
        if not self.collected:
            state, checked = "never", line in BASE
        else:
            asked = not (line in self.never and not found["stopped"])
            state = "read" if not any(found.values()) else "incomplete" if asked else "not_requested"
            if self._first_reading(sids) and not found["failed"]:
                state = "never"
            # Une licence qui manque ne se rattrape pas en relançant : la ligne reste à compléter, sans être cochée.
            checked = bool(found["stopped"] or set(found["failed"]) & set(failed_sources(self.case, self.now, REPAIRABLE)))
        names = ["signins" if sid == "ual" else sid for sid in found["failed"]]
        spans = sorted({tuple(s) for sid in found["missing"] for s in missing_periods(self.report, sid, self.period)})
        stopped = self.collected and bool(found["stopped"])
        # Jamais lue, il lui manque toute la période ; déjà lue, ce que la page dit manquer.
        cut = [[self.period["from_utc"], self.period["to_utc"]]] if stopped and line in DATED_LINES and self.period and not spans else []
        return {"line": line, "label": LABELS[line], "state": state, "stopped": stopped, "stopped_spans": cut,
                "failed": list(dict.fromkeys(SOURCES.get(sid, "Type de la boîte") for sid in names)),
                "missing": [list(s) for s in spans], "never": [] if state != "incomplete" else [SOURCES.get(sid, "Type de la boîte") for sid in found["never"]],
                "read_utc": self._read_utc(sids), "kept_utc": self._read_utc([*found["failed"], *found["stopped"]]), "note": self._note(line), "asked": self.collected and line not in self.never,
                "covered": [[to_iso(a), to_iso(b)] for a, b in parts.covered(self.report, sids[-1] if line != SIGNINS else "signins")] if line in DATED_LINES else [],
                "checked": checked or why is not None, "locked": why is not None, "why": why}


def view(case: Case, now: datetime, running: bool = False) -> dict:
    """Le bloc : ses lignes, son bouton, la période du dossier, les dates qu'il propose, et si elles se changent."""
    found = Lines(case, now, running)
    current = case.collected_period()
    editable = found.read and current is not None and not found.stopped
    dates = {k: found.period[k] for k in ("from_utc", "to_utc")} if found.period else None
    return {"lines": [found.row(line) for line in LINES], "button": RESUME if found.stopped else PICK if found.collected else LAUNCH,
            "resumable": found.stopped, "period": current, "dates": dates, "editable": editable, "dates_why": DATES_CHANGE}


def ticked(case: Case, now: datetime) -> list[str]:
    """Lignes cochées d'avance."""
    return [r["line"] for r in view(case, now)["lines"] if r["checked"]]


def choose(case: Case, picked: Collection[str], period: dict, now: datetime, changed: bool = False) -> tuple[list[str], set[str]]:
    """(sources à demander, celles à relire en entier) pour les lignes cochées. changed : period n'est pas celle du dossier.

    Une ligne à qui il manque quelque chose ne demande que cela ; complète, elle se relit en entier. Une source datée en échec
    alors que rien ne manque à ses lectures se relit en entier aussi. CaseError si « Connexions » manque."""
    found = Lines(case, now)
    if SIGNINS not in picked and (why := found.needs_signins(changed)):
        raise CaseError(f"{why} Aucune requête envoyée.")
    # La fin avance : l'état du compte et la boîte, qui disent l'instant de leur lecture, se relisent en entier.
    moved = changed and found.read and parse_utc(period["to_utc"]) > parse_utc(case.collected_period()["to_utc"])
    wanted: set[str] = set()
    for line in picked:
        lost = found.wants(line, period)
        sids = {sid for group in lost.values() for sid in group}
        if not sids or moved and line in STATE_LINES and line not in found.never:
            sids = set(LINES[line])
        wanted |= sids
    wanted = found.with_pair(wanted, changed, period)
    if changed or wanted & set(SIGNINS_PAIR):
        wanted |= set(NEEDED_FIRST)  # elles disent jusqu'où remonter
    user, kept = user_from_case(case), _entries(case.read_collection()).get(sources_mod.USER_SOURCE) or {}
    if kept.get("gone") or kept.get("status") == "no_account":  # le client a pu restaurer le compte
        wanted.add(sources_mod.USER_SOURCE)
    if (ACCOUNT in picked or wanted & {"entra_audit", "account_roles"} and user is None
            or TENANT_SOURCE in wanted and "proxyAddresses" not in (user or {})):  # sans ses alias, sa boîte serait mal reconnue
        wanted.add(sources_mod.USER_SOURCE)
    return [sid for sid in ALL_SOURCES if sid in wanted], found.whole(wanted, period)


def repair(case: Case, period: dict, now: datetime, more: Collection[str] = ()) -> tuple[list[str], set[str]]:
    """(sources, à relire en entier) d'un rattrapage par la ligne de commande : toute source en échec. more : recherches qui s'y ajoutent."""
    found = Lines(case, now)
    wanted = found.with_pair({*found.failed, *more}, bool(found.pending), period)
    return [sid for sid in ALL_SOURCES if sid in wanted], found.whole(wanted, period)


def finish(case: Case, period: dict, now: datetime, more: Collection[str] = ()) -> tuple[list[str], set[str]]:
    """(sources, à relire en entier) d'une reprise par la ligne de commande : ce que la collecte arrêtée n'a pas lu."""
    found = Lines(case, now)
    wanted = found.with_pair({*found.unread, *more}, False, period)
    return [sid for sid in ALL_SOURCES if sid in wanted], found.whole(wanted, period)


# --- Réglages d'audit lus avant une recherche -----------------------------------------------------------------------------------

SETTINGS_TEXT = ("Réglages d'audit jamais demandés dans ce dossier : ils sont lus d'abord, par une connexion Exchange Online en lecture seule. "
                 "Ils disent si un journal vide prouve quelque chose.")


def settings_asked(case: Case) -> bool:
    """Les réglages d'audit ont déjà été demandés dans ce dossier, avec ou sans succès ; une lecture arrêtée ne compte pas."""
    report = case.read_collection() or {}
    found = [*(report.get("sources") or []), *(e for r in collection_runs(report) for e in r.get("sources") or [])]
    return any(asked_settings(e) for e in found)


def asked_settings(entry: dict) -> bool:
    return entry["source_id"] == "mailbox_audit" and entry["status"] != "not_requested"
