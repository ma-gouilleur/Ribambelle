"""Orchestration partagée par la CLI et le web : collecte, extraction de l'activité et du point d'entrée,
géolocalisation en ligne, recherche HIBP."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from functools import wraps

import httpx

from . import activity, applications, entry, exfiltration, geo_online, identity, integrity, launches, leaks, lookups
from . import keys as keys_mod
from . import lines as lines_mod
from . import names as names_mod
from . import sources as sources_mod
from .account_search import ChoiceNeeded
from .auth import Authenticator
from .calls import TASKS as MS_TASKS
from .calls import CallLog
from .case import WITH_ENTRY, Case, CaseError, extended_period
from .collect import (ALL_SOURCES, DATED_SOURCES, ON_DEMAND, PERSISTENCE_SOURCE, SETTINGS_SOURCE, TENANT_SOURCE, ActivityExtractor, ApplicationExtractor, Collector, EntryExtractor, Launch, ProgressFn,
                      SharedFilesExtractor, activity_searches, application_searches, capabilities_from_case, certain_searches, chain_bounds, entry_searches,
                      SEARCH_NAMES, SIGNINS_PAIR, refresh_activity_derived, resolve_period, session_searches, shared_searches, span_text, to_read, ual_floor)
from .config import GRAPH_CLI_CLIENT_ID, Config
from .graph import GraphClient
from .parallel import Aside
from .readings import LABELS
from .stopping import StopSignal, TaskStopped
from .timeutil import parse_utc, run_ts, to_iso, utcnow

ConfirmFn = Callable[[list[dict]], bool]


class TaskLog:
    """Journal d'une tâche longue, écrit dans logs/<tâche>-<run>.jsonl du dossier.

    Appelé à la place de on_progress : chaque événement lui est transmis, et
    écrit avec son heure (ts_utc), sans le rapport complet de l'événement done.
    Rien n'est écrit avant start() : une tâche refusée à la confirmation ne
    laisse aucun fichier. Les événements reçus avant y sont repris.
    """

    def __init__(self, case: Case, task: str, now: datetime, on_progress: ProgressFn, notes: list[str] | None = None):
        self.case, self.task, self.run = case, task, run_ts(now)
        self.on_progress = on_progress
        self.path = None
        self.calls = CallLog()  # détail des appels, ouvert avec le journal
        self._pending: list[dict] = []
        self._guard = threading.RLock()  # plusieurs lectures à la fois : une ligne après l'autre
        self._connected = False
        for text in notes or []:  # messages émis avant la tâche (authentification dans le web)
            self({"type": "message", "text": text})

    def __call__(self, event: dict) -> None:
        with self._guard:
            line = {"ts_utc": to_iso(utcnow()), **{k: v for k, v in event.items() if k != "report"}}
            if self.path is None:
                self._pending.append(line)
            else:
                self._write(line)
            self.on_progress(event)

    def start(self) -> None:
        if self.path is None:
            self.path = self.case.new_log(self.task, self.run)
            for line in self._pending:
                self._write(line)
            self._pending = []
            if self.task in MS_TASKS:
                self.calls.open(self.case, self.path.name, lambda text: self({"type": "message", "text": text}))

    def connecting(self, auth: Authenticator, token: Callable):
        """token, le jeton d'une extraction ; à la première connexion, le journal garde son compte et ses permissions
        : arrêtée avant son premier intervalle, l'extraction n'a pas de rapport où les mettre."""
        def get():
            value = token()
            with self._guard:
                first, self._connected = not self._connected and bool(auth.account), self._connected or bool(auth.account)
            if first:
                self({"type": "connection", "text": f"Connecté avec le compte {auth.account}.", "auth": auth.auth_info()})
            return value
        return get

    def end(self, exc: BaseException | None = None) -> None:
        """Dernière ligne : issue de la tâche (done, stopped ou error), lue par Case.read_logs."""
        if self.path is None:
            return
        stopped, choice = isinstance(exc, TaskStopped), isinstance(exc, ChoiceNeeded)
        line = {"ts_utc": to_iso(utcnow()), "type": "end", "state": "stopped" if stopped else "choice" if choice else "error" if exc else "done"}
        if stopped or choice:
            line["text"] = exc.said
        elif exc is not None:
            line["text"] = str(exc) if isinstance(exc, CaseError) else f"{type(exc).__name__}: {exc}"
        self._write(line)

    def _write(self, line: dict) -> None:
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line, ensure_ascii=False, default=str) + "\n")


@contextmanager
def _logged(log: TaskLog):
    """Issue de la tâche écrite en fin de journal, succès ou exception."""
    try:
        yield log
    except BaseException as exc:
        log.end(exc)
        raise
    else:
        log.end()


def _after_stop(case: Case, cfg: Config, log: TaskLog, now: datetime | None, stop: StopSignal, stopped: TaskStopped,
                build: bool = True) -> None:
    """Fin propre d'une tâche arrêtée : la base reçoit ce qui est fini, et la recherche laissée est nommée."""
    for name in stop.searches:
        log({"type": "message", "text": f"Recherche Purview laissée chez le client, résultat non lu : « {name} »."})
    if not build:
        _read_networks(case, cfg, log)
        return
    try:
        if not case.stopped_by_an_old_version() and integrity.unsaved(case):
            log({"type": "message", "text": "Construction de case.duckdb avec ce qui est fini."})
            _build_db(case, cfg, log, now)
    except CaseError as exc:  # la base reste celle d'avant ; l'ouverture du dossier la mettra à jour
        log({"type": "message", "text": str(exc)})


def _read_networks(case: Case, cfg: Config, log: TaskLog) -> None:
    """Fin d'une tâche qui ne refait pas la base : le réseau des IP qu'elle a apportées est lu maintenant, et non quand une page les affichera
   ."""
    try:
        lookups.learn_outside(case, cfg)
    except (CaseError, OSError) as exc:  # l'ouverture du dossier le refera
        log({"type": "message", "text": f"Réseaux des IP non lus : {exc if isinstance(exc, CaseError) else type(exc).__name__}"})


def _build_db(case: Case, cfg: Config, log: TaskLog, now: datetime | None = None, saved_in: str = "raw/",
              new_data: bool = True) -> None:
    """Reconstruit case.duckdb en fin de tâche ; une page illisible l'arrête (integrity.unreadable_stops)."""
    log({"type": "built", "stats": integrity.build(case, cfg, log.task, now, saved_in, new_data)})


def _refresher(case: Case, cfg: Config, log: TaskLog, now: datetime | None) -> Callable[[str], None]:
    """Mise à jour de la base en cours de collecte ; what : « signins », les connexions viennent d'être lues, ou « sources », celles
    lues depuis. Le journal a sa propre ligne : « built » dit la fin d'une tâche."""
    def refresh(what: str) -> None:
        stats, cause = integrity.build_midway(case, cfg, now)
        if cause:
            log({"type": "message", "text": f"La base n'a pas pu être mise à jour en cours de collecte. {cause} La collecte continue ; "
                 "la base sera refaite à la fin."})
        elif stats:
            log({"type": "refreshed", "what": what, "stats": stats})
    return refresh


def _base_only(case: Case, cfg: Config, owner: str, task: str, on_progress: ProgressFn, text: str,
               now: datetime | None = None) -> None:
    """Tâche qui n'a rien à demander : si la base n'est pas à jour, elle est refaite, sans requête
   ."""
    if not integrity.stale(case):
        on_progress({"type": "message", "text": text})
        return
    with case.lock(owner, task):
        log = TaskLog(case, task, now or utcnow(), on_progress)
        log.start()
        with _logged(log):
            log({"type": "message", "text": f"{text} {launches.BASE_ONLY}"})
            with integrity.unreadable_stops(case, task, now, new_data=False):
                refresh_activity_derived(case)
            _build_db(case, cfg, log, now)


def _graph_client(token_provider, transport, sleep, log: TaskLog, stop: StopSignal) -> GraphClient:
    """Client Graph d'une tâche : ses nouveaux essais sont annoncés dans la progression, et chaque appel a sa ligne dans le détail."""
    return GraphClient(token_provider, transport=transport, stop=stop, **({"sleep": sleep} if sleep else {}),
                       on_message=lambda text: log({"type": "message", "text": text}), calls=log.calls)


def _strict(task):
    """Tâche dont chaque lecture d'un fichier de l'outil lève s'il est tenu par un autre programme (Case.strict_reads)."""
    @wraps(task)
    def launch(case: Case, *args, **kwargs):
        with case.strict_reads():
            return task(case, *args, **kwargs)
    return launch


class ConfirmationRefused(Exception):
    """L'action n'a pas été confirmée : rien n'a été lancé."""

    def __init__(self, items: list[dict], message: str | None = None):
        super().__init__(message or "Collecte annulée avant la connexion : rien n'a été créé dans le tenant "
                                    "ni écrit dans le dossier.")
        self.items = items


def certain_items(searches: list[dict], dated: bool = False) -> list[dict]:
    """Recherches que la tâche créera à coup sûr, alors qu'aucune connexion n'est nécessaire.
    dated : dans un dossier déjà lu, avec leur période, qui n'est plus toujours celle du dossier."""
    return [{"id": "audit_query", "text": f"Une recherche d'audit Purview, nommée « {s['name']} », visible des admins"
             + (f", {span_text((s['from_utc'], s['to_utc']))}." if dated else ".")} for s in searches]


def _conditional_search(cid: str) -> list[dict]:
    """Recherche des connexions quand les licences ne disent pas encore si elle sera nécessaire."""
    return [{"id": "audit_query",
             "text": "Si le tenant n'a pas Entra ID P1, ou si la période commence avant la rétention des "
                     f"connexions : une recherche d'audit Purview, nommée « m365-investigator {cid} », "
                     "visible des admins."}]


_SEARCHES = {PERSISTENCE_SOURCE: "opérations de persistance et d'administration du compte sur la période",
             TENANT_SOURCE: "commandes qui coupent l'audit et actions faites sur le compte, dans tout le tenant, sur la période"}


def consent_items(case: Case, auth: Authenticator, wanted: list[str] | None = None, certain: list[dict] | None = None, dated: bool = False) -> list[dict]:
    """Ce que la connexion et la collecte créent dans le tenant, annoncé avant la fenêtre.

    wanted : sources demandées, toutes sauf celles faites sur demande sinon ; seules leurs recherches Purview sont annoncées.
    certain : recherches qui seront créées ; celle de persistance n'est pas annoncée si elle est seulement relue.
    dated : le dossier a déjà une lecture, chaque recherche certaine est annoncée avec sa période.
    """
    if auth.client_id == GRAPH_CLI_CLIENT_ID:
        app = f"« Microsoft Graph Command Line Tools » ({auth.client_id})"
    else:
        app = f"de l'application configurée ({auth.client_id})"
    spec = sources_mod.load_sources()["tenant_changes"]
    notes = spec.get("notes") or {}
    # Même liste et mêmes mentions que le constat (collect_tenant_changes) : annoncé = constaté.
    activities = [f"{a} ({notes[a]})" if a in notes else a for a in spec["activities"]]
    cid = case.info.case_id
    items = [
        {"id": "service_principal",
         "text": f"L'application d'entreprise {app}, créée par Microsoft si elle est absente du tenant."},
        {"id": "consent",
         "text": "Un consentement délégué pour ce compte seul (oauth2PermissionGrant), avec ces permissions. "
                 "Laissez décochée la case « Consentir au nom de votre organisation ».",
         "scopes": auth.requested_scopes()},
    ]
    # La persistance et l'effacement des traces ne se cherchent que sur demande. La recherche des connexions
    # dépend des licences, connues seulement après la connexion : elle reste conditionnelle.
    on_demand = [sid for sid in ON_DEMAND if sid in (wanted or ()) and (
        certain is None or any(s["name"].startswith(f"m365-investigator {cid} {SEARCH_NAMES[sid]}") for s in certain))]
    signins = wanted is None or bool({"ual", "signins"} & set(wanted))
    known = capabilities_from_case(case).known
    if certain is not None and (known or dated and certain):  # licences connues : chaque recherche certaine, et aucune autre
        items += certain_items(certain, dated)
        if signins and not known:
            items += _conditional_search(cid)
    elif on_demand:
        for sid in on_demand:
            items.append({"id": "audit_query", "text": f"Une recherche d'audit Purview, nommée « m365-investigator {cid} {SEARCH_NAMES[sid]} », "
                                                       f"visible des admins : {_SEARCHES[sid]}."})
        if signins:
            items[-1]["text"] += (" Puis, si le tenant n'a pas Entra ID P1, ou si la période commence avant la rétention des "
                                  f"connexions : une {'seconde' if len(on_demand) == 1 else 'autre'}, nommée « m365-investigator {cid} ».")
    elif signins:
        items += _conditional_search(cid)
    items.append({"id": "audit_log",
                  "text": "Les lignes que ces créations ajoutent au journal d'audit Entra du client : "
                          + ", ".join(activities) + "."})
    return items


def settings_items(case: Case) -> list[dict]:
    """Lecture par Exchange des réglages d'audit jamais demandés, avant une recherche dans l'audit unifié."""
    return [] if lines_mod.settings_asked(case) else [{"id": "audit_settings", "text": lines_mod.SETTINGS_TEXT}]


NOTHING_TO_RETRY = "Aucune source en échec : rien à rattraper."
NOTHING_TO_RESUME = "Aucune collecte arrêtée : rien à reprendre."
NOTHING_PICKED = "Aucune ligne cochée : rien à récupérer. Aucune requête envoyée."
NO_DATES = "Une collecte arrêtée se finit sur ses dates : les changer ensuite. Aucune requête envoyée."
NOT_STARTED = "Collecte annulée : rien n'a été créé dans le tenant ni écrit dans le dossier."


def collection_plan(case: Case, now: datetime, lines: list[str] | None = None, period: dict | None = None, resume: bool = False,
                    failed_only: bool = False, persistence: bool = False, tampering: bool = False, names: list[str] | None = None) -> dict:
    """Ce qu'une collecte demandera : {"mode", "lines", "sources", "whole", "period", "bounds", "changed", "certain", "dated"}.

    lines : lignes cochées dans le bloc ; None par la ligne de commande, qui a failed_only, resume, persistence et tampering. period : bornes
    tapées, {from_utc, to_utc}. whole : sources relues en entier ; bounds : dates que le dossier prendra ; changed : ce ne sont pas
    celles d'aujourd'hui ; certain : recherches Purview créées à coup sûr ; dated : le dossier a déjà une lecture."""
    more = [sid for sid, asked in ((PERSISTENCE_SOURCE, persistence), (TENANT_SOURCE, tampering)) if asked]
    report = case.read_collection() or {}
    bounds, changed, now_known = None, False, case.signins_read()
    if lines is not None and (unknown := [line for line in lines if line not in lines_mod.LINES]):
        raise CaseError(f"ligne inconnue : {unknown[0]}")
    if resume:
        if period is not None:
            raise CaseError(NO_DATES)
        span, bounds = _asked_period(report) or _whole_period(case, now), chain_bounds(report)
        sources, whole = (lines_mod.finish(case, span, now, more) if lines is None else lines_mod.choose(case, lines, span, now))
        mode = "resume"
    elif failed_only:
        if not report:
            raise CaseError("aucune collecte sur ce dossier : faire d'abord une collecte complète. Aucune requête envoyée.")
        left = lines_mod.pending(case)
        # Des dates déjà confirmées, dont les connexions ont échoué : le rattrapage les finit sans les redemander.
        span, bounds = (left["period"], left["bounds"]) if left else (_same_period(case, now), None)
        sources, whole = lines_mod.repair(case, span, now, more)
        mode = "failed_only"
    elif lines is None:
        span, whole = _whole_period(case, now), set(DATED_SOURCES)
        sources = [sid for sid in ALL_SOURCES if sid not in ON_DEMAND or sid in more]
        mode = "select" if report else "full"
    else:
        span = _same_period(case, now)
        if period is not None:
            left, asked = lines_mod.pending(case), dict(period)
            if left and {**span, **{k: v for k, v in asked.items() if v}} == {**span, **{k: left["period"][k] for k in ("from_utc", "to_utc")}}:
                span, bounds, changed = left["period"], left["bounds"], True  # la même demande, avec le sens qu'elle avait
            else:
                found = extended_period(case, asked.get("from_utc"), asked.get("to_utc"), now)
                if changed := any(found["period"][k] != span[k] for k in ("from_utc", "to_utc")):
                    span, bounds = found["period"], found["bounds"]
        sources, whole = lines_mod.choose(case, lines, span, now, changed)
        mode = "extend" if changed else "select" if report else "full"
    return {"mode": mode, "lines": lines, "sources": sources, "whole": whole, "period": span, "bounds": bounds, "changed": changed, "dated": now_known,
            "certain": certain_searches(case, span, now, sources, whole, reread=lines is not None or resume or failed_only, names=names), "names": names_mod.chosen(case, names)}


def _same_period(case: Case, now: datetime) -> dict:
    """Période d'une collecte qui ne change pas les dates : celle du dossier, ou celle de sa première collecte dont les connexions ont
    échoué. Sans période enregistrée, elle se calcule."""
    report = case.read_collection() or {}
    if case.signins_read() and (period := case.collected_period()):
        return {"mode": "fixed", **period}
    return _asked_period(report) or _whole_period(case, now)


def _asked_period(report: dict) -> dict | None:
    """Période de la collecte qu'on relance, comme si elle avait été saisie : « maximale » ne vaut que le jour de la première collecte ;
    ensuite Entra en perd un morceau chaque jour, que l'audit unifié a encore."""
    return {**period, "mode": "fixed"} if (period := report.get("period")) else None


def _whole_period(case: Case, now: datetime) -> dict:
    """Période d'une collecte complète. Dans un dossier déjà lu, son début reste celui du dossier, même laissé vide à la création : les
    premières connexions ne doivent pas quitter les pages, et une période calculée peut être vide
    quand la fin est ancienne."""
    read = case.collected_period() if case.signins_read() and case.info.from_utc is None else None
    if read is None:
        return resolve_period(case.info, now)
    start = min(parse_utc(read["from_utc"]), now - timedelta(days=sources_mod.max_period_days()))
    end = parse_utc(case.info.to_utc) if case.info.to_utc else now
    return {"mode": "max" if start < parse_utc(read["from_utc"]) else "fixed", "from_utc": to_iso(start), "to_utc": to_iso(end)}


def collection_items(case: Case, plan: dict, auth: Authenticator | None = None) -> list[dict]:
    """Confirmation d'une collecte, annoncée avant toute requête : les nouvelles dates, ce que chaque ligne
    lira, ce qui n'est pas demandé, puis les recherches Purview, les réglages d'audit et ce que crée la connexion."""
    period, wanted = plan["period"], plan["sources"]
    report, caps, now = case.read_collection(), capabilities_from_case(case), utcnow()
    items = [{"id": "period", "text": f"Nouvelle période du dossier : {span_text((period['from_utc'], period['to_utc']))}."}] if plan["bounds"] else []
    idle = []
    for line, sids in lines_mod.LINES.items():
        mine = [sid for sid in sids if sid in wanted and (sid != sources_mod.USER_SOURCE or set(wanted) & set(lines_mod.LINES[lines_mod.SIGNINS]) - {sid})]
        dated = next((sid for sid in mine if sid in DATED_SOURCES), None)
        spans = to_read(report, "signins" if dated == "ual" else dated, period, plan["whole"], caps, now) if dated else []
        label = lines_mod.LABELS[line]
        if spans:
            items.append({"id": "reading", "source_id": dated, "text": f"{label} : {', puis '.join(map(span_text, spans))}."})
        elif mine:
            items.append({"id": "reading", "source_id": mine[0], "text": f"{label} : {', '.join(LABELS.get(sid, 'Type de la boîte') for sid in mine if sid not in DATED_SOURCES)}."})
        if not mine:
            idle.append(label)
    if idle:
        items.append({"id": "not_requested", "text": f"Non demandé : {', '.join(idle)}."})
    if under := [{"names": plan["names"]}] if PERSISTENCE_SOURCE in wanted or plan["certain"] and set(SIGNINS_PAIR) & set(wanted) else []:
        items += names_items(case, under)
    settings = [] if SETTINGS_SOURCE in wanted or not plan["certain"] and not set(ON_DEMAND) & set(wanted) else settings_items(case)
    searches = certain_items(plan["certain"], plan["dated"])
    if auth is None or not wanted or not auth.needs_interactive(case.info.tenant):
        return items + searches + settings
    return items + consent_items(case, auth, wanted, plan["certain"], plan["dated"]) + settings


def needs_confirmation(plan: dict, auth: Authenticator | None, tenant: str) -> bool:
    """Dates qui changent, connexion nécessaire, ou recherche Purview certaine."""
    return plan["changed"] or auth is not None and bool(plan["sources"] and auth.needs_interactive(tenant) or plan["certain"])


@_strict
def run_collection(
    case: Case,
    cfg: Config,
    owner: str,
    on_progress: ProgressFn,
    confirm: ConfirmFn | None = None,
    authenticator: Authenticator | None = None,
    graph_transport: httpx.BaseTransport | None = None,
    token_provider: Callable[[], str] | None = None,
    exo_runner: Callable[[dict], Iterator[dict]] | None = None,
    sleep: Callable[[float], None] | None = None,
    now: datetime | None = None,
    failed_only: bool = False,
    notes: list[str] | None = None,
    persistence: bool = False,
    tampering: bool = False,
    resume: bool = False,
    lines: list[str] | None = None,
    period: dict | None = None,
    stop: StopSignal | None = None,
    names: list[str] | None = None,
) -> dict:
    """Pose le verrou, collecte les sources demandées, puis reconstruit case.duckdb.

    lines : lignes cochées dans 1 Collecte (lines.LINES), et period, les dates tapées
    {from_utc, to_utc} quand elles changent. Sans lines, c'est la ligne
    de commande : tout sauf les recherches faites sur demande, et ses options. persistence : faire aussi la
    recherche Purview de persistance (ual_persistence) ; tampering : celle du tenant (ual_tenant). failed_only : seules les sources
    en échec. Sans collecte précédente : CaseError ; sans source en échec : un message, ni connexion ni
    requête. resume : reprise d'une collecte arrêtée, sur sa période. stop : arrêt demandé en cours de
    route ; la base reçoit ce qui est fini, puis TaskStopped est levée. ChoiceNeeded : l'adresse du dossier n'est à personne, et rien n'est
    gardé de ce lancement avant que le compte soit choisi (account_search.chosen). confirm(items) est appelée avant
    toute requête quand needs_confirmation le dit ; sans confirmation, ConfirmationRefused est
    levée et rien n'est écrit. Le journal va dans logs/collect-<run>.jsonl ;
    notes : messages émis avant l'appel (web). token_provider, graph_transport,
    exo_runner, authenticator (MSAL simulé) et now ne servent qu'aux tests.
    """
    clock, now = now, now or utcnow()
    integrity.require_tool_files(case)
    stop = stop or StopSignal()
    if resume and not case.collection_unfinished():
        _base_only(case, cfg, owner, "collect", on_progress, NOTHING_TO_RESUME, clock)
        return case.read_collection()
    if failed_only or lines is not None and not resume:
        integrity.require_no_stopped_collection(case)
    # Ligne inconnue, « Connexions » décochée, période vide ou refusée : CaseError avant toute connexion.
    plan = collection_plan(case, now, lines, period, resume, failed_only, persistence, tampering, names)
    wanted = plan["sources"]
    if failed_only and not wanted:
        _base_only(case, cfg, owner, "collect", on_progress, NOTHING_TO_RETRY, clock)
        return case.read_collection()
    if lines is not None and not lines and not resume:
        raise CaseError(NOTHING_PICKED)
    log = TaskLog(case, "collect", now, on_progress, notes)
    with case.lock(owner, "collect"):
        exo_token = None
        analyst = None
        auth = None
        if token_provider is None:
            auth = authenticator or Authenticator(cfg.client_id)
            auth.stop = stop
            auth.on_message = lambda text: log({"type": "message", "text": text})
        if needs_confirmation(plan, auth, case.info.tenant):
            items = collection_items(case, plan, auth)
            if confirm is None or not confirm(items):
                raise ConfirmationRefused(items, None if auth and wanted and auth.needs_interactive(case.info.tenant) else NOT_STARTED)
        if auth is not None:
            token_provider = auth.graph_token
            exo_token = auth.exo_token
            analyst = lambda: auth.account  # noqa: E731
        log.start()
        with _logged(log):
            graph = _graph_client(token_provider, graph_transport, sleep, log, stop)
            try:
                kwargs = {"exo_runner": exo_runner, "exo_token": exo_token, "analyst": analyst, "auth": auth, "stop": stop,
                          "now": now, "period": plan["period"], "retry": None if lines is None and not (resume or failed_only) else wanted,
                          "persistence": persistence, "tampering": tampering, "mode": plan["mode"], "lines": lines, "whole": plan["whole"], "bounds": plan["bounds"],
                          "refresh": _refresher(case, cfg, log, clock), "names": names}
                if sleep:
                    kwargs["sleep"] = sleep
                with integrity.unreadable_stops(case, "collect", clock):
                    report = Collector(case, graph, log, **kwargs).run_all()
            except TaskStopped as exc:
                _after_stop(case, cfg, log, clock, stop, exc)
                raise
            finally:
                graph.close()
            log({"type": "message", "text": "Construction de case.duckdb et calcul des détections."})
            _build_db(case, cfg, log, clock, new_data=integrity.saved_data(report))
        return report


# --- Extraction de l'activité ------------------------------------------------------

NO_MALICIOUS = ("aucune session malveillante : cocher les sessions malveillantes avant d'extraire l'activité. "
                "Aucune requête envoyée.")


def _bounds(searches: list[dict]) -> list[dict]:
    return [{"from_utc": s["from_utc"], "to_utc": s["to_utc"]} for s in searches]


def reread_items(searches: list[dict]) -> list[dict]:
    """Recherches qu'une tâche arrêtée a créées et qui sont relues, sans rien créer."""
    found = [s for s in searches if s["query"]]
    if not found:
        return []
    text = ("1 recherche déjà créée chez le client par une tâche arrêtée, relue sans être recréée :" if len(found) == 1 else
            f"{len(found)} recherches déjà créées chez le client par une tâche arrêtée, relues sans être recréées :")
    return [{"id": "reread", "text": text, "intervals": _bounds(found),
             "queries": [{"name": s["name"], "created_utc": s["query"].get("created_utc")} for s in found]}]


def shown_intervals(items: list[dict]) -> list[dict]:
    """Intervalles annoncés dans une confirmation, à créer et à relire, dans l'ordre des dates."""
    return sorted((i for item in items if item["id"] in ("activity_queries", "entry_queries", "reread")
                   for i in item.get("intervals") or []), key=lambda i: (i["from_utc"], i["to_utc"]))


NO_SESSION_ID = "Aucune session cochée malveillante n'a d'identifiant : aucune ne peut être cherchée dans l'audit unifié."
# « 200 per day » pour tout le tenant.
MANY_SEARCHES, A_DAY = 100, "Microsoft ne garantit que 200 recherches par jour pour tout le tenant."


def session_items(case: Case, todo: list[tuple], pseudo: int) -> list[dict]:
    """Recherches par session que l'extraction va créer, puis celles qu'elle relira. pseudo : nombre de
    sessions cochées qui ne peuvent pas être cherchées."""
    searches = session_searches(case, todo, case.read_activity())
    new, out = [s for s in searches if not s["query"]], []
    asked = lambda found: [{"session": s["session"], "from_utc": s["from_utc"], "to_utc": s["to_utc"]} for s in found]  # noqa: E731
    if new:
        n, names = len(new), [f"« {s['name']} »" for s in new]
        head = ("1 recherche Purview sera créée, pour la session cochée malveillante" if n == 1
                else f"{n} recherches Purview seront créées, une par session cochée malveillante")
        named = names[0] if n == 1 else f"{names[0]} {'et' if n == 2 else 'à'} {names[-1]}"
        notes = [("1 session cochée n'a pas d'identifiant : elle ne peut pas être cherchée." if pseudo == 1
                  else f"{pseudo} sessions cochées n'ont pas d'identifiant : elles ne peuvent pas être cherchées.")] if pseudo else []
        notes += [A_DAY] if n > MANY_SEARCHES else []
        out.append({"id": "session_queries", "text": f"{head} : {named}, visible{'s' if n > 1 else ''} des admins du client, sur la période :",
                    "intervals": [dict(p) for p in dict.fromkeys(tuple(b.items()) for b in _bounds(new))], "sessions": asked(new),
                    **({"note": " ".join(notes)} if notes else {})})
    out += [{**i, "id": "session_reread", "sessions": asked([s for s in searches if s["query"]])} for i in reread_items(searches)]
    return out


def alone_text(case: Case) -> str:
    """Le nom que cherche une demande dont la confirmation n'en dit rien : dit quand une autre, partie avec elle, en cherche d'autres."""
    return f"Compte cherché sous : {names_mod.label(case.info.upn)}."


def shown_sessions(items: list[dict]) -> list[dict]:
    """Sessions qu'une confirmation annonce : elle ne vaut que pour elles."""
    return sorted((s for item in items for s in item.get("sessions") or []), key=lambda s: (s["session"], s["from_utc"]))


def names_items(case: Case, searches: list[dict]) -> list[dict]:
    """Tous les noms sous lesquels ces recherches cherchent le compte ; rien pour un compte
    cherché sous sa seule adresse, qui est celle du dossier : la confirmation d'avant ne change pas."""
    found = dict.fromkeys(n for s in searches for n in names_mod.of(s, case.info.upn))
    if not found or list(found) == [case.info.upn] == [identity.of(case).base]:
        return []
    return [{"id": "names", "text": f"Compte cherché sous : {', '.join(map(names_mod.label, found))}."}]


def activity_items(case: Case, intervals: list[tuple], auth: Authenticator | None = None, sessions: dict | None = None) -> list[dict]:
    """Ce que l'extraction va créer dans le tenant, annoncé avant toute requête. sessions : activity.session_plan, quand elles sont cherchées
    aussi."""
    searches = activity_searches(case, intervals, case.read_activity())
    new, items = [s for s in searches if not s["query"]], []
    if new:
        n = len(new)
        queries = (f"{n} recherche d'audit Purview, visible des admins du client" if n == 1
                   else f"{n} recherches d'audit Purview, visibles des admins du client")
        items.append({"id": "activity_queries",
                      "text": f"{queries}, nommée(s) « m365-investigator {case.info.case_id} activité <n> », "
                              "une par intervalle :",
                      "intervals": _bounds(new)})
    items += reread_items(searches)
    items += (session_items(case, sessions["todo"], sessions["pseudo"]) if sessions else [])
    items += names_items(case, [*searches, *(session_searches(case, sessions["todo"], case.read_activity()) if sessions else [])]) + settings_items(case)
    return items + login_items(case, auth)


def login_items(case: Case, auth: Authenticator | None) -> list[dict]:
    """Ce que la connexion d'une extraction crée, quand il en faut une : l'application et le consentement."""
    if auth is None or not auth.needs_interactive(case.info.tenant):
        return []
    return [i for i in consent_items(case, auth) if i["id"] != "audit_query"]


def common_items(case: Case, intervals: list[tuple], sessions: dict | None, p: dict | None, auth: Authenticator | None = None) -> list[dict]:
    """Confirmation de l'activité et du point d'entrée extraits ensemble : ce que chacune annonce, sans rien
    répéter. p : entry_plan, None s'il ne reste rien au point d'entrée."""
    if p is None:
        return activity_items(case, intervals, auth, sessions)
    items = activity_items(case, intervals, None, sessions) if intervals or sessions and sessions["todo"] else []
    point = entry_items(case, p)
    # Tous les noms cherchés, et pour laquelle des deux demandes s'ils diffèrent.
    mine, theirs = (next((i["text"] for i in found if i["id"] == "names"), None) for found in (items, point))
    if items and mine != theirs:
        said = [f"{task} : {text[0].lower()}{text[1:]}" for task, text in (("Activité", mine or alone_text(case)), ("Point d'entrée", theirs or alone_text(case)))]
        items = [i for i in items if i["id"] != "names"] + [{"id": "names", "text": " ".join(said)}]
        point = [i for i in point if i["id"] != "names"]
    for item in point:
        same = next((i for i in items if i["id"] == item["id"]), None)
        if same is None:
            items.append(item)
        elif item["id"] == "reread":  # les deux relisent des recherches : une seule phrase
            both = [*activity_searches(case, intervals, case.read_activity()), *_entry_searches(case, p)]
            items[items.index(same)] = reread_items(both)[0]
    return items + login_items(case, auth)


def activity_plan(case: Case, cfg: Config, asked: list[str] | None = None) -> list[tuple]:
    """Recherches à faire, [(début, fin, noms)] ; asked : names.chosen ; CaseError s'il n'y a aucune session malveillante."""
    p = activity.plan(case, cfg, asked)
    if not p["ranges"]:
        raise CaseError(NO_MALICIOUS)
    return [(to_iso(a), to_iso(b), who) for a, b, who in p["searches"]]


@_strict
def run_activity_extraction(
    case: Case,
    cfg: Config,
    owner: str,
    on_progress: ProgressFn,
    confirm: ConfirmFn | None = None,
    authenticator: Authenticator | None = None,
    graph_transport: httpx.BaseTransport | None = None,
    token_provider: Callable[[], str] | None = None,
    exo_runner: Callable[[dict], Iterator[dict]] | None = None,
    sleep: Callable[[float], None] | None = None,
    now: datetime | None = None,
    notes: list[str] | None = None,
    stop: StopSignal | None = None,
    by_session: bool = False,
    with_entry: bool = False,
    names: list[str] | None = None,
    only_sessions: list[str] | None = None,
) -> dict | None:
    """Extrait l'UAL sur les intervalles non couverts des plages malveillantes, puis reconstruit la base.

    by_session : cherche aussi chaque session cochée par son identifiant, sur toute la période du dossier ;
    only_sessions : celles-là seulement.
    with_entry : extrait en même temps ce qui reste du point d'entrée. names : noms du compte cochés pour
    ce lancement, None pour ceux du départ.

    confirm(items) est toujours appelée dès qu'au moins une requête sera créée,
    connexion interactive ou non ; sans confirmation, ConfirmationRefused est
    levée et rien n'est créé ni écrit. Si tout est déjà couvert : ni
    confirmation ni requête, seulement la reconstruction de case.duckdb. Le
    journal va dans logs/activity-<run>.jsonl.
    """
    clock, now = now, now or utcnow()
    integrity.require_tool_files(case)
    integrity.require_signins(case)
    stop = stop or StopSignal()
    asked = names_mod.chosen(case, names)
    intervals = activity_plan(case, cfg, asked)  # aucune session malveillante : CaseError avant toute connexion
    sessions = activity.session_plan(case, asked, only_sessions) if by_session else None
    p = entry_plan(case, cfg, now, asked) if with_entry else None
    log = TaskLog(case, "activity", now, on_progress, notes)
    if p is not None and not entry.has_work(p):
        log({"type": "message", "text": _entry_done(case)})
        p = None
    searching = bool(intervals or sessions and sessions["todo"])
    work = searching or p is not None
    with case.lock(owner, "activity"):
        auth = None
        if work:
            if token_provider is None:
                auth = authenticator or Authenticator(cfg.client_id)
                auth.stop = stop
                auth.on_message = lambda text: log({"type": "message", "text": text})
            items = common_items(case, intervals, sessions, p, auth)
            if confirm is None or not confirm(items):
                raise ConfirmationRefused(items, "Extraction annulée : aucune recherche d'audit créée, "
                                                 "rien d'écrit dans le dossier.")
        log.start()
        failed = None  # le point d'entrée a échoué : dit une fois l'activité dans la base
        with _logged(log):
            if p is not None:
                log({"type": "message", "text": WITH_ENTRY})
            if sessions and not sessions["ids"]:
                log({"type": "message", "text": NO_SESSION_ID})
            if work:
                exo_token = analyst = None
                if auth is not None:
                    token_provider = log.connecting(auth, auth.graph_token)
                    exo_token = log.connecting(auth, auth.exo_token)
                    analyst = lambda: auth.account  # noqa: E731
                    if p is not None and not p["searches"]:  # le suivi des messages part aussitôt : cette fenêtre passe avant celle d'Exchange
                        _sign_in(auth, token_provider, log)
                graph, launch = _graph_client(token_provider, graph_transport, sleep, log, stop), Launch(exo_runner)
                try:
                    kwargs = {"launch": launch, "exo_token": exo_token, "analyst": analyst, "auth": auth, "now": now, "stop": stop}
                    if sleep:
                        kwargs["sleep"] = sleep
                    with integrity.unreadable_stops(case, "activity", clock):  # comptes dérivés relus sur toutes les pages d'activité
                        tasks = [ActivityExtractor(case, graph, intervals, sessions and sessions["todo"], on_progress=log, **kwargs)] if searching else []
                        if p is not None:
                            tasks.append(EntryExtractor(case, graph, p, on_progress=_all_but_done(log) if searching else log, **kwargs))
                        failed = _at_once(tasks, stop)
                except TaskStopped as exc:
                    _after_stop(case, cfg, log, clock, stop, exc)
                    raise
                finally:
                    launch.close()
                    graph.close()
            else:
                log({"type": "message", "text": launches.ALL_SEARCHED if sessions and sessions["ids"] else launches.ALL_EXTRACTED})
                # Une page remise en place après un arrêt : comptes à refaire.
                with integrity.unreadable_stops(case, "activity", clock, new_data=False):
                    refresh_activity_derived(case)
            log({"type": "message", "text": "Construction de case.duckdb."})
            _build_db(case, cfg, log, clock, new_data=searching and integrity.saved_data(case.read_activity()))
            if failed:
                raise failed
        return case.read_activity()


def _all_but_done(log: TaskLog) -> ProgressFn:
    """Une seule des deux extractions dit la tâche finie."""
    return lambda event: None if event["type"] == "done" else log(event)


def _at_once(tasks: list, stop: StopSignal) -> Exception | None:
    """Mène ces extractions ensemble, dans l'ordre où elles sont données pour leurs échecs ; celui de l'une n'arrête pas l'autre. Lève un arrêt ou
    l'échec de la première ; rend celui de la seconde."""
    others = [Aside(t.run_all) for t in tasks[1:]]
    errors: list[BaseException | None] = []
    for run in (tasks[0].run_all, *(o.wait for o in others)):
        try:
            run()
            errors.append(None)
        except BaseException as exc:
            if not isinstance(exc, Exception):  # arrêt demandé ou brutal : rien ne continue
                stop.request()
            errors.append(exc)
    if halted := next((e for e in errors if e is not None and not isinstance(e, Exception)), None):
        raise halted
    if errors[0]:
        raise errors[0]
    return next(filter(None, errors[1:]), None)


def _sign_in(auth: Authenticator, token_provider: Callable[[], str], log: TaskLog) -> None:
    """Aucune recherche ne demandera ce jeton : sans lui, le lancement ne dirait ni le compte ni ses permissions
   . Refusé, le suivi des messages continue par Exchange."""
    try:
        token_provider()
    except Exception as exc:  # AuthError, déjà dite par auth.on_message, ou MSAL sans réseau
        if not auth.login_error:
            log({"type": "message", "text": f"Connexion à Microsoft Graph en échec : {exc}"})


# --- Point d'entrée -------------------------------------------------------------------

NO_ENTRY_ANCHOR = ("aucune session malveillante, aucune fenêtre posée : pas de point d'entrée. Cocher la session malveillante la "
                   "plus ancienne, ou poser une fenêtre dans 4 Point d'entrée, avant d'extraire. Aucune requête envoyée.")


def entry_plan(case: Case, cfg: Config, now: datetime | None = None, asked: list[str] | None = None) -> dict:
    """Fenêtre, intervalles UAL et messages à tracer ; CaseError sans session malveillante ni fenêtre posée."""
    p = entry.pending(case, cfg, now, asked)
    if p["window"] is None:
        raise CaseError(NO_ENTRY_ANCHOR)
    return p


def _entry_searches(case: Case, p: dict) -> list[dict]:
    return entry_searches(case, [(to_iso(a), to_iso(b), who) for a, b, who in p["searches"]], case.read_entry())


def _entry_done(case: Case) -> str:
    """Pourquoi rien n'est demandé pour le point d'entrée."""
    lost = ", ".join(f"{rel} ({reason})" for rel, reason in entry.unread_files(case).items())
    return (f"Fichier illisible : {lost}. On ne sait pas s'il reste du travail ; aucune requête n'a été envoyée. Voir 1 Collecte." if lost
            else "Fenêtre déjà extraite et messages déjà tracés : aucune requête.")


def entry_items(case: Case, p: dict, auth: Authenticator | None = None) -> list[dict]:
    """Ce que l'extraction du point d'entrée va créer ou lire dans le tenant, annoncé avant toute requête."""
    items = []
    searches = _entry_searches(case, p)
    if new := [s for s in searches if not s["query"]]:
        names = ", ".join(f"« {s['name']} »" for s in new)
        n = len(new)
        queries = ("1 recherche d'audit Purview, visible des admins du client" if n == 1
                   else f"{n} recherches d'audit Purview, visibles des admins du client")
        items.append({"id": "entry_queries",
                      "text": f"{queries}, nommée(s) {names} : MailItemsAccessed et UserAccepted du compte sur l'intervalle :",
                      "intervals": _bounds(new)})
    items += reread_items(searches) + (settings_items(case) if searches else [])
    which = f"la fenêtre {entry.posed_text(p['set_utc'])}" if p["set_utc"] else "la fenêtre"
    items.append({"id": "message_trace",
                  "text": "Une connexion Exchange Online (lecture seule, Get-MessageTraceV2) : expéditeur et objet "
                          "des messages lus et, si un dossier a été synchronisé, des messages reçus "
                          f"dans {which} :",
                  "intervals": [entry.bounds(p["window"])]})
    received = [{"names": [address]} for address, _, _ in p["recipients"] if p["traceable"]]
    return items + names_items(case, [*searches, *received]) + login_items(case, auth)


def shown_window(items: list[dict]) -> dict | None:
    """Fenêtre annoncée par la confirmation d'une extraction du point d'entrée : sans recherche à créer, elle seule distingue deux
    fenêtres."""
    return next((i["intervals"][0] for i in items if i["id"] == "message_trace"), None)


@_strict
def run_entry_extraction(
    case: Case,
    cfg: Config,
    owner: str,
    on_progress: ProgressFn,
    confirm: ConfirmFn | None = None,
    authenticator: Authenticator | None = None,
    graph_transport: httpx.BaseTransport | None = None,
    token_provider: Callable[[], str] | None = None,
    exo_runner: Callable[[dict], Iterator[dict]] | None = None,
    sleep: Callable[[float], None] | None = None,
    now: datetime | None = None,
    notes: list[str] | None = None,
    stop: StopSignal | None = None,
    names: list[str] | None = None,
) -> dict | None:
    """MailItemsAccessed de la fenêtre, puis message trace des messages lus.

    Sans session malveillante ni fenêtre posée : CaseError avant toute connexion. Tout déjà
    couvert et tracé : ni confirmation ni requête. Sinon confirm(items) est
    toujours appelée ; sans confirmation, ConfirmationRefused est levée et rien
    n'est créé ni écrit. case.duckdb n'est pas reconstruite : rien du point
    d'entrée n'y est stocké. Le journal va dans logs/entry-<run>.jsonl.
    """
    now = now or utcnow()
    stop = stop or StopSignal()
    integrity.require_tool_files(case)
    p = entry_plan(case, cfg, now, names_mod.chosen(case, names))
    with case.lock(owner, "entry"):
        if not entry.has_work(p):
            on_progress({"type": "message", "text": _entry_done(case)})
            return case.read_entry()
        log = TaskLog(case, "entry", now, on_progress, notes)
        auth = None
        if token_provider is None:
            auth = authenticator or Authenticator(cfg.client_id)
            auth.stop = stop
            auth.on_message = lambda text: log({"type": "message", "text": text})
        items = entry_items(case, p, auth)
        if confirm is None or not confirm(items):
            raise ConfirmationRefused(items, "Extraction annulée : aucune recherche d'audit créée, aucun message "
                                             "tracé, rien d'écrit dans le dossier.")
        exo_token = analyst = None
        if auth is not None:
            token_provider = log.connecting(auth, auth.graph_token)
            exo_token = log.connecting(auth, auth.exo_token)
            analyst = lambda: auth.account  # noqa: E731
        log.start()
        with _logged(log):
            if auth is not None and not p["searches"]:
                _sign_in(auth, token_provider, log)
            graph = _graph_client(token_provider, graph_transport, sleep, log, stop)
            try:
                kwargs = {"exo_runner": exo_runner, "exo_token": exo_token, "analyst": analyst, "auth": auth, "now": now, "stop": stop}
                if sleep:
                    kwargs["sleep"] = sleep
                report = EntryExtractor(case, graph, p, on_progress=log, **kwargs).run_all()
                _read_networks(case, cfg, log)
                return report
            except TaskStopped as exc:
                _after_stop(case, cfg, log, now, stop, exc, build=False)
                raise
            finally:
                graph.close()


# --- Fichiers partagés --------------------------------

NO_SHARED = ("aucun partage dans l'activité extraite : rien à rechercher. Aucune requête envoyée.")


def shared_plan(case: Case, now: datetime | None = None) -> dict:
    """Chemins et période de la recherche ; CaseError sans partage dans l'activité extraite."""
    now = now or utcnow()
    paths, oldest = exfiltration.shared_targets(case)
    if not paths or oldest is None:
        raise CaseError(NO_SHARED)
    start, note = ual_floor(case, parse_utc(oldest), now)
    [search] = shared_searches(case, paths, to_iso(start), to_iso(now), case.read_shared())
    return {"paths": paths, "oldest": parse_utc(oldest), "from_utc": to_iso(start), "to_utc": search["to_utc"],
            "note": note, "search": search}


def shared_items(case: Case, p: dict, auth: Authenticator | None = None) -> list[dict]:
    """Ce que la recherche va créer dans le tenant, annoncé avant toute requête : nom, chemins, période."""
    search = p["search"]
    created = ("1 recherche déjà créée chez le client par une tâche arrêtée, relue sans être recréée" if search["query"]
               else "1 recherche d'audit Purview, visible des admins du client")
    items = [{"id": "shared_query",
              "text": f"{created}, nommée « {search['name']} » : tous les accès, par tout compte, aux "
                      f"{len(p['paths'])} chemin(s) partagé(s) par le compte, sur la période :",
              **({"queries": [{"name": search["name"], "created_utc": search["query"].get("created_utc")}]} if search["query"] else {}),
              "paths": p["paths"], "intervals": [{"from_utc": p["from_utc"], "to_utc": p["to_utc"]}]}]
    if p.get("note"):  # raison de rétention de l'UAL (début non ramené) : dite sous la période
        items[0]["note"] = p["note"]
    items += settings_items(case)
    if auth is not None and auth.needs_interactive(case.info.tenant):
        items += [i for i in consent_items(case, auth) if i["id"] != "audit_query"]
    return items


@_strict
def run_shared_search(
    case: Case,
    cfg: Config,
    owner: str,
    on_progress: ProgressFn,
    confirm: ConfirmFn | None = None,
    authenticator: Authenticator | None = None,
    graph_transport: httpx.BaseTransport | None = None,
    token_provider: Callable[[], str] | None = None,
    exo_runner: Callable[[dict], Iterator[dict]] | None = None,
    sleep: Callable[[float], None] | None = None,
    now: datetime | None = None,
    notes: list[str] | None = None,
    stop: StopSignal | None = None,
) -> dict:
    """Une recherche des accès aux fichiers partagés par le compte, du plus ancien partage au lancement.

    Sans partage : CaseError avant toute connexion. confirm(items) est toujours
    appelée ; sans confirmation, ConfirmationRefused est levée et rien n'est créé
    ni écrit. Le journal va dans logs/shared-<run>.jsonl.
    """
    now = now or utcnow()
    stop = stop or StopSignal()
    integrity.require_tool_files(case)
    p = shared_plan(case, now)
    with case.lock(owner, "shared"):
        log = TaskLog(case, "shared", now, on_progress, notes)
        auth = None
        if token_provider is None:
            auth = authenticator or Authenticator(cfg.client_id)
            auth.stop = stop
            auth.on_message = lambda text: log({"type": "message", "text": text})
        items = shared_items(case, p, auth)
        if confirm is None or not confirm(items):
            raise ConfirmationRefused(items, "Recherche annulée : aucune recherche d'audit créée, "
                                             "rien d'écrit dans le dossier.")
        exo_token = analyst = None
        if auth is not None:
            token_provider = log.connecting(auth, auth.graph_token)
            exo_token = log.connecting(auth, auth.exo_token)
            analyst = lambda: auth.account  # noqa: E731
        log.start()
        with _logged(log):
            graph = _graph_client(token_provider, graph_transport, sleep, log, stop)
            try:
                kwargs = {"exo_runner": exo_runner, "exo_token": exo_token, "analyst": analyst, "auth": auth, "now": now, "stop": stop}
                if sleep:
                    kwargs["sleep"] = sleep
                report = SharedFilesExtractor(case, graph, p["paths"], p["oldest"], on_progress=log, **kwargs).run_all()
                _read_networks(case, cfg, log)
                return report
            except TaskStopped as exc:
                _after_stop(case, cfg, log, now, stop, exc, build=False)
                raise
            finally:
                graph.close()


# --- Applications ------------------------------------------------------------------

NO_APPLICATION = "Aucune application cochée. Aucune requête envoyée."
LONG_SEARCH = "Sur toutes les boîtes, la recherche peut être longue si toute l'entreprise utilise l'application."


def application_plan(case: Case, wanted: list[tuple[str, str]], asked: list[str] | None = None) -> list[dict]:
    """Recherches qui restent à faire ; asked : names.chosen ; CaseError si rien n'est coché, ou si une application n'est pas dans la liste."""
    known = {a.app_id for a in applications.listed(case)}
    if not wanted:
        raise CaseError(NO_APPLICATION)
    wanted = list({app.lower(): (app.lower(), scope) for app, scope in wanted}.values())
    for app, scope in wanted:
        if app not in known:
            raise CaseError(f"application absente de la liste du dossier : {app}. Aucune requête envoyée.")
        if scope not in applications.SCOPES:
            raise CaseError(f"portée inconnue : {scope}. Aucune requête envoyée.")
    return applications.plan(case, wanted, asked)


def application_items(case: Case, todo: list[dict], auth: Authenticator | None = None) -> list[dict]:
    """Ce que les recherches vont créer, une ligne par application, annoncé avant toute requête."""
    searches = application_searches(case, todo, case.read_applications())
    new, items = [s for s in searches if not s["query"]], []
    asked = lambda found: [{k: s[k] for k in ("app", "scope", "from_utc", "to_utc")} for s in found]  # noqa: E731
    if new:
        n = len(new)
        items.append({"id": "application_queries", "text": ("1 recherche Purview sera créée, visible des admins du client :" if n == 1 else
                                                            f"{n} recherches Purview seront créées, visibles des admins du client :"), "apps": asked(new)})
        items += [{"id": "application_query", "text": f"« {s['name']} » : {s['name_shown']}, {applications.SCOPE_LABELS[s['scope']]}, {span_text((s['from_utc'], s['to_utc']))}."} for s in new]
        notes = [*([LONG_SEARCH] if any(s["scope"] == applications.ALL for s in new) else []), *([A_DAY] if n > MANY_SEARCHES else [])]
        if notes:
            items[-1]["note"] = " ".join(notes)
    items += [{**i, "apps": asked([s for s in searches if s["query"]])} for i in reread_items(searches)]
    items += names_items(case, [s for s in searches if s["scope"] == applications.ACCOUNT]) + settings_items(case)
    if auth is not None and auth.needs_interactive(case.info.tenant):
        items += [i for i in consent_items(case, auth) if i["id"] != "audit_query"]
    return items


def shown_apps(items: list[dict]) -> list[dict]:
    """Recherches qu'une confirmation annonce : elle ne vaut que pour elles."""
    return sorted((a for item in items for a in item.get("apps") or []), key=lambda a: (a["app"], a["scope"], a["from_utc"]))


@_strict
def run_application_search(
    case: Case,
    cfg: Config,
    wanted: list[tuple[str, str]],
    owner: str,
    on_progress: ProgressFn,
    confirm: ConfirmFn | None = None,
    authenticator: Authenticator | None = None,
    graph_transport: httpx.BaseTransport | None = None,
    token_provider: Callable[[], str] | None = None,
    exo_runner: Callable[[dict], Iterator[dict]] | None = None,
    sleep: Callable[[float], None] | None = None,
    now: datetime | None = None,
    notes: list[str] | None = None,
    stop: StopSignal | None = None,
    names: list[str] | None = None,
) -> dict | None:
    """Cherche ce que ces applications ont fait, [(identifiant, portée)], sur la période du dossier, puis refait la base.

    Rien à chercher : ni confirmation ni requête. Sinon confirm(items) est toujours appelée ; sans confirmation, ConfirmationRefused est levée et rien
    n'est créé ni écrit. Le journal va dans logs/applications-<run>.jsonl."""
    clock, now = now, now or utcnow()
    integrity.require_tool_files(case)
    integrity.require_signins(case)
    stop = stop or StopSignal()
    todo = application_plan(case, wanted, names_mod.chosen(case, names))
    if not todo:
        _base_only(case, cfg, owner, "applications", on_progress, launches.ALL_APPS_SEARCHED, clock)
        return case.read_applications()
    log = TaskLog(case, "applications", now, on_progress, notes)
    with case.lock(owner, "applications"):
        auth = None
        if token_provider is None:
            auth = authenticator or Authenticator(cfg.client_id)
            auth.stop = stop
            auth.on_message = lambda text: log({"type": "message", "text": text})
        items = application_items(case, todo, auth)
        if confirm is None or not confirm(items):
            raise ConfirmationRefused(items, "Recherche annulée : aucune recherche d'audit créée, rien d'écrit dans le dossier.")
        exo_token = analyst = None
        if auth is not None:
            token_provider = log.connecting(auth, auth.graph_token)
            exo_token = log.connecting(auth, auth.exo_token)
            analyst = lambda: auth.account  # noqa: E731
        log.start()
        with _logged(log):
            graph = _graph_client(token_provider, graph_transport, sleep, log, stop)
            try:
                kwargs = {"exo_runner": exo_runner, "exo_token": exo_token, "analyst": analyst, "auth": auth, "now": now, "stop": stop}
                if sleep:
                    kwargs["sleep"] = sleep
                with integrity.unreadable_stops(case, "applications", clock):
                    report = ApplicationExtractor(case, graph, todo, on_progress=log, **kwargs).run_all()
            except TaskStopped as exc:
                _after_stop(case, cfg, log, clock, stop, exc)
                raise
            finally:
                graph.close()
            log({"type": "message", "text": "Construction de case.duckdb."})
            _build_db(case, cfg, log, clock, new_data=integrity.saved_data(report))
        return report


# --- Géolocalisation en ligne ---------------------------------------------------

def geo_plan(case: Case, keys: dict[str, str], include_analyzed: bool = False, ip: str | None = None) -> dict:
    """IP à envoyer et services ; CaseError si aucun service n'a de clé, ou si ip n'est pas éligible."""
    p = geo_online.plan(case, keys, include_analyzed=include_analyzed, ip=ip)
    if not p["services"]:
        raise CaseError("aucune clé d'API enregistrée : en ajouter une dans « Données de référence », en haut de la page, ou par « keys set <service> ». "
                        "Aucune IP envoyée.")
    return p


NOTHING_TO_SEND = "Aucune IP à envoyer (toutes déjà analysées, non routables ou à pays Entra)."


@_strict
def run_geo_online(
    case: Case,
    cfg: Config,
    owner: str,
    on_progress: ProgressFn,
    confirm: ConfirmFn | None = None,
    keys: dict[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] | None = None,
    now: datetime | None = None,
    include_analyzed: bool = False,
    ip: str | None = None,
    stop: StopSignal | None = None,
) -> dict:
    """Envoie les IP sans pays Entra aux services qui ont une clé, puis relance les règles.

    Par défaut, les IP déjà analysées ne sont pas renvoyées : include_analyzed
    les ajoute au lot, ip réanalyse cette seule IP. confirm(items) annonce
    combien d'IP partent et vers quels services ; sans confirmation,
    ConfirmationRefused est levée et aucune IP n'est envoyée. Le journal va
    dans logs/geo-<run>.jsonl.
    """
    integrity.require_tool_files(case)
    integrity.require_signins(case)
    stop = stop or StopSignal()
    keys = keys if keys is not None else keys_mod.load_keys()
    p = geo_plan(case, keys, include_analyzed=include_analyzed, ip=ip)
    if not p["ips"]:
        _base_only(case, cfg, owner, "geo", on_progress, NOTHING_TO_SEND, now)
        return {"ips": 0, "enriched": [], "unanswered": [], "services": {}, "skipped": []}
    with case.lock(owner, "geo"):
        items = geo_online.confirm_items(p)
        if confirm is None or not confirm(items):
            raise ConfirmationRefused(items, "Géolocalisation annulée : aucune IP envoyée.")
        log = TaskLog(case, "geo", now or utcnow(), on_progress)
        log.start()
        with _logged(log):
            try:
                result = geo_online.run(case, keys, p, log, transport=transport, sleep=sleep or time.sleep,
                                        now=(lambda: now) if now else utcnow, stop=stop,
                                        # Coupée ensuite, la base n'a pas ces pays.
                                        on_answer=lambda: integrity.mark_stale(case, "geo", now))
            except TaskStopped as exc:
                _after_stop(case, cfg, log, now, stop, exc)
                raise
            log({"type": "message", "text": "Construction de case.duckdb et calcul des détections."})
            _build_db(case, cfg, log, now, saved_in="enrichment/geo/")
        return result


def run_hibp_task(
    case: Case,
    owner: str,
    on_progress: ProgressFn,
    confirm: ConfirmFn,
    keys: dict[str, str] | None = None,
    now: datetime | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] | None = None,
) -> dict:
    """Interroge Have I Been Pwned (leaks.run_hibp), avec un journal dans logs/hibp-<run>.jsonl.

    Le journal ne démarre qu'après la confirmation : sans clé ou sans
    confirmation, aucun fichier n'est écrit. Pas de verrou du dossier : HIBP
    n'écrit que dans enrichment/hibp/, que ni la collecte, ni les extractions, ni
    les verdicts ne lisent ; owner est gardé pour la forme commune des tâches.
    """
    keys = keys if keys is not None else keys_mod.load_keys()
    log = TaskLog(case, "hibp", now or utcnow(), on_progress)

    def confirmed(items: list[dict]) -> bool:
        ok = confirm(items)
        if ok:
            log.start()
        return ok

    with _logged(log):
        found = leaks.run_hibp(case, keys, confirm=confirmed, transport=transport, sleep=sleep,
                               now=(lambda: now) if now else utcnow, on_progress=log)
        log({"type": "hibp", "text": f"Have I Been Pwned : {found['notice']}.", "answer": found["notice"]})
        return found
