"""Interface web : FastAPI + front statique local (aucun CDN).

Le serveur n'écoute que sur 127.0.0.1 (voir cli.py). La collecte lancée depuis
le web tourne dans un thread ; ses événements (messages de connexion,
avancement source par source) sont gardés en mémoire et lus par la page via
/api/cases/{id}/collect/status ; runner les écrit aussi dans logs/ du dossier,
relus par /api/cases/{id}/logs après un rechargement ou un redémarrage. Le
verrou .lock du dossier empêche une collecte web et une collecte CLI simultanées.

Si une connexion interactive est nécessaire, POST /collect sans
{"confirmed": true} renvoie la liste de ce qui sera créé dans le tenant, sans
rien lancer ; la page la montre et renvoie la requête après « Continuer ».
"""

from __future__ import annotations

import base64
import json
import mimetypes
import threading
from collections.abc import Callable
from functools import partial
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, field_validator

from .. import TOOL, account, activity, applications, asks, calls, db, entry, exfiltration, exports, geo_online, integrity, launches, leaks, llm_copies, losses, mourineez
from .. import journals, lines, lookups, ms_exports, names, periods, pulse, readings, references, report, results, rights, said, session_trail, steps, summary, synthesis, tables, timeline, touched, words
from .. import keys as keys_mod
from .. import notices as notices_mod
from .. import sources as sources_mod
from ..anonymize import KINDS, Pseudonymizer
from ..auth import Authenticator
from ..collect import capabilities_from_case, signins_search_spans
from ..case import (CASE_ID_RE, DB_FILE, DOUBTFUL, Case, CaseError, CaseLockedError, ToolFileError, all_cases, collection_runs, create_case,
                    entry_search, list_cases, one_wait, open_case, unopenable_cases)
from ..config import Config
from ..details import date_places
from ..raw_records import Noted, RawRecords, noting_unreadable
from ..sheets import SheetError, csv_bytes, xlsx_bytes
from ..account_search import ChoiceNeeded, chosen
from ..runner import NO_SHARED
from ..stopping import StopSignal, TaskStopped
from ..timeutil import to_iso, utcnow
from .chain import Chain, Step

STATIC = Path(__file__).parent / "static"
# Tâches longues qui écrivent un journal dans logs/ du dossier.
MEDIA_TYPES = {"csv": "text/csv; charset=utf-8",
               "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}
ALL_READ = "Tout est déjà lu : rien à demander."
LOG_TASKS = ("collect", "activity", "entry", "geo", "shared", "applications", "hibp")


class NewCase(BaseModel):
    tenant: str
    upn: str
    from_utc: str | None = None  # absent : période maximale
    to_utc: str | None = None  # absent : heure de la collecte

    @field_validator("from_utc", "to_utc", mode="before")
    @classmethod
    def _empty_is_none(cls, value):
        # Un champ laissé vide dans le formulaire vaut null.
        return None if isinstance(value, str) and not value.strip() else value


class SentRequest(BaseModel):
    """Tout ce qui est coché dans « Demander des données »."""
    confirmed: bool = False
    lines: list[str] = []  # asks.LABELS
    names: list[str] | None = None  # noms du compte cochés ; absent : ceux du dossier
    period: dict[str, str | None] | None = None  # nouvelles dates du dossier
    resume: bool = False
    apps: list[dict[str, str]] = []  # [{"app_id", "scope"}]
    sessions: list[str] | None = None  # sessions à chercher par leur identifiant ; absent : toutes
    include_analyzed: bool = False
    shown: dict[str, dict] | None = None  # {tâche: ce que la confirmation a montré}


class Previewed(BaseModel):
    """preview : dit ce qui partirait, sans jamais rien lancer, même quand la tâche seule n'aurait pas demandé de confirmation."""
    preview: bool = False


class CollectRequest(Previewed):
    confirmed: bool = False
    lines: list[str] | None = None  # lignes cochées (lines.LINES) ; absent : celles qui le sont d'avance
    resume: bool = False  # reprise d'une collecte arrêtée
    # Dates tapées quand elles changent, {"from_utc", "to_utc"} ; null, début non modifié ou fin à maintenant.
    period: dict[str, str | None] | None = None
    names: list[str] | None = None  # noms du compte cochés (names.shown) ; absent : ceux du départ


class AccountChoice(BaseModel):
    n: int | None = None  # rang dans la liste montrée ; absent : l'adresse tapée, sans compte connu


class ActivityRequest(Previewed):
    confirmed: bool = False
    # Intervalles montrés à l'analyste : si les verdicts ont changé depuis, la
    # confirmation ne vaut pas pour les nouveaux intervalles.
    intervals: list[dict] | None = None
    # Chercher aussi les sessions cochées par leur identifiant, et celles que la confirmation a montrées.
    by_session: bool = False
    sessions: list[dict] | None = None
    only_sessions: list[str] | None = None  # celles que l'analyste a choisies ; absent : toutes
    # Extraire aussi le point d'entrée, sur la fenêtre que la confirmation a montrée.
    entry: bool = False
    window: dict | None = None
    names: list[str] | None = None  # noms du compte cochés (names.shown) ; absent : ceux du départ


class ExportRequest(BaseModel):
    table: str
    format: str = "llm"  # « llm », « csv » ou « xlsx »
    # Mise en forme d'un fichier : outil, console ou commande (Microsoft) ; sans effet sur la copie LLM.
    layout: str = "outil"
    sources: list[str] | None = None  # mises en forme Microsoft : ms_exports.SOURCES à exporter ; absent = toutes
    session_keys: list[str] | None = None
    event_ids: list[str] | None = None
    item_keys: list[str] | None = None  # vue Compte : éléments affichés
    log: str | None = None  # détail des appels : nom du journal de ce lancement
    masked_only: bool = False  # liste des sessions : celles que montre « Voir »
    force: bool = False
    # Copie LLM : types de anonymize.KINDS laissés en clair (cases cochées) ; sans effet sur le CSV.
    keep_clear: list[str] = []


class TableFilter(BaseModel):
    column: str | None = None  # libellé de la colonne ; absent = toutes
    text: str


class TabSection(BaseModel):
    table: str
    session_keys: list[str] | None = None  # lignes affichées (2 Sessions) ; absent = toutes
    item_keys: list[str] | None = None  # lignes affichées (autres onglets)
    filters: list[TableFilter] = []


class TabCopyRequest(BaseModel):
    shown_only: bool = False  # les seuls tableaux de sections : l'onglet affiché d'une page qui en réunit plusieurs
    tab: str
    sections: list[TabSection] = []
    grouped: bool = True  # 2 Sessions : une ligne par groupe de connexions semblables
    masked_only: bool = False  # 2 Sessions : sous « Voir »
    keep_clear: list[str] = []
    force: bool = False


class RawCopyRequest(BaseModel):
    ref: str
    keep_clear: list[str] = []
    force: bool = False  # confirmé malgré une page illisible où des noms n'ont pas pu être relevés


class ReportRequest(BaseModel):
    """Rapport du dossier, de 6 Rapport."""
    level: str = report.ANALYSIS
    format: str = "xlsx"  # « xlsx » ou « pdf »
    layout: str = "outil"  # Excel seulement : outil, console ou commande
    anonymized: bool = False
    keep_clear: list[str] = []  # types laissés en clair dans un rapport anonymisé
    force: bool = False


class CasesExportRequest(BaseModel):
    format: str = "xlsx"
    case_ids: list[str] | None = None  # dossiers affichés ; absent = tous


class EntryRequest(Previewed):
    confirmed: bool = False
    # Intervalles de recherche montrés à l'analyste (vide si seul le trace reste à faire), et fenêtre : si l'un des deux a changé
    # depuis, la confirmation ne vaut pas.
    intervals: list[dict] | None = None
    window: dict | None = None
    names: list[str] | None = None  # noms du compte cochés (names.shown) ; absent : ceux du départ


class WindowRequest(BaseModel):
    """Fenêtre du point d'entrée à poser ; les deux bornes à null : revenir à la fenêtre calculée."""
    from_utc: str | None = None
    to_utc: str | None = None


class HibpRequest(BaseModel):
    confirmed: bool = False


class SharedSearchRequest(BaseModel):
    confirmed: bool = False
    # Chemins montrés à l'analyste : si l'activité a changé depuis, la confirmation ne vaut pas.
    paths: list[str] | None = None


class GeoRequest(Previewed):
    confirmed: bool = False
    include_analyzed: bool = False  # renvoyer aussi les IP déjà analysées
    ip: str | None = None  # réanalyser cette seule IP


class EnrichRequest(BaseModel):
    ip: str
    case_id: str | None = None
    refresh: bool = False


class VerdictRequest(BaseModel):
    session_key: str
    malicious: bool | None


class VerdictsRequest(BaseModel):
    session_keys: list[str]
    malicious: bool | None


class ExclusionRequest(BaseModel):
    field: str  # synthesis.FIELDS
    value: str  # vide : « non disponible »
    excluded: bool = True  # faux : l'effacer


class AccountVerdictRequest(BaseModel):
    item_key: str
    malicious: bool | None  # null efface le verdict


class FileRequest(BaseModel):
    """Bloc « Fichiers du dossier » : mise à jour de la base (path absent), accord, réparation."""
    path: str = ""
    confirmed: bool = False


class ApplicationsRequest(Previewed):
    confirmed: bool = False
    apps: list[dict[str, str]] = []  # [{"app_id", "scope"}], lignes cochées
    # Recherches montrées à l'analyste (runner.shown_apps) : si elles ont changé depuis, la confirmation ne vaut pas.
    shown: list[dict] | None = None
    names: list[str] | None = None  # noms du compte cochés (names.shown) ; absent : ceux du départ


class KeyRequest(BaseModel):
    value: object = None  # clé d'API ; jamais rendue, même dans un refus


class ConfirmRequest(BaseModel):
    confirmed: bool = False


class StopRequest(BaseModel):
    task: str  # STOPPABLE
    confirmed: bool = False


class TextRequest(BaseModel):
    text: str


# Tâches que « Arrêter » arrête : clé de leur job, et comment continuer ensuite.
STOPPABLE = {"collect": ("{}", "« Reprendre la collecte »"), "activity": ("activity:{}", "« Extraire l'activité »"),
             "entry": ("entry:{}", "« Extraire le point d'entrée »"),
             "shared": ("shared:{}", "« Rechercher les accès aux fichiers partagés »"),
             "applications": ("applications:{}", "« Rechercher ce que font les applications cochées »"), "geo": ("geo:{}", "« Géolocaliser en ligne »")}


TASK_NAMES = {"collect": "Collecte", "activity": "Activité pendant l'attaque", "entry": "Point d'entrée", "shared": "Accès aux fichiers partagés", "applications": "Applications", "geo": "Pays des adresses IP"}
SHARED_LATER = ("1 recherche d'audit Purview, visible des admins du client, si l'activité lue montre des fichiers partagés par le compte : tous les accès, par tout compte, à ces "
                "fichiers. Leur nombre n'est connu qu'après la lecture de l'activité.")
NO_SHARED_FOUND = "L'activité lue ne montre aucun fichier partagé par le compte : rien à demander."


class Job:
    def __init__(self):
        self.stop = StopSignal()
        self.events: list[dict] = []
        self.with_entry = False  # extraction de l'activité et du point d'entrée ensemble
        self.state = "running"
        self.lock = threading.Lock()

    def push(self, event: dict) -> None:
        with self.lock:
            self.events.append(event)


def create_app(cfg: Config, collect_hooks: dict | None = None, geo_hooks: dict | None = None, reference_hooks: dict | None = None) -> FastAPI:
    """collect_hooks : injections de test (Graph simulé), transmises à run_collection,
    run_activity_extraction et run_entry_extraction. geo_hooks : keys, transport,
    sleep de run_geo_online, repris par la recherche HIBP.

    collect_hooks["auth_factory"] fabrique l'Authenticator (MSAL simulé). reference_hooks : transport et now des mises à jour des
    fichiers de référence, que seul « serve » lance (app.state.references.launch).
    """
    app = FastAPI(title=TOOL, docs_url=None, redoc_url=None, openapi_url=None)
    updater = app.state.references = references.Updater(cfg, keys_mod.load_keys, **(reference_hooks or {}))

    @app.exception_handler(ToolFileError)
    async def unreadable_tool_file(request, exc: ToolFileError):
        """Fichier de l'outil illisible : la phrase de l'outil, qui nomme le fichier."""
        # …/signins et …/raw se demandent d'un clic dans une page déjà affichée : elle ne les redemandera pas seule.
        page = request.method == "GET" and not request.url.path.endswith(("/signins", "/raw"))
        return JSONResponse({"detail": exc.page_text if page else exc.refused_text}, status_code=409)

    def refusal(exc: CaseError) -> Exception:
        """Refus d'une tâche ; un fichier de l'outil illisible est dit par unreadable_tool_file."""
        return exc if isinstance(exc, ToolFileError) else HTTPException(400, str(exc))

    def clock():
        """Heure des états qui changent avec le temps ; celle des tests est donnée avec leurs réponses simulées."""
        return (collect_hooks or {}).get("now") or utcnow()

    # Compte à choisir : en mémoire seulement, d'autres personnes que le compte enquêté peuvent y être.
    choosing: dict[str, tuple[ChoiceNeeded, dict]] = {}  # dossier → (comptes trouvés, ce que sa collecte demandait)
    jobs: dict[str, Job] = {}  # clé : case_id (collecte), « activity:<id> », « entry:<id> », « geo:<id> »

    def busy(case: Case) -> bool:
        cid = case.info.case_id
        return case.is_locked() or any(
            (j := jobs.get(k)) is not None and j.state == "running"
            for k in (key.format(cid) for key, _ in STOPPABLE.values()))

    def running_tasks(case: Case) -> set[str]:
        """Tâches en cours du dossier lancées par le web, parmi STOPPABLE (états des étapes ; un dossier qui en a une
        ne passe pas par la mémoire des états)."""
        return {name for name, (key, _) in STOPPABLE.items() if (j := jobs.get(key.format(case.info.case_id))) is not None and j.state == "running"}

    def in_progress(case: Case) -> set[str]:
        """running_tasks pour les états des étapes : un lancement commun extrait aussi le point d'entrée."""
        found = running_tasks(case)
        return found | ({"entry"} if "activity" in found and jobs[f"activity:{case.info.case_id}"].with_entry else set())

    def launching(case: Case) -> set[str]:
        """Tâches de ce serveur pour « Lancements » : Have I Been Pwned y est, qui n'a pas de verrou."""
        job = jobs.get(f"hibp:{case.info.case_id}")
        return running_tasks(case) | ({"hibp"} if job is not None and job.state == "running" else set())

    def collecting(case: Case) -> bool:
        """Une collecte de ce dossier tourne, ici ou dans une autre fenêtre : sans heure de fin, elle n'est pas arrêtée."""
        return "collect" in integrity.now_running(case, running_tasks(case))

    def refuse_busy(case: Case, said: str = "Une collecte ou une extraction est déjà en cours sur ce dossier.") -> None:
        """Refus d'une tâche ou d'un verdict tant qu'une autre tient le dossier : laquelle, et où."""
        state = case.lock_state()
        if state and case.is_locked() and (state.elsewhere or state.kind == DOUBTFUL):
            raise HTTPException(409, case.lock_refusal(state))
        if busy(case):
            raise HTTPException(409, said)

    def refuse_verdict(case: Case) -> None:
        """Une tâche en cours n'empêche ni un verdict ni une exclusion ; un verrou douteux, si.
        Une base qui ne s'ouvre pas est dite par db."""
        state = case.lock_state()
        if state and state.kind == DOUBTFUL:
            raise HTTPException(409, case.lock_refusal(state))
        if busy(case) and not case.db_path.exists() and not case.tool_problem(DB_FILE):  # rien ne doit créer une base vide
            raise HTTPException(409, "La base du dossier n'existe pas encore : réessayer une fois la collecte finie.")

    def by_date(intervals: list[dict] | None) -> list[dict]:
        return sorted(intervals or [], key=lambda i: (i.get("from_utc") or "", i.get("to_utc") or ""))

    def banners(case: Case, page: str) -> dict:
        """Bandeaux d'une page qui ne viennent pas de ses fichiers : pendant une collecte, ce qu'elle ne montre pas encore
        ; gaps : ses données ont un manque, que dit 1 Collecte
        ; kept : ce que Microsoft n'en avait plus
       ."""
        running = integrity.now_running(case, running_tasks(case))
        return {"older": readings.unread_lines(case, page) if "collect" in running else [], **periods.touched(case, cfg, page, clock(), running)}

    def start_job(key: str, fn) -> dict:
        job = Job()
        jobs[key] = job

        def work():
            try:
                with references.task(cfg):  # aucun fichier de référence ne change avant sa fin
                    fn(job)
                job.state = "done"
            except TaskStopped as exc:
                job.push({"type": "end", "state": "stopped", "text": exc.said})
                job.state = "stopped"
            except ChoiceNeeded as exc:
                job.push({"type": "message", "text": exc.said})
                job.state = "choice"
            except Exception as exc:  # affiché dans la page
                text = (exc.refused_text if isinstance(exc, ToolFileError)
                        else str(exc) if isinstance(exc, (CaseError, CaseLockedError)) else f"{type(exc).__name__}: {exc}")
                job.push({"type": "error", "text": text})
                job.state = "error"

        threading.Thread(target=work, daemon=True).start()
        return {"state": job.state}

    def job_status(key: str, since: int) -> dict:
        job = jobs.get(key)
        if job is None:
            return {"state": None, "events": [], "next": 0}
        with job.lock:
            events = job.events[since:]
            nxt = len(job.events)
        return {"state": job.state, "events": [{k: v for k, v in e.items() if k != "report"} for e in events],
                "next": nxt}

    @app.post("/api/cases/{case_id}/stop")
    def stop_task(case_id: str, req: StopRequest):
        """« Arrêter » une tâche de ce serveur, après confirmation."""
        if req.task not in STOPPABLE:
            raise HTTPException(400, f"tâche attendue : {', '.join(STOPPABLE)}")
        key, again = STOPPABLE[req.task]
        job = jobs.get(key.format(case_id))
        if job is None or job.state != "running":
            return {"nothing": True, "text": "Cette tâche est finie : rien à arrêter."}
        if not req.confirmed:
            text = ("Ce qui est fini est gardé ; ce qui est en cours de lecture sera relu. Pour continuer ensuite : "
                    f"{again}.")
            if names := job.stop.searches:
                text += (f" La recherche « {names[0]} » continuera chez le client : Microsoft ne permet pas de l'annuler." if len(names) == 1 else
                         f" Les recherches {' et '.join(f'« {n} »' for n in names)} continueront chez le client : Microsoft ne permet pas de les annuler.")
            return {"confirm_required": True, "items": [{"id": "stop", "text": text}]}
        text = "Arrêt demandé : fin de la requête en cours."
        if job.stop.login:
            text += " Fermer la fenêtre de connexion Microsoft : l'arrêt prendra effet à sa fermeture."
        job.push({"type": "message", "text": text})
        job.stop.request()
        return {"ok": True, "text": text}

    upgrades: dict[str, threading.Event] = {}  # dossier → mise à jour de sa base, faite quand l'événement est posé
    upgrades_guard = threading.Lock()

    def upgrading(case: Case) -> threading.Event | None:
        """Mise à jour, à l'ouverture, d'une base d'une version précédente de l'outil ou qui n'a pas toutes les données
        récupérées, lancée ici si elle ne l'est pas ; une à la fois par dossier."""
        cid = case.info.case_id
        with upgrades_guard:
            current = upgrades.get(cid)
            if current is not None and not current.is_set():
                return current
            if running_tasks(case) or not (why := integrity.needs_update(case, cfg=cfg)) or integrity.upgrade_blocked(case, cfg):
                return None
            done = upgrades[cid] = threading.Event()
            done.why = why

        def work():
            try:
                with references.task(cfg):
                    integrity.upgrade(case, cfg)
            finally:
                done.set()

        threading.Thread(target=work, daemon=True).start()
        return done

    def get_case(case_id: str, wait: bool = True) -> Case:
        """Dossier ouvert. wait : attend la fin de la mise à jour de sa base ; aucune page ne montre l'ancienne comme si
        elle était à jour. …/steps n'attend pas, et le dit."""
        try:
            case = open_case(cfg.cases_root, case_id)
        except ToolFileError:  # case.json : dit par unreadable_tool_file
            raise
        except CaseError as exc:
            raise HTTPException(404, str(exc)) from None
        if (running := upgrading(case)) is not None and wait:
            running.wait()
        return case

    def ready(case: Case, collected: bool = False) -> None:
        """Refus d'une tâche avant toute confirmation : fichier de l'outil illisible ; collected : aucune lecture finie
        des connexions."""
        integrity.require_tool_files(case)
        case.strict = True  # ce qui est annoncé, puis lancé, ne vient jamais d'un rapport lu comme absent
        if collected:
            try:
                integrity.require_signins(case)
            except CaseError as exc:
                raise HTTPException(409, str(exc)) from None

    def require_base(case: Case) -> None:
        """Tableau tiré de la base : un fichier vide ou une copie vide passeraient pour une absence de lignes."""
        if reason := case.tool_problem(DB_FILE):
            raise ToolFileError(DB_FILE, reason, case.root)

    def with_warnings(case: Case, noted: Noted, sections: dict[str, dict], prefix: str) -> list[str]:
        """Écrit dans chaque section ce qui lui manque et ses lignes sans original ; les accès faits par
        d'autres ont leur propre tableau, donc leurs propres lignes (shared_warnings). Rend les lignes du bandeau de la page : les fichiers modifiés qu'elle utilise."""
        lost, shown = losses.Losses(case, noted), {}
        for name, section in sections.items():
            shown[f"{prefix}_{name}"] = section["rows"]
            section["warnings"] = lost.section_lines(f"{prefix}_{name}", section["rows"])
            if "shared_rows" in section:
                shown["exfiltration_shared"] = section["shared_rows"]
                section["shared_warnings"] = lost.section_lines("exfiltration_shared", section["shared_rows"])
        return lost.modified_lines(shown, read=True)

    def with_limits(case: Case, page: str, data: dict) -> dict:
        """Réponse d'une page, avec les limites des journaux et les fichiers perdus qui la touchent."""
        return {**data, "limits": summary.limits(case, page, data)}

    def with_dates(rows: list[dict], *columns: str) -> list[dict]:
        """Dit au navigateur où sont les dates que l'outil a écrites dans une phrase : lui seul les montre en heure
        locale, et aucune date d'un texte de Microsoft n'y est comptée."""
        for r in rows:
            if places := {c: p for c in columns if (p := date_places(r.get(c)))}:
                r["dates"] = places
        return rows

    def with_places(line: dict) -> dict:
        """Une ligne du tableau du suivi, avec la place de ses dates."""
        return {**line, "left": line["left"] and [str(line["left"]), date_places(line["left"])], "notes": [[str(t), date_places(t)] for t in line["notes"]]}

    def with_said(rows: list[dict], actor: str | None = None) -> list[dict]:
        """actor : colonne de son auteur."""
        for r in rows:
            said.put(r, actor=r.get(actor) if actor else None)
        return rows

    def check_kinds(keep_clear: list[str]) -> None:
        unknown = [k for k in keep_clear if k not in KINDS]
        if unknown:
            raise HTTPException(400, f"type inconnu : {unknown[0]}")

    def raw_of(case: Case, ref: str) -> dict:
        raw = RawRecords(case)
        if not raw.knows(ref):
            raise HTTPException(404, "référence brute inconnue")
        record = raw.get(ref)
        if record is None and (reason := raw.lost(ref)):  # page illisible : son nom et le motif
            raise HTTPException(500, f"Enregistrement illisible : {ref.partition('#')[0]} ({reason})")
        if record is None:
            raise HTTPException(404, "enregistrement absent de la page")
        return record

    def case_summary(case: Case) -> dict:
        job = jobs.get(case.info.case_id)
        report = case.read_collection() or {}
        lock = case.lock_state() if case.is_locked() else None
        return {
            **case.info.__dict__,
            # Tâche d'une autre fenêtre, ou verrou douteux que « Débloquer » peut lever.
            "lock": {"doubtful": lock.kind == DOUBTFUL, "text": lock.text} if lock and (
                lock.elsewhere or lock.kind == DOUBTFUL) else None,
            "period": case.collected_period(),  # from_utc et to_utc restent ce qui a été demandé à la création
            "collection_unfinished": not collecting(case) and case.period_unfinished(),
            # Collecte arrêtée, à reprendre.
            "resumable": not collecting(case) and case.collection_unfinished(),
            "locked": lock is not None,
            "collected": bool(report),
            "job_state": job.state if job else None,
            "files": integrity.summary(case, running_tasks(case)),
        }

    @app.middleware("http")
    async def revalidate_front(request, call_next):
        # Le front se revalide à chaque chargement : une page gardée en cache mêlerait
        # l'ancien index.html ou l'ancien app.js au nouveau routeur.
        with one_wait() as held:  # un fichier occupé n'est attendu qu'une fois par requête
            if request.method == "GET":
                with db.kept_open():
                    resp = await call_next(request)
            else:
                resp = await call_next(request)
        if held:
            resp.headers["X-Held-Files"] = ", ".join(sorted(held))
        if request.url.path == "/" or request.url.path.startswith("/static/"):
            resp.headers.setdefault("Cache-Control", "no-cache")
        return resp

    @app.get("/")
    def index():
        return FileResponse(STATIC / "nouveau" / "index.html")

    # Un module natif servi sous un autre type est refusé par le navigateur ; sous
    # Windows, mimetypes peut tenir le type de .js du registre.
    mimetypes.add_type("text/javascript", ".js")
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/api/watch")
    def watch_all():
        """Suivi des tâches de tous les dossiers, pour l'accueil."""
        return {c.info.case_id: pulse.of(c, running_tasks(c)) for c in all_cases(cfg.cases_root) if isinstance(c, Case)}

    @app.get("/api/cases/{case_id}/watch")
    def watch(case_id: str, page: str | None = None, base: bool = False):
        """Suivi des tâches d'un dossier par la page ouverte. page : aussi son bandeau des sources pas encore lues ;
        base : la base est-elle libre. Le dossier n'est pas ouvert : rien n'est mis à jour, aucun verrou n'est levé."""
        root = cfg.cases_root / case_id
        if not CASE_ID_RE.match(case_id) or not root.is_dir():
            raise HTTPException(404, "dossier d'enquête introuvable")
        case = Case(root)
        out = pulse.of(case, running_tasks(case))
        if page is not None:
            if page not in readings.PAGES:
                raise HTTPException(400, f"page inconnue : {page}")
            out |= banners(case, page)
        if base:
            out["free"] = db.free(case)
        return out

    @app.get("/api/config")
    def config():
        return {"etiquettes": words.rule_labels(), "csv_delimiter": cfg.csv_delimiter, "llm_max_rows": tables.LLM_MAX_ROWS,
                "export_sources": ms_exports.TABLE_SOURCES,  # tableaux qui ont les mises en forme Microsoft
                "max_period_days": sources_mod.max_period_days(),
                "max_retention_days": sources_mod.max_known_retention_days()}  # création d'un dossier : début trop ancien

    @app.get("/api/cases")
    def cases():
        out = [{**case_summary(c), **steps.overview(c, cfg, in_progress(c), clock())}
               for c in list_cases(cfg.cases_root)]
        # Dossier dont case.json est illisible : il ne s'ouvre pas, l'accueil le montre et propose « Réparer ».
        for lost in unopenable_cases(cfg.cases_root):
            out.append({"case_id": lost["case_id"], "tenant": None, "upn": None, "from_utc": None, "to_utc": None,
                        "created_utc": None, "period": None, "unopenable": True, "steps": [],
                        "files": {"tool": [{"file": lost["file"], "reason": lost["reason"]}], "stale": False},
                        "repairable": integrity.has_backup(cfg.cases_root / lost["case_id"], lost["file"])})
        return sorted(out, key=lambda c: c["case_id"])

    @app.post("/api/cases")
    def new_case(req: NewCase):
        try:
            case = create_case(cfg.cases_root, req.tenant, req.upn, req.from_utc, req.to_utc)
        except CaseError as exc:
            raise HTTPException(400, str(exc)) from None
        return case_summary(case)

    @app.post("/api/cases/export")
    def export_cases(req: CasesExportRequest):
        if req.format not in MEDIA_TYPES:
            raise HTTPException(400, "format attendu : csv ou xlsx")
        wanted = None if req.case_ids is None else set(req.case_ids)
        shown = [c for c in list_cases(cfg.cases_root) if wanted is None or c.info.case_id in wanted]
        lost = [c["case_id"] for c in unopenable_cases(cfg.cases_root) if wanted is None or c["case_id"] in wanted]
        sheet = exports.cases_sheet(shown, {c.info.case_id for c in shown if collecting(c)}, lost)
        body = csv_bytes(sheet, cfg.csv_delimiter) if req.format == "csv" else xlsx_bytes([sheet])
        return Response(body, media_type=MEDIA_TYPES[req.format],
                        headers={"Content-Disposition": f'attachment; filename="dossiers.{req.format}"'})

    @app.get("/api/cases/{case_id}")
    def case_detail(case_id: str):
        return case_summary(get_case(case_id))

    @app.get("/api/cases/{case_id}/steps")
    def case_steps(case_id: str):
        case = get_case(case_id, wait=False)
        updating = upgrading(case)
        out = steps.case_steps(case, cfg, in_progress(case) | ({"files"} if updating is not None else set()), clock())
        if updating is not None:
            out["case"]["files"]["upgrading"] = updating.why
        return out

    # --- Fichiers du dossier ------------------------------
    @app.get("/api/cases/{case_id}/files")
    def files_view(case_id: str):
        """Contrôle complet : chaque fichier source relu et comparé au manifeste. Aucune requête."""
        case = get_case(case_id)
        return integrity.view(case, running_tasks(case), cfg)

    def quiet(case: Case) -> None:
        refuse_busy(case)

    def confirm_file(text: str) -> dict:
        return {"confirm_required": True, "items": [{"id": "file", "text": text}]}

    @app.post("/api/cases/{case_id}/unlock")
    def unlock(case_id: str, req: ConfirmRequest | None = None):
        """« Débloquer » : lève un verrou dont l'outil ne sait pas s'il est abandonné."""
        case = get_case(case_id)
        state = case.lock_state()
        if state is None:
            return {"ok": True, "text": "Ce dossier n'est plus verrouillé."}
        if state.kind != DOUBTFUL:
            raise HTTPException(409, case.lock_refusal(state))
        if not (req and req.confirmed):
            return {"confirm_required": True, "items": [{"id": "unlock", "text": f"{state.text} Vérifier qu'aucune collecte ni extraction n'y "
                    "tourne, ici ou sur un autre poste, avant de le débloquer : deux tâches en même temps abîmeraient le dossier."}]}
        case.force_unlock()
        return {"ok": True, "text": "Dossier débloqué."}

    @app.post("/api/cases/{case_id}/files/update")
    def update_base(case_id: str, req: FileRequest | None = None):
        """« Mettre la base à jour », sans requête ; une base illisible est reconstruite, après confirmation."""
        case = get_case(case_id)
        quiet(case)
        if refusal := integrity.update_refusal(case):
            raise HTTPException(409, refusal)
        integrity.require_free_base(case)
        if (reason := case.tool_problem(DB_FILE)) and not (req and req.confirmed):
            text = f"{DB_FILE} ({reason}) : la base est reconstruite depuis les fichiers sources, sans aucune requête. "
            text += (f"Attention : {integrity.VERDICTS_LOST}." if db.read_verdicts_backup(case) is None
                     else "Les verdicts et les exclusions de 2 Sessions sont repris de leur copie de secours.")
            if gone := [rel for rel in integrity.accepted(case)]:
                text += f" Les lignes de {', '.join(gone)} sont perdues avec elle."
            return confirm_file(text)
        try:
            with references.task(cfg):
                return {"ok": True, "text": integrity.update_base(case, cfg)}
        except CaseLockedError as exc:
            raise HTTPException(409, str(exc)) from None
        except ToolFileError:
            raise
        except CaseError as exc:
            raise HTTPException(400, str(exc)) from None

    @app.post("/api/cases/{case_id}/files/accept")
    def accept_file(case_id: str, req: FileRequest):
        """« Continuer sans ce fichier », un fichier à la fois."""
        case = get_case(case_id)
        quiet(case)
        integrity.require_tool_files(case, but=(DB_FILE,))
        try:
            if not req.confirmed:
                return confirm_file(integrity.accept_item(case, req.path))
            with references.task(cfg):
                return {"ok": True, "text": integrity.accept(case, cfg, req.path)}
        except ToolFileError:
            raise
        except CaseError as exc:
            raise HTTPException(400, str(exc)) from None

    @app.post("/api/cases/{case_id}/files/repair")
    def repair_file(case_id: str, req: FileRequest):
        """« Réparer » un fichier de l'outil, y compris case.json, dont le dossier ne s'ouvre pas."""
        root = cfg.cases_root / case_id
        if not CASE_ID_RE.match(case_id) or not root.is_dir():
            raise HTTPException(404, "dossier d'enquête introuvable")
        try:
            quiet(Case(root))
        except ToolFileError:
            pass
        try:
            if not req.confirmed and integrity.repairable(root, req.path):
                return confirm_file(f"Dossier {case_id} : la copie de secours de {req.path} est remise en place. Le fichier abîmé, s'il y en "
                                    "a un, est gardé dans le dossier sous un autre nom. Aucune requête n'est faite.")
            integrity.repair(root, req.path)
        except CaseError as exc:
            raise HTTPException(400, str(exc)) from None
        return {"ok": True, "text": f"{req.path} est réparé."}

    @app.post("/api/cases/{case_id}/collect")
    def start_collect(case_id: str, req: CollectRequest | None = None):
        """Lance ce qui est coché dans « Que récupérer ? ». Les sources, les dates et la confirmation sont
        recalculées ici, d'après les seules lignes et bornes reçues."""
        from ..runner import NOTHING_PICKED, NOTHING_TO_RESUME, collection_items, collection_plan, needs_confirmation, run_collection

        req = req or CollectRequest()
        case = get_case(case_id)
        current = jobs.get(case_id)
        if current and current.state == "running":
            raise HTTPException(409, "Une collecte est déjà en cours sur ce dossier.")
        refuse_busy(case, "Une collecte est déjà en cours sur ce dossier." if case.is_locked()
                    else "Une collecte ou une extraction est déjà en cours sur ce dossier.")
        ready(case)
        if req.resume and not case.collection_unfinished():
            return {"state": "done", "nothing": True, "text": NOTHING_TO_RESUME}
        hooks = dict(collect_hooks or {})
        now = hooks.get("now") or utcnow()
        picked = lines.ticked(case, now) if req.lines is None else req.lines
        if not req.resume:
            try:
                integrity.require_no_stopped_collection(case)
            except CaseError as exc:
                raise HTTPException(409, str(exc)) from None
            if not picked:
                return {"state": "done", "nothing": True, "text": NOTHING_PICKED}
        try:
            plan = collection_plan(case, now, picked, req.period, req.resume, names=req.names)
        except CaseError as exc:
            raise refusal(exc) from None
        auth, notes = None, []
        auth_factory = hooks.pop("auth_factory", None)
        if "token_provider" not in hooks:
            auth = auth_factory() if auth_factory else Authenticator(cfg.client_id)
            auth.on_message = notes.append
        if req.preview or not req.confirmed and needs_confirmation(plan, auth, case.info.tenant):
            return {"confirm_required": True, "items": collection_items(case, plan, auth), "messages": notes, "intro": "Cette collecte :"}
        if auth is not None:
            hooks["authenticator"] = auth
        choosing.pop(case_id, None)

        # Les messages de l'authentification passent par le journal du dossier.
        def collect(job: Job) -> None:
            try:
                run_collection(case, cfg, owner="web", on_progress=job.push, confirm=lambda items: req.confirmed, lines=picked, period=req.period,
                               resume=req.resume, notes=notes, stop=job.stop, names=req.names, **hooks)
            except ChoiceNeeded as exc:
                choosing[case_id] = exc, {"lines": picked, "period": req.period, "resume": req.resume}
                raise
        return start_job(case_id, collect)

    @app.post("/api/cases/{case_id}/collect/choice")
    def choose_account(case_id: str, req: AccountChoice):
        """Compte choisi : la même collecte repart, avec les mêmes lignes et les mêmes dates."""
        case = get_case(case_id)
        refuse_busy(case)
        if case_id not in choosing:
            raise HTTPException(409, "Aucun compte à choisir : relancer la collecte refait la liste.")
        found, asked = choosing[case_id]
        if req.n is not None and not 0 <= req.n < len(found.found):
            raise HTTPException(400, "compte inconnu")
        chosen(case, None if req.n is None else found.found[req.n].id, to_iso(utcnow()))
        answer = start_collect(case_id, CollectRequest(confirmed=True, **asked))
        if answer.get("state") == "running" and (before := chains.get(case_id)) and not before.running:
            first = before.steps[0]
            chains[case_id] = Chain([Step("collect", first.lines, first.label, first.ask, first.key, first.more)], said_by, jobs.get, refused_of(case))
            chains[case_id].follow(jobs.get(case_id))
        return answer

    @app.get("/api/cases/{case_id}/collect/status")
    def collect_status(case_id: str, since: int = 0):
        job = jobs.get(case_id)
        if job is None:
            return {"state": None, "events": [], "next": 0}
        with job.lock:
            events = job.events[since:]
            nxt = len(job.events)
        # Le rapport complet de l'événement « done » est déjà dans collection.json.
        events = [{k: v for k, v in e.items() if k != "report"} for e in events]
        return {"state": job.state, "events": events, "next": nxt}

    @app.get("/api/cases/{case_id}/logs")
    def logs(case_id: str, task: str):
        """Journaux d'une tâche, lus dans logs/ du dossier (pas dans la mémoire du serveur)."""
        if task not in LOG_TASKS:
            raise HTTPException(400, f"tâche attendue : {', '.join(LOG_TASKS)}")
        case = get_case(case_id)
        found, other = case.read_logs(task), case.elsewhere()
        if other and other.task in (task, None) and found and found[0]["outcome"] == "interrupted":
            found[0]["outcome"] = "running"  # la tâche d'une autre fenêtre n'a pas encore écrit sa fin
        if task in calls.TASKS:  # bloc « Détail des appels », sous le journal d'une tâche finie
            live = bool(found) and (task in running_tasks(case) or found[0]["outcome"] == "running")
            for log in found[1:] if live and found[0]["outcome"] in ("running", "interrupted") else found:
                detail = calls.read(case, log)
                log["calls"] = {**{k: detail[k] for k in ("recorded", "incomplete", "unreadable")}, "count": len(detail["lines"])}
        return {"task": task, "logs": found}

    def calls_of(case: Case, log: str | None) -> dict:
        """Détail des appels d'un journal du dossier, d'après son nom."""
        found = case.read_log(log) if log and calls.NAME_RE.fullmatch(log) else None
        if found is None:
            raise HTTPException(404, "journal inconnu")
        return calls.read(case, found)

    def detail_lines(case: Case, log: str, detail: dict) -> list[str]:
        """En-tête d'une copie du détail : son lancement, et ce qui y manque."""
        found = next(r for r in launches.of(case, launching(case)) if r["log"] == log)
        unreadable = f"Détail des appels illisible ({detail['unreadable']})." if detail["unreadable"] else None
        return [f"Appels de : {found['label']}, début (UTC) {found['started_utc']}", *filter(None, (detail["incomplete"], unreadable))]

    @app.get("/api/cases/{case_id}/calls")
    def calls_view(case_id: str, log: str):
        """Détail des appels d'un lancement, demandé au dépliage de son bloc."""
        found = calls_of(get_case(case_id), log)
        return {**{k: found[k] for k in ("recorded", "incomplete", "unreadable")},
                "rows": [{k: v for k, v in r.items() if k != "call"} for r in calls.rows(found)]}

    def choices(case: Case) -> dict:
        """« Que récupérer ? » : les lignes de la collecte et leurs périodes lues, puis les cinq extractions."""
        running = integrity.now_running(case, running_tasks(case))
        found = lines.view(case, clock(), "collect" in running)
        return found | {"lines": periods.block(periods.Periods(case, cfg, clock(), running), found["lines"])}

    def names_for(case: Case) -> list[str]:
        """Lignes de 1 Collecte qui cherchent le compte dans l'audit unifié : la persistance, et les connexions quand elles y passeront
       ."""
        now, period = clock(), case.collected_period()
        caps = capabilities_from_case(case)
        free = caps.known and caps.has("entra_p1") is False and caps.has("entra_p2") is False
        older = bool(caps.known and period and signins_search_spans({"mode": "fixed", **period}, [(period["from_utc"], period["to_utc"])], caps, now))
        return [lines.PERSISTENCE, *([lines.SIGNINS] if free or older else [])]

    def said_plainly(entries: list[dict]) -> list[dict]:
        """La raison de chaque lecture, sans jargon, pour l'écran ; l'original reste dans reason."""
        return [e | ({"said": periods.for_screen(words.plain(e["reason"]))} if e.get("reason") else {}) for e in entries]

    @app.get("/api/cases/{case_id}/collection")
    def collection(case_id: str):
        case = get_case(case_id)
        report = case.read_collection()
        # Chaque lancement porte sa connexion et ses permissions (colonne « Connexion » des lancements), et dit s'il
        # s'est arrêté en route ; celui qui tourne dans ce serveur est le dernier.
        known = collection_runs(report)
        # asked : arrêt demandé, sinon brutal.
        runs = [dict(r, auth_view=tables.auth_scopes(r.get("auth")), asked=bool(r.get("stopped")),
                     stopped=not r.get("finished_utc") and not (collecting(case) and r is known[-1])) for r in known]
        dates = readings.shown_utc(case, clock())
        launched = [{**x, "sources": x["sources"] and said_plainly(x["sources"]), "intervals": said_plainly(x["intervals"])} for x in launches.of(case, launching(case))]
        rows = [r | ({"shown_utc": dates[r["source_id"]]} if r["source_id"] in dates else {}) for r in said_plainly(tables.extraction_rows(case, clock()))]
        namer = results.Namer(case)
        for x in launched:  # le détail d'un envoi emploie les mêmes noms
            for e in [*(x["sources"] or []), *x["intervals"]]:
                kind = "point d'entrée" if x["task"] == "entry" or entry_search(e) else {"shared": "fichiers partagés", "applications": "application"}.get(x["task"], "session" if e.get("session") else "activité")
                request, sought = namer.said(e.get("source_id") or f"{kind} {e.get('n') or 1}", e)
                e |= {"request": request, "sought": {"text": str(sought), "dates": date_places(sought)}, "result": words.result(e.get("status"))}
        counted = (case.read_activity() or {}).get("derived") or []
        with noting_unreadable() as unreadable:  # fichiers de raw/ illisibles lus par la page
            proven = journals.view(case)
            for r in (proven or {}).get("rows") or []:
                r["cut_dates"] = [date_places(c) for c in r["cuts"]]
            waiting = choosing.get(case_id)
            return {"report": report, "names": names.shown(case), "names_for": names_for(case), "choices": choices(case), "choice": waiting[0].shown() if waiting else None, "report_lost": case.report_lost("collection.json"), "rows": rows, "results": results.view(rows, counted), "runs": runs,
                    "launches": launched, "audit_queries": tables.audit_queries(case),
                    "journals": proven, "no_cut": readings.no_cut(case), "account_licenses": account.licenses(case), "unreadable": unreadable}

    # --- Synthèse et droits -------------------------------------------------------------
    @app.get("/api/cases/{case_id}/summary")
    def summary_view(case_id: str):
        case = get_case(case_id)
        require_base(case)
        running = integrity.now_running(case, running_tasks(case))
        with noting_unreadable() as unreadable:
            found = summary.view(case, cfg, clock(), running)
        with_said(with_dates([w["row"] for w in found["waiting"] if w["row"]], "detail", "reasons", "where", "photo"), "actor")
        return {**found, "unreadable": unreadable, "older": readings.unread_lines(case, "timeline") if "collect" in running else []}

    @app.get("/api/cases/{case_id}/limits")
    def limits_view(case_id: str):
        """Limites des journaux et fichiers perdus, toutes pages réunies, sans répétition. À part de /summary : chaque page y est calculée."""
        pages = (sessions, timeline_view, entry_view, activity_view, account_sections, applications_view, exfiltration_view, entra_audit_view)
        every = list({t["text"]: t for page in pages for t in page(case_id)["limits"]}.values())
        return {"limits": [*(t for t in every if not t["files"]), *(n.as_dict() for n in notices_mod.each_file(f for t in every for f in t["files"]))]}

    @app.get("/api/cases/{case_id}/rights")
    def rights_view(case_id: str):
        return rights.view(get_case(case_id))

    # --- Demander des données --------------------------------------------------------
    chains: dict[str, Chain] = {}  # dossier → suite de demandes, en mémoire seulement

    def service_keys() -> dict[str, str]:
        given = (geo_hooks or {}).get("keys")
        return given if given is not None else keys_mod.load_keys()

    def asking(case: Case) -> set[str]:
        """Tâches en cours du dossier, ici ou dans une autre fenêtre ; Have I Been Pwned n'a pas de verrou."""
        return integrity.now_running(case, running_tasks(case)) | (launching(case) & {"hibp"}) | ({"entry"} if "entry" in in_progress(case) else set())

    @app.get("/api/cases/{case_id}/requests")
    def requests_view(case_id: str):
        case = get_case(case_id)
        info, running = case_summary(case), asking(case)
        with noting_unreadable() as unreadable:
            picks = choices(case)
            block = picks.pop("lines")
            rows = asks.view(case, cfg, clock(), running, block, service_keys())
            p = periods.Periods(case, cfg, clock(), running)
            table, framed = asks.names_table(p, block, rows), entry.frame(case, cfg) if p.has_base else None
            apps = applications.brief(case, clock()) if case.db_path.exists() and not case.tool_problem(DB_FILE) else []
        for found in apps:
            found["said"] = [{"text": text, "dates": date_places(text)} for text in found.get("said") or []]
            found["search"] = {**found["search"], "dates": date_places(found["search"]["text"])}
        waiting = choosing.get(case_id)
        logs = {task: found[0]["outcome"] for task in ("collect", "activity", "entry", "shared", "applications") if (found := case.read_logs(task))}
        window = {"window": entry.bounds(framed.window), "computed_window": entry.bounds(framed.computed), "set_utc": framed.set_utc, "alert": framed.alert} if framed else {"window": None, "computed_window": None, "set_utc": None, "alert": None}
        return {**picks, "lines": rows, "names_table": table, "entry": window | {"settable": framed is not None}, "names": names.shown(case), "names_for": names_for(case), "apps": apps, "ranges": asks.ranges_view(case, cfg), "choice": waiting[0].shown() if waiting else None,
                "lock": info["lock"], "running": sorted(running), "last": logs, "unreadable": unreadable, "chain": chains[case_id].view() if case_id in chains else None}

    def steps_of(case: Case, req: SentRequest) -> list[Step]:
        """Ce qui est coché, en demandes, dans l'ordre où elles partent : le compte, l'attaquant, les services extérieurs."""
        cid, picked, out = case.info.case_id, set(req.lines), []
        if unknown := picked - set(asks.LABELS):
            raise HTTPException(400, f"ligne inconnue : {sorted(unknown)[0]}")

        def add(task: str, mine: list[str], ask, more=lambda now, then: None) -> None:
            label = " et ".join(filter(None, (", ".join(asks.LABELS[x] for x in mine[:-1]), asks.LABELS[mine[-1]])))
            out.append(Step(task, mine, label, ask, STOPPABLE[task][0].format(cid) if task in STOPPABLE else f"hibp:{cid}", more, (req.shown or {}).get(task)))

        def within(now: list[dict], then: list[dict], *same: str) -> bool:
            """Chaque période demandée maintenant est dans une période confirmée, de la même session ou application."""
            return all(any(a["from_utc"] <= n["from_utc"] and n["to_utc"] <= a["to_utc"] and all(a.get(k) == n.get(k) for k in same) for a in then) for n in now)

        if base := [x for x in lines.LINES if x in picked] or ([lines.SIGNINS] if req.resume else []):
            add("collect", base, lambda sure, now: start_collect(cid, CollectRequest(lines=base, resume=req.resume, period=req.period, names=req.names, confirmed=sure, preview=not sure)))
        if req.sessions == []:  # aucune session choisie : dit par send_requests, rien n'est cherché pour elles
            picked.discard(asks.SESSIONS)
        if picked & {asks.ACTIVITY, asks.SESSIONS}:
            both, by_session = asks.ENTRY in picked, asks.SESSIONS in picked

            def activity_more(now: dict, then: dict) -> str | None:
                if now.get("window") != then.get("window"):
                    return "la fenêtre du point d'entrée a changé"
                if not within(now.get("intervals") or [], then.get("intervals") or []) or not within(now.get("sessions") or [], then.get("sessions") or [], "session"):
                    return "il y a plus à demander qu'annoncé, des verdicts ont changé"
                return None
            add("activity", [x for x in (asks.ACTIVITY, asks.ENTRY, asks.SESSIONS) if x in picked], lambda sure, now: extract_activity(cid, ActivityRequest(
                by_session=by_session, only_sessions=req.sessions, entry=both, names=req.names, confirmed=sure, preview=not sure, **({k: now.get(k) for k in ("intervals", "sessions", "window")} if now else {}))), activity_more)
        elif asks.ENTRY in picked:
            add("entry", [asks.ENTRY], lambda sure, now: extract_entry(cid, EntryRequest(names=req.names, confirmed=sure, preview=not sure, **({k: now.get(k) for k in ("intervals", "window")} if now else {}))),
                lambda now, then: "la fenêtre du point d'entrée a changé" if now.get("window") != then.get("window") else None if within(now.get("intervals") or [], then.get("intervals") or [])
                else "il y a plus à demander qu'annoncé")
        if asks.SHARED in picked:
            expected = bool(picked & {asks.ACTIVITY, asks.SESSIONS})

            def shared(sure: bool, now: dict | None) -> dict:
                try:
                    return shared_search(cid, SharedSearchRequest(confirmed=sure, paths=(now or {}).get("paths")))
                except HTTPException as exc:
                    if sure or exc.detail != NO_SHARED:
                        raise
                    # Rien encore : l'activité cochée avec elle en montrera peut-être ; cherchée après elle, il n'y a rien à demander.
                    return {"confirm_required": True, "paths": None, "items": [{"id": "shared_query", "text": SHARED_LATER}]} if expected and not chained(cid) else {"nothing": True, "text": NO_SHARED_FOUND}

            def shared_more(now: dict, then: dict) -> str | None:
                new = len(set(now.get("paths") or []) - set(then.get("paths") or []))
                return None if then.get("paths") is None or not new else f"{new} {'fichiers partagés' if new > 1 else 'fichier partagé'} de plus qu'annoncé"
            add("shared", [asks.SHARED], shared, shared_more)
        if asks.APPS in picked:
            add("applications", [asks.APPS], lambda sure, now: search_applications(cid, ApplicationsRequest(apps=req.apps, names=req.names, confirmed=sure, preview=not sure, shown=(now or {}).get("apps"))),
                lambda now, then: None if within(now.get("apps") or [], then.get("apps") or [], "app", "scope") else "il y a plus à demander qu'annoncé")
        if asks.GEO in picked:
            add("geo", [asks.GEO], lambda sure, now: start_geo(cid, GeoRequest(include_analyzed=req.include_analyzed, confirmed=sure, preview=not sure)),
                lambda now, then: f"{now['n_ips']} adresses IP au lieu de {then.get('n_ips') or 0}" if (now.get("n_ips") or 0) > (then.get("n_ips") or 0) else None)
        if asks.HIBP in picked:
            add("hibp", [asks.HIBP], lambda sure, now: entry_hibp(cid, HibpRequest(confirmed=sure)))
        return out

    def refused_of(case: Case) -> Callable[[Step], tuple[list[dict], list[str]]]:
        """Ce que Microsoft, ou un service, a refusé dans la demande qui vient de finir : une phrase par raison, et les lignes à renvoyer."""
        def look(step: Step) -> tuple[list[dict], list[str]]:
            if step.task == "hibp":
                said = leaks.view(case)
                return ([], []) if said["http_status"] in (200, 404) else ([{"why": "Have I Been Pwned a refusé.", "todo": words.AGAIN, "names": [], "answers": [periods.for_screen(said["notice"])]}], step.lines)
            launch = next((x for x in launches.of(case) if x["task"] == step.task), None)
            if launch is None or step.task == "geo":
                return [], []
            bad: list[tuple[str, str | None]] = []
            failed = []
            for e in launch["sources"] or []:
                if e["status"] in ("error", "denied_role"):
                    bad.append((periods.SOURCE_LABELS.get(e["source_id"], e["source_id"]), e.get("reason")))
                    failed.append(lines.line_of(e["source_id"]))
            for e in [*launch["intervals"], *([launch["trace"]] if launch.get("trace") else [])]:
                if e["status"] in ("error", "denied_role"):
                    kind = "Suivi des messages" if e is launch.get("trace") else "Sessions" if e.get("session") else {"shared": "Fichiers partagés", "applications": "Applications"}.get(
                        step.task, "Point d'entrée" if step.task == "entry" or entry_search(e) else "Activité")
                    bad.append((kind, e.get("reason")))
                    failed.append({"Sessions": asks.SESSIONS, "Activité": asks.ACTIVITY, "Fichiers partagés": asks.SHARED, "Applications": asks.APPS}.get(kind, asks.ENTRY))
            whys = asks.refusals(bad)
            return whys, [x for x in step.lines if x in failed] or (step.lines if whys else [])
        return look

    def chained(cid: str) -> bool:
        return cid in chains and chains[cid].running

    def said_by(exc: Exception) -> str:
        return exc.detail if isinstance(exc, HTTPException) else exc.refused_text if isinstance(exc, ToolFileError) else str(exc) if isinstance(exc, (CaseError, CaseLockedError)) else f"{type(exc).__name__}: {exc}"

    @app.post("/api/cases/{case_id}/requests")
    def send_requests(case_id: str, req: SentRequest):
        """Ce qui partirait, demande par demande ; puis, confirmé, l'envoi."""
        from ..runner import alone_text

        case = get_case(case_id)
        if chained(case_id):
            raise HTTPException(409, "Des demandes sont déjà en cours sur ce dossier.")
        refuse_busy(case)
        steps_ = steps_of(case, req)
        no_session = asks.SESSIONS in req.lines and req.sessions == []
        if not steps_ and not no_session:
            raise HTTPException(400, "Rien n'est coché : aucune demande envoyée.")
        if req.confirmed:
            steps_ = [s for s in steps_ if s.task in (req.shown or {})]  # une demande que la confirmation n'annonçait pas ne part pas
            if not steps_:
                return {"nothing": True, "text": "Aucune demande envoyée."}
            chain = chains[case_id] = Chain(steps_, said_by, jobs.get, refused_of(case))
            chain.start()
            return {"state": "running", "chain": chain.view()}
        parts, shown = [{"task": asks.SESSIONS, "label": asks.LABELS[asks.SESSIONS], "lines": [asks.SESSIONS], "nothing": asks.NO_SESSION_PICKED}] if no_session else [], {}
        for step in steps_:
            try:
                found = step.ask(False, None)
            except (HTTPException, ToolFileError, CaseError) as exc:
                parts.append({"task": step.task, "label": step.label, "lines": step.lines, "refused": said_by(exc)})
                continue
            if found.get("nothing"):
                parts.append({"task": step.task, "label": step.label, "lines": step.lines, "nothing": found["text"]})
                continue
            parts.append({"task": step.task, "label": step.label, "lines": step.lines, "items": found["items"], "messages": found.get("messages") or []})
            shown[step.task] = {k: found.get(k) for k in ("intervals", "sessions", "window", "paths", "apps", "n_ips") if k in found}
        # Des noms identiques partout ne se disent qu'une fois.
        by_account = {"activity", "entry"} | ({"collect"} if set(req.lines) & set(names_for(case)) else set()) | (
            {"applications"} if any(a.get("scope") == applications.ACCOUNT for a in (shown.get("applications") or {}).get("apps") or []) else set())
        mine = [p for p in parts if p.get("items") and p["task"] in by_account]
        if any(i["id"] == "names" for p in mine for i in p["items"]):  # celle qui ne cherche que l'adresse le dit aussi
            for p in mine:
                if not any(i["id"] == "names" for i in p["items"]):
                    p["items"].append({"id": "names", "text": alone_text(case)})
        named = [next((i["text"] for i in p["items"] if i["id"] == "names"), None) for p in mine]
        same = len(named) > 1 and named[0] is not None and len(set(named)) == 1
        if same:
            for p in parts:
                p["items"] = [i for i in p.get("items") or [] if i["id"] != "names"]
        return {"confirm_required": True, "parts": parts, "shown": shown, "names": named[0] if same else None}

    @app.get("/api/cases/{case_id}/requests/status")
    def requests_status(case_id: str, step: int = 0, since: int = 0):
        """La suite, et les événements de sa demande n° step depuis since. Sans suite, une tâche lancée autrement est dite comme une suite d'une demande."""
        chain = chains.get(case_id)
        other = next((t for t in STOPPABLE if (j := jobs.get(STOPPABLE[t][0].format(case_id))) is not None and j.state == "running"), None)
        if chain is None or not chain.running and other:
            if other is None:
                return {"chain": None, "events": [], "next": 0}
            found = job_status(STOPPABLE[other][0].format(case_id), since)
            return {"chain": {"running": True, "at": 0, "stopping": False, "alone": True, "steps": [{"task": other, "lines": [], "label": TASK_NAMES[other], "state": "running", "why": None}]},
                    "events": found["events"], "next": found["next"]}
        job = chain.steps[step].job if 0 <= step < len(chain.steps) else None
        events = list(job.events) if job is not None else []
        return {"chain": chain.view(), "events": [{k: v for k, v in e.items() if k != "report"} for e in events[since:]], "next": len(events)}

    @app.post("/api/cases/{case_id}/requests/stop")
    def stop_requests(case_id: str, req: ConfirmRequest):
        """« Arrêter les demandes en cours » : celle qui tourne s'arrête, les autres ne partent pas."""
        task = next((t for t in STOPPABLE if (j := jobs.get(STOPPABLE[t][0].format(case_id))) is not None and j.state == "running"), None)
        waiting = chained(case_id) and any(s.state == "waiting" for s in chains[case_id].steps)
        if chained(case_id) and (req.confirmed or task is None):  # sans tâche en cours, rien à confirmer : l'arrêt vaut dès le premier clic
            chains[case_id].stop()
        if task is None:
            return {"ok": True, "text": "Les demandes suivantes ne partiront pas."} if waiting else {"nothing": True, "text": "Ces demandes sont finies : rien à arrêter."}
        found = stop_task(case_id, StopRequest(task=task, confirmed=req.confirmed))
        if found.get("items"):
            left = [s.label for s in chains[case_id].steps if s.state == "waiting"] if waiting else []
            text = found["items"][0]["text"].split(" Pour continuer ensuite")[0]
            more = found["items"][0]["text"].partition("». ")[2] or found["items"][0]["text"].partition("».")[2]
            found["items"][0]["text"] = " ".join(t for t in (text, more.strip(), f"Ne partiront pas : {', '.join(left)}." if left else "") if t)
        return found

    # --- Extraction de l'activité -------------------------------------------------
    @app.post("/api/cases/{case_id}/activity/extract")
    def extract_activity(case_id: str, req: ActivityRequest | None = None):
        from ..runner import activity_plan, common_items, entry_plan, run_activity_extraction, shown_intervals, shown_sessions, shown_window

        req = req or ActivityRequest()
        case = get_case(case_id)
        refuse_busy(case)
        ready(case, collected=True)
        try:
            asked = names.chosen(case, req.names)
            intervals = activity_plan(case, cfg, asked)
            point = entry_plan(case, cfg, (collect_hooks or {}).get("now"), asked) if req.entry else None
        except CaseError as exc:
            raise refusal(exc) from None
        if point is not None and not entry.has_work(point):
            point = None
        hooks = dict(collect_hooks or {})
        auth_factory = hooks.pop("auth_factory", None)
        notes: list[str] = []
        if "token_provider" not in hooks:
            auth = auth_factory() if auth_factory else Authenticator(cfg.client_id)
            auth.on_message = notes.append
            hooks["authenticator"] = auth
        sessions = activity.session_plan(case, asked, req.only_sessions) if req.by_session else None

        def confirm(items: list[dict]) -> bool:
            return (req.confirmed and shown_intervals(items) == by_date(req.intervals)
                    and shown_sessions(items) == shown_sessions([{"sessions": req.sessions}]) and shown_window(items) == req.window)

        if (point is not None or intervals or sessions and sessions["todo"]) and (req.entry or not req.confirmed):
            items = common_items(case, intervals, sessions, point, hooks.get("authenticator"))
            if not confirm(items):
                return {"confirm_required": True, "items": items, "intervals": shown_intervals(items), "messages": notes,
                        **({"sessions": shown_sessions(items)} if sessions else {}), **({"window": shown_window(items)} if point else {})}

        if req.preview:
            return {"nothing": True, "text": ALL_READ}

        def work(job: Job):
            job.with_entry = point is not None
            run_activity_extraction(case, cfg, owner="web", on_progress=job.push, confirm=confirm, notes=notes, stop=job.stop, by_session=req.by_session,
                                    with_entry=req.entry, names=req.names, only_sessions=req.only_sessions, **hooks)

        return start_job(f"activity:{case_id}", work)

    @app.get("/api/cases/{case_id}/activity/status")
    def activity_status(case_id: str, since: int = 0):
        return job_status(f"activity:{case_id}", since)

    @app.get("/api/cases/{case_id}/activity")
    def activity_view(case_id: str):
        case = get_case(case_id)
        with noting_unreadable() as unreadable:
            data = activity.timeline(case, cfg)
        marks = summary.marks(case, cfg)
        rows = [marks.put({c: r.get(c) for c in tables.COLUMNS["activity"]}, f"event:{r['event_id'] or r['raw_ref']}") for r in data["rows"]]
        return with_limits(case, "activity", {"names": names.shown(case), "ranges": data["ranges"], "rows": with_said(with_dates(rows, "detail", "reasons")),
                "report": case.read_activity(), "report_lost": case.report_lost("activity.json"), "activity_state": summary.activity_state(case),
                "notice": data["notice"], "notice_dates": date_places(data["notice"]), "unreadable": unreadable,
                "lost": losses.Losses(case, unreadable).page_lines("activity", data["rows"]), **banners(case, "activity")})

    @app.get("/api/cases/{case_id}/raw")
    def raw_record(case_id: str, ref: str):
        """Enregistrement brut désigné par un raw_ref (« raw/…/page-0001.json#3 »)."""
        case = get_case(case_id)
        return {"ref": ref, "record": raw_of(case, ref)}

    # --- Timeline et point d'entrée ------------------------------------------------
    @app.get("/api/cases/{case_id}/timeline")
    def timeline_view(case_id: str):
        case = get_case(case_id)
        with noting_unreadable() as unreadable:
            data = timeline.view(case, cfg)
        return with_limits(case, "timeline", {"ranges": data["ranges"], "rows": with_said(with_dates(data["rows"], "detail")), "sources": timeline.SOURCES, "levels": timeline.LEVELS,
                "unreadable": unreadable, "lost": losses.Losses(case, unreadable).page_lines("timeline", data["rows"]),
                **banners(case, "timeline")})

    @app.get("/api/cases/{case_id}/entra-audit")
    def entra_audit_view(case_id: str):
        """Tous les événements d'audit Entra collectés, triés par date puis identifiant."""
        case = get_case(case_id)
        marks, rows = summary.marks(case, cfg), tables.get_rows(case, "entra_audit", cfg=cfg)
        return with_limits(case, "entra_audit", {"rows": with_dates([marks.put(r, f"event:{r['id']}") for r in rows], "reasons"),
                                           "lost": losses.Losses(case, Noted()).page_lines("entra_audit", rows), **banners(case, "entra_audit")})

    @app.get("/api/cases/{case_id}/entry")
    def entry_view(case_id: str):
        case = get_case(case_id)
        with noting_unreadable() as unreadable:
            data = entry.view(case, cfg)
        with_dates(list(data["sections"].values()), "notice")
        marks = summary.marks(case, cfg)
        for name in ("mails", "teams", "audit"):
            data["sections"][name]["rows"] = with_dates([marks.put(r) for r in data["sections"][name]["rows"]], "reasons")
        return with_limits(case, "entry", {**data, "teams_note": entry.TEAMS_NOTE, "unreadable": unreadable, "lost": with_warnings(case, unreadable, data["sections"], "entry"),
                                     **banners(case, "entry")})

    @app.post("/api/cases/{case_id}/entry/window")
    def entry_window(case_id: str, req: WindowRequest):
        """Pose ou retire la fenêtre du point d'entrée, comme un verdict et sans aucune requête."""
        case = get_case(case_id)
        refuse_verdict(case)
        if not case.db_path.exists() and not case.tool_problem(DB_FILE):
            raise HTTPException(409, "Ce dossier n'a jamais été collecté : aucune fenêtre à poser.")
        bounds = None
        if req.from_utc is not None or req.to_utc is not None:
            try:
                bounds = entry.chosen_window(req.from_utc, req.to_utc, (collect_hooks or {}).get("now") or utcnow())
            except CaseError as exc:
                raise HTTPException(400, str(exc)) from None
        db.set_window(case, bounds)
        return {"ok": True}

    @app.post("/api/cases/{case_id}/entry/extract")
    def extract_entry(case_id: str, req: EntryRequest | None = None):
        from ..runner import entry_items, entry_plan, run_entry_extraction, shown_intervals, shown_window

        req = req or EntryRequest()
        case = get_case(case_id)
        refuse_busy(case)
        ready(case)
        try:
            p = entry_plan(case, cfg, asked=names.chosen(case, req.names))
        except CaseError as exc:
            raise refusal(exc) from None
        hooks = dict(collect_hooks or {})
        auth_factory = hooks.pop("auth_factory", None)
        notes: list[str] = []
        if "token_provider" not in hooks:
            auth = auth_factory() if auth_factory else Authenticator(cfg.client_id)
            auth.on_message = notes.append
            hooks["authenticator"] = auth

        def confirm(items: list[dict]) -> bool:
            # Les verdicts ou la fenêtre ont pu changer depuis l'affichage : la confirmation ne vaut que pour ce qui a été vu.
            return req.confirmed and shown_intervals(items) == by_date(req.intervals) and shown_window(items) == req.window

        if entry.has_work(p):
            items = entry_items(case, p, hooks.get("authenticator"))
            if not confirm(items):
                return {"confirm_required": True, "items": items, "intervals": shown_intervals(items), "window": shown_window(items),
                        "messages": notes}

        if req.preview:
            return {"nothing": True, "text": ALL_READ}

        def work(job: Job):
            run_entry_extraction(case, cfg, owner="web", on_progress=job.push, confirm=confirm, notes=notes, stop=job.stop, names=req.names, **hooks)

        return start_job(f"entry:{case_id}", work)

    @app.get("/api/cases/{case_id}/entry/status")
    def entry_status(case_id: str, since: int = 0):
        return job_status(f"entry:{case_id}", since)

    # --- Applications ----------------------------------------------
    @app.get("/api/cases/{case_id}/applications")
    def applications_view(case_id: str, brief: bool = False):
        """brief : la liste seule, pour la carte de 3 Extraction."""
        case = get_case(case_id)
        with noting_unreadable() as unreadable:
            if brief:
                lines = applications.brief(case, clock())
                data = {"apps": lines, **applications.listing(case, lines), "to_utc": (case.collected_period() or {}).get("to_utc")}
            else:
                data = applications.view(case, cfg)
        for found in data["apps"]:
            for key in ("said", "reactions", "notes"):
                found[key] = [{"text": text, "dates": date_places(text)} for text in found.get(key) or []]
            found["search"] = {**found["search"], "dates": date_places(found["search"]["text"])}
            with_said(with_dates(found.get("events") or [], "detail"))
        if brief:
            return {**data, "report_lost": case.report_lost("applications.json"), "unreadable": unreadable}
        shown, flagged = [r for found in data["apps"] for r in found["events"]], summary.app_flags(case, cfg)
        for found in data["apps"]:
            found["flags"] = flagged.get(found["item_key"], [])
        return with_limits(case, "applications", {**data, "notice_dates": date_places(data["notice"]), "unreadable": unreadable,
                                            "lost": losses.Losses(case, unreadable).page_lines("applications_events", shown), **banners(case, "applications")})

    @app.post("/api/cases/{case_id}/applications/search")
    def search_applications(case_id: str, req: ApplicationsRequest):
        from ..runner import application_items, application_plan, run_application_search, shown_apps

        case = get_case(case_id)
        refuse_busy(case)
        ready(case, collected=True)
        wanted = [(a.get("app_id") or "", a.get("scope") or "") for a in req.apps]
        try:
            todo = application_plan(case, wanted, names.chosen(case, req.names))
        except CaseError as exc:
            raise refusal(exc) from None
        if not todo and not integrity.stale(case):  # rien à chercher ni à refaire : dit sous le bouton
            return {"state": "done", "nothing": True, "text": launches.ALL_APPS_SEARCHED}
        hooks = dict(collect_hooks or {})
        auth_factory = hooks.pop("auth_factory", None)
        notes: list[str] = []
        if "token_provider" not in hooks:
            auth = auth_factory() if auth_factory else Authenticator(cfg.client_id)
            auth.on_message = notes.append
            hooks["authenticator"] = auth

        def confirm(items: list[dict]) -> bool:
            return req.confirmed and shown_apps(items) == req.shown

        if todo:
            items = application_items(case, todo, hooks.get("authenticator"))
            if not confirm(items):
                return {"confirm_required": True, "items": items, "apps": shown_apps(items), "messages": notes}

        if req.preview:
            return {"nothing": True, "text": ALL_READ}

        def work(job: Job):
            run_application_search(case, cfg, wanted, owner="web", on_progress=job.push, confirm=confirm, notes=notes, stop=job.stop, names=req.names, **hooks)

        return start_job(f"applications:{case_id}", work)

    @app.get("/api/cases/{case_id}/applications/search/status")
    def applications_status(case_id: str, since: int = 0):
        return job_status(f"applications:{case_id}", since)

    # --- Exfiltration ---------------------------------------------------------------
    @app.get("/api/cases/{case_id}/exfiltration")
    def exfiltration_view(case_id: str):
        case = get_case(case_id)
        with noting_unreadable() as unreadable:
            data = exfiltration.view(case, cfg)
        for section in data.values():
            with_said(with_dates([*section["rows"], *section.get("shared_rows", [])], "detail", "photo"))
        with_dates(list(data.values()), "notice")
        lost = with_warnings(case, unreadable, data, "exfiltration")
        return with_limits(case, "exfiltration", {**data, "activity_state": summary.activity_state(case), "unreadable": unreadable, "lost": lost, **banners(case, "exfiltration")})

    @app.get("/api/cases/{case_id}/touched")
    def touched_view(case_id: str):
        """« Qui d'autre est touché ? » : les personnes, et leurs événements."""
        case = get_case(case_id)
        with noting_unreadable() as unreadable:
            data = touched.view(case, cfg)
        with_said(with_dates(data["events"], "detail", "reasons"))
        return with_limits(case, "touched", {**data, "activity_state": summary.activity_state(case), "shared_state": bool((case.read_shared() or {}).get("extractions")), "unreadable": unreadable, **banners(case, "exfiltration")})

    @app.post("/api/cases/{case_id}/exfiltration/shared-search")
    def shared_search(case_id: str, req: SharedSearchRequest | None = None):
        from ..runner import run_shared_search, shared_items, shared_plan

        req = req or SharedSearchRequest()
        case = get_case(case_id)
        refuse_busy(case)
        ready(case)
        try:
            p = shared_plan(case)
        except CaseError as exc:
            raise refusal(exc) from None
        hooks = dict(collect_hooks or {})
        auth_factory = hooks.pop("auth_factory", None)
        notes: list[str] = []
        if "token_provider" not in hooks:
            auth = auth_factory() if auth_factory else Authenticator(cfg.client_id)
            auth.on_message = notes.append
            hooks["authenticator"] = auth
        # Confirmation absente, ou donnée pour d'autres chemins : rien n'est lancé, nouvelle confirmation.
        if not req.confirmed or req.paths != p["paths"]:
            return {"confirm_required": True, "paths": p["paths"], "from_utc": p["from_utc"], "to_utc": p["to_utc"],
                    "items": shared_items(case, p, hooks.get("authenticator")), "messages": notes}

        def confirm(items: list[dict]) -> bool:
            return next((i["paths"] for i in items if i["id"] == "shared_query"), None) == req.paths

        def work(job: Job):
            run_shared_search(case, cfg, owner="web", on_progress=job.push, confirm=confirm, notes=notes, stop=job.stop, **hooks)

        return start_job(f"shared:{case_id}", work)

    @app.get("/api/cases/{case_id}/exfiltration/shared-search/status")
    def shared_search_status(case_id: str, since: int = 0):
        return job_status(f"shared:{case_id}", since)

    @app.post("/api/cases/{case_id}/entry/hibp")
    def entry_hibp(case_id: str, req: HibpRequest | None = None):
        from ..runner import run_hibp_task

        case = get_case(case_id)
        hooks = dict(geo_hooks or {})
        keys = hooks.pop("keys", None)
        keys = keys if keys is not None else keys_mod.load_keys()
        if not keys.get(leaks.SERVICE):
            raise HTTPException(400, leaks.NO_KEY)
        req = req or HibpRequest()
        if not req.confirmed:
            return {"confirm_required": True, "items": leaks.confirm_items(case)}
        job_key = f"hibp:{case_id}"
        if (j := jobs.get(job_key)) is not None and j.state == "running":
            raise HTTPException(409, "Une recherche Have I Been Pwned est déjà en cours sur ce dossier.")

        # Tâche de fond sans verrou du dossier : la collecte, les extractions et les verdicts
        # restent possibles pendant l'attente d'un 429 (HIBP n'écrit que dans enrichment/hibp/).
        def work(job: Job):
            run_hibp_task(case, owner="web", on_progress=job.push, confirm=lambda items: True, keys=keys, **hooks)

        return start_job(job_key, work)

    @app.get("/api/cases/{case_id}/entry/hibp/status")
    def entry_hibp_status(case_id: str, since: int = 0):
        return job_status(f"hibp:{case_id}", since)

    # --- Géolocalisation en ligne ------------------------------------------------
    @app.post("/api/cases/{case_id}/geo")
    def start_geo(case_id: str, req: GeoRequest | None = None):
        from ..runner import NOTHING_TO_SEND, geo_plan, run_geo_online

        case = get_case(case_id)
        refuse_busy(case)
        ready(case, collected=True)
        hooks = dict(geo_hooks or {})
        keys = hooks.pop("keys", None)
        keys = keys if keys is not None else keys_mod.load_keys()
        req = req or GeoRequest()
        choice = {"include_analyzed": req.include_analyzed, "ip": req.ip or None}
        try:
            p = geo_plan(case, keys, **choice)
        except CaseError as exc:
            raise refusal(exc) from None
        if not p["ips"] and not integrity.stale(case):
            return {"state": "done", "nothing": True, "text": NOTHING_TO_SEND}
        if p["ips"] and not req.confirmed:
            return {"confirm_required": True, "items": geo_online.confirm_items(p), "n_ips": len(p["ips"])}

        if req.preview:
            return {"nothing": True, "text": NOTHING_TO_SEND}

        def work(job: Job):
            result = run_geo_online(case, cfg, owner="web", on_progress=job.push, confirm=lambda items: True,
                                    keys=keys, stop=job.stop, **choice, **hooks)
            job.push({"type": "geo_done", "result": result})

        return start_job(f"geo:{case_id}", work)

    @app.get("/api/cases/{case_id}/geo/status")
    def geo_status(case_id: str, since: int = 0):
        return job_status(f"geo:{case_id}", since)

    @app.get("/api/cases/{case_id}/geo")
    def geo_view(case_id: str):
        return geo_online.view(get_case(case_id), cfg)

    @app.get("/api/cases/{case_id}/network")
    def network_view(case_id: str, ip: str):
        """Réseau d'une IP, demandé au clic."""
        return {"networks": lookups.network_view(get_case(case_id), cfg, ip)}

    # --- Données de référence ----------------------------------------------
    @app.get("/api/references")
    def references_view():
        try:
            stored = set(keys_mod.list_services())
        except (OSError, ValueError):  # écrites par un autre compte Windows
            stored = set()
        specs, running, token = sources_mod.load_sources(), updater.running, references.KEY in stored
        labels = {**specs["geo_services"], **specs["leak_services"]}
        return {"files": references.view(cfg, running, token), "updating": bool(running), "alert": references.alert(cfg, running, token, updater.now()),
                "keys": [{"service": s, "label": labels[s]["label"], "stored": s in stored} for s in keys_mod.services()]}

    @app.post("/api/references/update")
    def update_references():
        """« Mettre à jour maintenant », les cinq fichiers."""
        updater.start(forced=True)
        return {"ok": True}

    @app.put("/api/keys/{service}")
    def set_key(service: str, req: KeyRequest):
        try:
            keys_mod.set_key(service, req.value if isinstance(req.value, str) else "")
        except keys_mod.ApiKeyError as exc:
            raise HTTPException(400, str(exc)) from None
        if service == references.KEY:
            updater.start(forced=True, names=(references.IPINFO,), again=True)
        return {"ok": True}

    @app.delete("/api/keys/{service}")
    def delete_key(service: str):
        try:
            return {"ok": True, "deleted": keys_mod.delete_key(service)}
        except keys_mod.ApiKeyError as exc:
            raise HTTPException(400, str(exc)) from None

    @app.get("/api/cases/{case_id}/sessions")
    def sessions(case_id: str):
        case = get_case(case_id)
        rows = tables.get_rows(case, "sessions")
        found, lost = synthesis_view(case)
        shown = {t: s["rows"] for t, s in found["tables"].items()}
        banner = lost.original_lines("sessions", rows) + lost.modified_lines({"sessions": rows, **shown}, read=True)
        return with_limits(case, "sessions", {"rows": rows, "lost": banner, **banners(case, "sessions"), "synthesis": without_refs(found), "unevaluated": losses.unevaluated(case),
                                        "detections": db.query(case, "SELECT * FROM detection_runs ORDER BY rule_id")})

    def synthesis_view(case: Case) -> tuple[dict, losses.Losses]:
        """Synthèse de 2 Sessions, avec ce qui manque à chacun de ses tableaux."""
        with noting_unreadable() as unreadable:
            found = synthesis.view(case)
        lost = losses.Losses(case, unreadable)
        for table, section in found["tables"].items():
            with_dates(section["rows"], "note")
            section["warnings"] = lost.section_lines(table, section["rows"])
        return found, lost

    def without_refs(found: dict) -> dict:
        for section in found["tables"].values():
            for row in section["rows"]:
                del row["refs"]
        return found

    @app.post("/api/cases/{case_id}/exclusions")
    def exclusion(case_id: str, req: ExclusionRequest):
        """Pose ou efface une exclusion de 2 Sessions ; rend la synthèse recalculée."""
        case = get_case(case_id)
        if req.field not in synthesis.FIELDS:
            raise HTTPException(400, f"champ inconnu : {req.field}")
        refuse_verdict(case)
        db.set_exclusion(case, req.field, req.value, req.excluded)
        return without_refs(synthesis_view(case)[0])

    @app.get("/api/cases/{case_id}/signins")
    def signins(case_id: str, session_key: str | None = None):
        case = get_case(case_id)
        keys = [session_key] if session_key is not None else None
        if session_key is None:
            return {"rows": tables.get_rows(case, "signins")}
        # Une session dépliée : ses connexions, et son suivi entre les journaux.
        trail = [(line, session_trail.text(line)) for line in session_trail.Trails(case, cfg).of(session_key)]
        return {"rows": tables.get_rows(case, "signins", session_keys=keys),
                "trail": [{"head": line.head, "text": text, "dates": date_places(text), "short": line.brief and dict(zip(("head", "text"), line.brief)), "table": line.table and with_places(line.table)} for line, text in trail]}

    @app.post("/api/cases/{case_id}/verdict")
    def verdict(case_id: str, req: VerdictRequest):
        case = get_case(case_id)
        refuse_verdict(case)
        db.set_verdict(case, req.session_key, req.malicious)
        return {"ok": True}

    @app.post("/api/cases/{case_id}/verdicts")
    def verdicts(case_id: str, req: VerdictsRequest):
        """« Tout cocher » : le même verdict pour toutes ces sessions, ou aucun changement."""
        case = get_case(case_id)
        refuse_verdict(case)
        db.set_verdicts(case, req.session_keys, req.malicious)
        return {"ok": True}

    # --- Investigation du compte ---------------------------------------------------
    @app.get("/api/cases/{case_id}/account")
    def account_sections(case_id: str):
        case = get_case(case_id)
        with noting_unreadable() as unreadable:
            sections, entra = account.view(case, cfg), account.entra_account(case)
        for section in sections.values():
            with_said(with_dates(section["rows"], "detail", "reasons", "where"), "actor")
        sections["securite"]["limits"] = readings.tampering_lines(case)
        return with_limits(case, "account", {"sections": sections, "entra": entra, "activity_state": summary.activity_state(case), "unreadable": unreadable,
                                       "lost": with_warnings(case, unreadable, sections, "account"), **banners(case, "account")})

    @app.post("/api/cases/{case_id}/account/verdict")
    def account_verdict(case_id: str, req: AccountVerdictRequest):
        case = get_case(case_id)
        refuse_verdict(case)
        account.set_verdict(case, req.item_key, req.malicious)
        return {"ok": True}

    @app.post("/api/cases/{case_id}/export")
    def export(case_id: str, req: ExportRequest):
        case = get_case(case_id)
        if req.table not in tables.COLUMNS:
            raise HTTPException(400, f"tableau inconnu : {req.table}")
        if req.table not in tables.NO_BASE:
            require_base(case)
        detail = calls_of(case, req.log) if req.table == "calls" else None
        with noting_unreadable() as unreadable:  # pages de raw/ illisibles rencontrées par l'export
            rows = tables.get_rows(case, req.table, req.session_keys, req.event_ids, cfg=cfg, item_keys=req.item_keys, detail=detail,
                                   running=launching(case))
            excluded = None  # ce que les exclusions de 2 Sessions retirent de ces lignes ; les connexions d'une session y sont toutes
            if req.table == "sessions" or req.table in synthesis.TABLES:
                excluded = partial(synthesis.exclusion_lines, case, req.table, shown=[r.get("session_key") for r in rows],
                                   masked_only=req.masked_only)
            if req.table == "extraction" and req.format == "llm":  # sa copie porte aussi les licences et ce que les journaux prouvent
                account.licenses(case), journals.settings(case)
        if req.format in MEDIA_TYPES:
            if req.layout not in ("outil", *ms_exports.LAYOUTS):
                raise HTTPException(400, f"mise en forme inconnue : {req.layout}")
            if req.layout != "outil" and req.table not in ms_exports.TABLE_SOURCES:
                raise HTTPException(400, "ce tableau n'a pas d'enregistrement Microsoft : mise en forme outil seulement")
            if unknown := [s for s in req.sources or [] if s not in ms_exports.SOURCES]:
                raise HTTPException(400, f"source inconnue : {unknown[0]}")
            def answer(files, notices):
                # Plusieurs fichiers possibles, et des annonces qui les accompagnent : réponse JSON.
                return {"files": [{"name": "-".join(filter(None, (case_id, req.table, suffix))) + f".{req.format}",
                                   "type": MEDIA_TYPES[req.format], "data": base64.b64encode(body).decode("ascii")}
                                  for suffix, body in files],
                        "notices": notices}
            try:
                with noting_unreadable() as lost:
                    if req.layout != "outil":
                        files, notices = ms_exports.files(case, req.table, rows, req.format, req.layout, req.sources)
                    else:
                        body = (exports.tool_csv(case, req.table, rows, cfg.csv_delimiter) if req.format == "csv"
                                else exports.tool_xlsx(case, req.table, rows))
            except SheetError as exc:
                raise HTTPException(400, str(exc)) from None
            lost.extend(f for f in unreadable if f not in lost)
            lost.read |= unreadable.read
            extra = losses.Losses(case, lost).export_notices(req.table, rows)
            extra += excluded(where="ce fichier") if excluded else []
            if req.layout != "outil":
                return answer(files, extra + notices)
            if extra:
                return answer([(None, body)], extra)
            name = f"{case_id}-{req.table}.{req.format}"
            return Response(body, media_type=MEDIA_TYPES[req.format],
                            headers={"Content-Disposition": f'attachment; filename="{name}"'})
        if req.format != "llm":
            raise HTTPException(400, "format attendu : llm, csv ou xlsx")
        check_kinds(req.keep_clear)
        # Fiche de chaque application de ces lignes, et ce qui n'a pas été cherché.
        app_lines = applications.copy_lines(applications.view(case, cfg), [tables.shown_key(r) for r in rows]) if req.table.startswith("applications_") else []
        # Une seule confirmation pour la taille, les noms non relevés et les éléments qui manquent.
        gone = losses.Losses(case, unreadable)
        parts = [f"{len(rows)} lignes, au-delà de {tables.LLM_MAX_ROWS} : filtrer le tableau avant de copier est "
                 "recommandé."] if len(rows) > tables.LLM_MAX_ROWS else []
        parts += [] if req.force else (tables.names_lost_lines(tables.names_and_lost(case)[1])
                                         + notices_mod.copied(case, gone.copy_questions(req.table)))
        if parts and not req.force:
            return JSONResponse({"warning": " ".join(parts), "n_rows": len(rows)}, status_code=200)
        return {"text": tables.llm_text(case, req.table, rows, req.keep_clear, collecting(case),
                                        notices_mod.copied(case, readings.table_copy_lines(case, cfg, req.table)) + app_lines + (detail_lines(case, req.log, detail) if detail else [])
                                        + notices_mod.copied(case, gone.copy_lines(req.table, rows) + (losses.flagged_lines(case) if req.table in losses.FLAGGED else [])),
                                        (lambda ps: excluded(where="cette copie", mask=synthesis.masker(ps))) if excluded else None,
                                        readings.copy_lines(case, readings.page_of(req.table), cfg), launching(case)),
                "n_rows": len(rows)}

    @app.post("/api/cases/{case_id}/report")
    def create_report(case_id: str, req: ReportRequest):
        """Tout le dossier en un fichier, rendu au navigateur : l'outil n'en garde pas de copie."""
        case = get_case(case_id)
        if req.level not in report.LEVELS or req.format not in report.FILES or req.layout not in ("outil", *ms_exports.LAYOUTS):
            raise HTTPException(400, "niveau, fichier ou mise en forme inconnus")
        check_kinds(req.keep_clear)
        require_base(case)
        if req.anonymized and not req.force and (lost := tables.names_and_lost(case)[1]):
            return {"warning": " ".join(tables.names_lost_lines(lost))}
        try:
            with references.task(cfg):
                made = report.create(case, cfg, req.level, req.layout, lambda: launching(case), req.format == "pdf", req.anonymized, req.keep_clear)
        except report.Refused as exc:
            raise HTTPException(409, str(exc)) from None
        except SheetError as exc:
            raise HTTPException(400, str(exc)) from None
        name = f"{case_id}-rapport-{req.level}{'-anonymise' if req.anonymized else ''}.{req.format}"
        return {"files": [{"name": name, "type": MEDIA_TYPES.get(req.format, "application/pdf"), "data": base64.b64encode(made.body).decode("ascii")}],
                "notices": made.notices, "missing": [periods.for_screen(t) for t in made.missing], "kept": [periods.for_screen(t) for t in made.kept]}

    @app.post("/api/cases/{case_id}/tab-copy")
    def tab_copy(case_id: str, req: TabCopyRequest):
        """Copie pour LLM d'un onglet entier, lignes filtrées de toutes ses sections."""
        case = get_case(case_id)
        if req.tab not in llm_copies.TABS:
            raise HTTPException(400, f"onglet sans copie : {req.tab}")
        require_base(case)
        check_kinds(req.keep_clear)
        copy = llm_copies.TabCopy(case, cfg, req.tab, [
            {"table": s.table, "keys": s.session_keys if req.tab == "sessions" else s.item_keys,
             "filters": [f.model_dump() for f in s.filters]} for s in req.sections], req.grouped, req.masked_only, req.shown_only)
        if not req.force and (warning := copy.warning()):
            return warning
        return {"text": copy.text(req.keep_clear, collecting(case)), "n_rows": sum(copy.sizes(req.grouped).values())}

    @app.post("/api/cases/{case_id}/raw-copy")
    def raw_copy(case_id: str, req: RawCopyRequest):
        """Copie pour LLM d'un enregistrement brut ; …/raw le rend en clair."""
        case = get_case(case_id)
        check_kinds(req.keep_clear)
        record = raw_of(case, req.ref)
        if not req.force and (lost := tables.names_and_lost(case)[1]):
            return {"warning": " ".join(tables.names_lost_lines(lost))}  # confirmation avant le texte
        return {"text": llm_copies.raw_text(case, record, req.ref, req.keep_clear)}

    @app.post("/api/cases/{case_id}/reidentify")
    def reidentify(case_id: str, req: TextRequest):
        case = get_case(case_id)
        return {"text": Pseudonymizer(case.pseudonyms_path).reidentify(req.text)}

    @app.get("/api/cases/{case_id}/enrichment")
    def enrichment(case_id: str):
        case = get_case(case_id)
        out = {}
        if case.enrichment_dir.exists():
            for path in case.enrichment_dir.glob("*.json"):
                try:
                    parsed = mourineez.parse(path.read_bytes())
                except (ValueError, json.JSONDecodeError):
                    continue
                ip = path.stem.replace("_", ":")
                out[ip] = _enrich_payload(ip, case.info.case_id, parsed, cached=True)
        return out

    @app.post("/api/enrich/ip")
    def enrich_ip(req: EnrichRequest):
        if not req.case_id:
            raise HTTPException(400, "case_id requis")
        case = get_case(req.case_id)
        try:
            result = mourineez.enrich_ip(case, req.ip, cfg.mourineez_url, refresh=req.refresh)
        except mourineez.MourineezError as exc:
            raise HTTPException(502, str(exc)) from None
        return _enrich_payload(result["ip"], case.info.case_id, result, cached=result["cached"])

    return app


def _enrich_payload(ip: str, case_id: str, parsed: dict, cached: bool) -> dict:
    summary = parsed.get("summary")
    payload = {"ip": ip, "case_id": case_id, "cached": cached, "summary": summary}
    if summary:
        payload.update({k: summary.get(k) for k in ("score", "verdict", "verdict_label", "level", "signals")})
    else:
        payload["raw"] = parsed.get("raw")
    return payload
