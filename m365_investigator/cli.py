"""Ligne de commande : python -m m365_investigator <commande>."""

from __future__ import annotations

import argparse
import getpass
import os
import queue
import signal
import sys
import threading
from collections.abc import Callable
from functools import partial
from pathlib import Path

from . import TOOL, account, activity, applications, auth, detections, entry, exfiltration, exports, integrity, journals, keys, losses, ms_exports, synthesis, tables, timeline
from . import names as names_mod
from . import readings
from . import sources as sources_mod
from .case import DB_FILE, Case, CaseError, ToolFileError, create_case, open_case
from .config import load_config
from .raw_records import Noted, noting_unreadable, unreadable_banner
from .sheets import SheetError
from .account_search import ChoiceNeeded, chosen
from .stopping import StopSignal, TaskStopped
from .timeutil import to_iso, utcnow


def _print_progress(event: dict) -> None:
    kind = event.get("type")
    if kind == "message":
        print(event["text"], flush=True)
    elif kind == "source_start":
        print(f"[{event['source_id']}] collecte…", flush=True)
    elif kind in ("source_done", "interval_done"):
        e = event["entry"]
        # Intervalle : « m365-investigator <case_id> activité 3 » (ou « point d'entrée 3 ») → « activité 3 ».
        label = e["source_id"] if kind == "source_done" else f"{e['display_name'].split(' ', 2)[2]} {e['from_utc']} → {e['to_utc']}"
        count = "non disponible" if e["event_count"] is None else e["event_count"]
        line = f"[{label}] {e['status']} ({e['api_used'] or '-'}) : {count} événement(s)"
        if e.get("reason"):
            line += f" — {e['reason']}"
        print(line, flush=True)


INTRO_COLLECT = "Une connexion est nécessaire. Elle crée ou ajoute dans le tenant du client :"
INTRO_SEARCH = "Cette collecte crée dans le tenant du client :"
INTRO_ACTIVITY = "L'extraction de l'activité crée ou ajoute dans le tenant du client :"
INTRO_BOTH = "Cette extraction crée, ajoute ou lit dans le tenant du client :"
INTRO_GEO = "La géolocalisation en ligne envoie des données à des tiers :"
INTRO_ENTRY = "L'extraction du point d'entrée crée ou lit dans le tenant du client :"
INTRO_HIBP = "La recherche de fuites envoie une donnée personnelle à un tiers :"
INTRO_SHARED = "La recherche des fichiers partagés crée dans le tenant du client :"
INTRO_APPLICATIONS = "La recherche par application crée dans le tenant du client :"


STOPPED = 130  # code de sortie d'une commande arrêtée par Ctrl+C


class _Interruptible:
    """Tâche dont Ctrl+C demande l'arrêt.

    La tâche tourne dans un fil : sous Windows, un Ctrl+C n'interrompt pas une requête en cours, et le fil principal doit
    pouvoir sortir au second. Les confirmations se posent dans le fil principal, le seul que Ctrl+C interrompt.
    """

    def __init__(self):
        self.stop = StopSignal()
        self._calls: queue.Queue = queue.Queue()
        self._asking = False

    def _interrupted(self, signum, frame) -> None:
        if self._asking:
            raise KeyboardInterrupt  # vaut « non »
        if self.stop.is_set():
            print("Arrêt immédiat.", flush=True)
            os._exit(STOPPED)  # arrêt brutal : la requête en cours n'est pas attendue
        print("Arrêt demandé : fin de la requête en cours. Un second Ctrl+C coupe aussitôt."
              + (" Fermer la fenêtre de connexion Microsoft : l'arrêt prendra effet à sa fermeture." if self.stop.login else ""),
              flush=True)
        self.stop.request()

    def ask(self, confirm: Callable[[list[dict]], bool]) -> Callable[[list[dict]], bool]:
        """Confirmation posée depuis la tâche, répondue dans le fil principal."""
        def asked(items: list[dict]) -> bool:
            box, done = {}, threading.Event()

            def call() -> None:
                self._asking = True
                try:
                    box["answer"] = confirm(items)
                except KeyboardInterrupt:
                    box["answer"] = False
                except Exception as exc:
                    box["error"] = exc
                finally:
                    self._asking = False
                    done.set()
            self._calls.put(call)
            done.wait()
            if "error" in box:
                raise box["error"]
            return box["answer"]
        return asked

    def run(self, task: Callable):
        """Résultat de task(confirm → ask, stop) ; ses exceptions sont levées ici."""
        box = {}

        def work() -> None:
            try:
                box["value"] = task()
            except BaseException as exc:
                box["error"] = exc
            finally:
                self._calls.put(None)

        main_thread = threading.current_thread() is threading.main_thread()
        before = signal.signal(signal.SIGINT, self._interrupted) if main_thread else None
        try:
            threading.Thread(target=work, daemon=True).start()
            while True:
                try:
                    call = self._calls.get(timeout=0.1)  # borné : Windows ne livre Ctrl+C qu'entre deux attentes
                except queue.Empty:
                    continue
                if call is None:
                    break
                call()
        finally:
            if main_thread:
                signal.signal(signal.SIGINT, before)
        if "error" in box:
            raise box["error"]
        return box["value"]


class _Stopped(Exception):
    """Tâche arrêtée par Ctrl+C ; left : recherche Purview qu'elle laisse chez le client."""

    def __init__(self, left: list[str]):
        super().__init__()
        self.left = left


def _task(run: Callable, hooks: dict, confirm: Callable[[list[dict]], bool]):
    """run(confirm=…, stop=…, **hooks), que Ctrl+C arrête ; _Stopped."""
    job = _Interruptible()
    hooks = {"confirm": confirm, **hooks}
    if hooks["confirm"] is not None:
        hooks["confirm"] = job.ask(hooks["confirm"])
    try:
        return job.run(lambda: run(stop=job.stop, **hooks))
    except TaskStopped:
        raise _Stopped(job.stop.searches) from None


def _say_stopped(command: str, stopped: _Stopped) -> int:
    """Après un arrêt : ce qui est gardé, la recherche laissée chez le client, la commande pour continuer."""
    print("Arrêté à votre demande. Ce qui est fini est gardé dans le dossier.")
    for name in stopped.left:
        print(f"La recherche « {name} » continue chez le client : Microsoft ne permet pas de l'annuler. Elle sera relue, pas recréée.")
    print(f"Pour continuer : python -m m365_investigator {command}")
    return STOPPED


def _names(case: Case, args) -> list[str] | None:
    """Noms d'un lancement ; None : ceux du départ. CaseError pour un nom que le compte n'a pas, avant toute connexion."""
    return names_mod.chosen(case, None, args.without, args.also) if args.also or args.without else None


def _said_names(args) -> str:
    return "".join([*(f" --also {n}" for n in args.also), *(f" --without {n}" for n in args.without)])


def _choose_account(case: Case, choice: ChoiceNeeded) -> bool:
    """Demande à qui est l'adresse du dossier ; faux si personne ne peut répondre."""
    shown = choice.shown()
    print(f"`{shown['address']}` n'est l'adresse principale d'aucun compte. Trouvé :" if shown["found"] else
          f"`{shown['address']}` n'est l'adresse principale d'aucun compte. {shown['nobody']}")
    for n, c in enumerate(choice.found, start=1):
        print(f"  {n}. {c.name or 'nom non disponible'}, {c.address or 'adresse non disponible'} : {' ; '.join(journals.minutes(p) for p in c.links)}")
    last = len(choice.found) + 1
    print(f"  {last}. {shown['as_typed']}")
    for text in shown["refused"]:
        print(text)
    if sys.stdin is None or not sys.stdin.isatty():
        print("Entrée standard non interactive : aucun compte choisi, rien n'a été lu.", file=sys.stderr)
        return False
    while True:
        try:
            answer = input(f"Numéro [1-{last}] : ").strip()
        except (EOFError, KeyboardInterrupt):
            print("Aucun compte choisi, rien n'a été lu.", file=sys.stderr)
            return False
        if answer.isdigit() and 1 <= int(answer) <= last:
            break
    chosen(case, None if int(answer) == last else choice.found[int(answer) - 1].id, to_iso(utcnow()))
    return True


def _confirm(items: list[dict], intro: str | None = None) -> bool:
    """Annonce ce que l'action va créer ou envoyer et demande « o » pour continuer."""
    if intro is None:
        intro = "Cette collecte :" if any(i["id"] in ("period", "reading", "not_requested") for i in items) else INTRO_COLLECT if any(i["id"] == "consent" for i in items) else INTRO_SEARCH
    print(intro, flush=True)
    for item in items:
        print(f"  - {item['text']}", flush=True)
        if item.get("scopes"):
            print(f"      {', '.join(item['scopes'])}", flush=True)
        for q in item.get("queries") or []:
            print(f"      « {q['name']} », créée le {q['created_utc'] or 'non disponible'}", flush=True)
        for path in item.get("paths") or []:
            print(f"      {path}", flush=True)
        for interval in item.get("intervals") or []:
            print(f"      {interval['from_utc']} → {interval['to_utc']}", flush=True)
        if item.get("note"):
            print(f"      {item['note']}", flush=True)
    if sys.stdin is None or not sys.stdin.isatty():
        print("Entrée standard non interactive : pas de confirmation possible.", flush=True)
        return False
    try:
        answer = input("Continuer ? [o/N] ")
    except EOFError:
        return False
    return answer.strip().lower() == "o"


def _export_options(parser: argparse.ArgumentParser, section: str = "") -> None:
    """Options d'export communes aux commandes qui affichent un tableau."""
    parser.add_argument("--csv", help=f"chemin du CSV à écrire{section}")
    parser.add_argument("--xlsx", help=f"chemin du classeur Excel à écrire{section}")
    parser.add_argument("--format", dest="layout", choices=("outil", *ms_exports.LAYOUTS), default="outil",
                        help="mise en forme du fichier : outil (défaut), console (téléchargement du portail Microsoft) "
                             "ou commande (PowerShell)")
    parser.add_argument("--ms-source", action="append", choices=ms_exports.SOURCES,
                        help="une source à exporter avec --format console ou commande (répétable) ; absent = toutes")


def _wants_file(args, section: str | None = None) -> bool:
    """Un export est demandé ; refuse les options sans effet et, si section est donné, l'oubli de --section."""
    if not (args.csv or args.xlsx):
        if args.layout != "outil" or args.ms_source:
            raise CaseError("--format et --ms-source s'emploient avec --csv ou --xlsx")
        return False
    if args.ms_source and args.layout == "outil":
        raise CaseError("--ms-source s'emploie avec --format console ou --format commande")
    if section and not args.section:
        raise CaseError(f"--csv et --xlsx exportent une seule {section} : préciser --section")
    return True


def _write_exports(args, cfg, case, table: str, read: Callable[[], list[dict]],
                   more: Callable[[list[dict]], list[str]] = lambda rows: []) -> int:
    """Écrit le CSV et le .xlsx demandés, et affiche chaque fichier écrit et les annonces, celles du navigateur.
    read : lit les lignes ; les fichiers illisibles qu'il rencontre sont annoncés aussi. more : annonces propres au tableau."""
    if args.layout != "outil" and table not in ms_exports.TABLE_SOURCES:
        raise CaseError("ce tableau n'a pas d'enregistrement Microsoft : mise en forme outil seulement")
    with noting_unreadable() as unreadable:
        rows = read()
    for path, fmt in ((args.csv, "csv"), (args.xlsx, "xlsx")):
        if not path:
            continue
        path = Path(path)
        with noting_unreadable() as lost:  # pages de raw/ illisibles
            if args.layout == "outil":
                body = (exports.tool_csv(case, table, rows, cfg.csv_delimiter) if fmt == "csv"
                        else exports.tool_xlsx(case, table, rows))
                files, notices = [(None, body)], []
            else:
                files, notices = ms_exports.files(case, table, rows, fmt, args.layout, args.ms_source)
        for suffix, body in files:
            target = path.with_name(f"{path.stem}-{suffix}{path.suffix}") if suffix else path
            target.write_bytes(body)
            print(f"{len(rows)} ligne(s) du tableau écrite(s) dans {target}" if args.layout == "outil"
                  else f"Écrit : {target}")
        lost.extend(f for f in unreadable if f not in lost)
        lost.read |= unreadable.read
        for notice in losses.Losses(case, lost).export_notices(table, rows) + more(rows) + notices:
            print(notice)
    return 0


def _say_files(case: Case, exporting: bool, cfg) -> bool:
    """Fichiers de l'outil illisibles et base pas à jour, avant l'affichage.
    Faux si la base ne se lit pas : rien n'est affiché à sa place, et un export est refusé. Une base écrite par une
    version précédente de l'outil est d'abord refaite."""
    why = integrity.needs_update(case, cfg=cfg)
    cause = integrity.upgrade_blocked(case, cfg)
    if why and not cause:
        print("Mise à jour de la base de ce dossier"
              + (", écrite par une version précédente de l'outil" if why == integrity.OLD_VERSION
                 else " : un fichier de référence se lit de nouveau, ou des réseaux restaient à lire" if why == integrity.REFERENCES
                 else " : des données déjà récupérées n'y étaient pas") + ". Aucune requête n'est faite.", flush=True)
        integrity.upgrade(case, cfg)
    reason = case.tool_problem(DB_FILE)
    if reason and exporting:
        raise ToolFileError(DB_FILE, reason, case.root)
    for line in integrity.problem_lines(case):
        print(line)
    if cause and why == integrity.NEW_DATA:
        print(f"Elle n'a pas pu être mise à jour : {cause}.")
    return not reason


def _say_older(case: Case, page: str) -> None:
    """Lectures plus anciennes que la dernière tentative, comme dans la page ; jamais avec un fichier exporté
   ."""
    for line in readings.older_lines(case, page):
        print(line)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="m365_investigator", description=f"{TOOL} : investigation forensic Microsoft 365")
    p.add_argument("--config", help="chemin de config.toml")
    sub = p.add_subparsers(dest="command", required=True)

    def with_names(parser) -> None:
        """Noms du compte cherchés dans l'audit unifié."""
        parser.add_argument("--also", action="append", default=[], metavar="NOM", help="chercher aussi le compte sous cet alias, ou « id » pour son identifiant (répétable)")
        parser.add_argument("--without", action="append", default=[], metavar="NOM", help="ne pas chercher sous cette ancienne adresse ou cette adresse de messagerie (répétable)")

    case_p = sub.add_parser("case", help="dossiers d'enquête")
    case_sub = case_p.add_subparsers(dest="case_command", required=True)
    new = case_sub.add_parser("new", help="créer un dossier")
    new.add_argument("--tenant", required=True, help="domaine du tenant (ex. contoso.onmicrosoft.com)")
    new.add_argument("--user", required=True, help="UPN ciblé")
    n = sources_mod.max_period_days()
    new.add_argument("--from", dest="from_utc",
                     help=f"début ISO 8601 avec fuseau ; absent = période maximale (connexions des {n} derniers jours)")
    new.add_argument("--to", dest="to_utc", help="fin ISO 8601 avec fuseau ; absent = heure de la collecte")

    col = sub.add_parser("collect", help="collecter licences, sign-ins et audit Entra")
    col.add_argument("--case", required=True)
    col.add_argument("--failed-only", action="store_true",
                     help="rattrapage : seules les sources en échec, sur la période de la collecte précédente")
    col.add_argument("--persistence", action="store_true",
                     help="chercher aussi l'historique de persistance (recherche d'audit Purview de 2 à 11 min) ; "
                          "avec --failed-only ou --resume, elle s'ajoute aux sources redemandées")
    col.add_argument("--tampering", action="store_true",
                     help="chercher aussi l'effacement des traces : coupures de l'audit et actions faites par d'autres sur le compte (recherche "
                          "d'audit Purview sur tout le tenant, triée avant d'être écrite) ; se combine comme --persistence")
    col.add_argument("--resume", action="store_true",
                     help="reprendre une collecte arrêtée : seules les sources pas encore lues, sur sa période")

    with_names(col)

    ses = sub.add_parser("sessions", help="afficher ou exporter les sessions")
    ses.add_argument("--case", required=True)
    ses.add_argument("--section", choices=synthesis.SECTIONS,
                     help="un tableau de synthèse des connexions ; absent = la liste des sessions")
    _export_options(ses)

    srv = sub.add_parser("serve", help="lancer l'interface web sur 127.0.0.1")
    srv.add_argument("--port", type=int, default=8765)

    au = sub.add_parser("auth", help="cache de jetons")
    au_sub = au.add_subparsers(dest="auth_command", required=True)
    au_sub.add_parser("logout", help="purger le cache de jetons")

    act = sub.add_parser("activity", help="activité sur les plages des sessions malveillantes")
    act_sub = act.add_subparsers(dest="activity_command", required=True)
    ext = act_sub.add_parser("extract", help="extraire l'UAL des plages non encore couvertes")
    ext.add_argument("--case", required=True)
    ext.add_argument("--by-session", action="store_true",
                     help="chercher aussi les sessions malveillantes par leur identifiant, sur toute la période du dossier : une recherche Purview par session")
    ext.add_argument("--entry", action="store_true", help="extraire aussi, dans le même lancement, ce qui reste du point d'entrée")
    with_names(ext)
    show = act_sub.add_parser("show", help="afficher ou exporter le fil de l'activité")
    show.add_argument("--case", required=True)
    _export_options(show)

    acc = sub.add_parser("account", help="investigation du compte : persistance, actions admin, propagation")
    acc_sub = acc.add_subparsers(dest="account_command", required=True)
    acc_show = acc_sub.add_parser("show", help="afficher ou exporter une section (le verdict se donne dans le web)")
    acc_show.add_argument("--case", required=True)
    acc_show.add_argument("--section", choices=account.SECTIONS, help="une seule section ; absent = les quatre")
    _export_options(acc_show, " (une section, --section obligatoire)")

    geo = sub.add_parser("geo", help="géolocaliser en ligne les IP sans pays Entra")
    geo.add_argument("--case", required=True)
    geo.add_argument("--include-analyzed", action="store_true", help="renvoyer aussi les IP déjà analysées")
    geo.add_argument("--ip", help="réanalyser cette seule IP, déjà analysée ou non")

    tl = sub.add_parser("timeline", help="timeline unifiée du dossier")
    tl_sub = tl.add_subparsers(dest="timeline_command", required=True)
    tl_show = tl_sub.add_parser("show", help="afficher ou exporter la timeline (le verdict se donne dans le web)")
    tl_show.add_argument("--case", required=True)
    tl_show.add_argument("--source", action="append", choices=timeline.SOURCES, help="une source (répétable) ; absent = toutes")
    tl_show.add_argument("--level", action="append", choices=timeline.LEVELS, help="un niveau (répétable) ; absent = tous")
    _export_options(tl_show)

    en = sub.add_parser("entry", help="recherche du point d'entrée")
    en_sub = en.add_subparsers(dest="entry_command", required=True)
    en_ext = en_sub.add_parser("extract", help="extraire les mails lus avant l'ancre et les tracer")
    en_ext.add_argument("--case", required=True)
    with_names(en_ext)
    en_show = en_sub.add_parser("show", help="afficher ou exporter les rubriques du point d'entrée")
    en_show.add_argument("--case", required=True)
    en_show.add_argument("--section", choices=entry.SECTIONS, help="une seule rubrique ; absent = les cinq")
    _export_options(en_show, " (une rubrique, --section obligatoire)")
    en_hibp = en_sub.add_parser("hibp", help="interroger Have I Been Pwned avec l'UPN du dossier (confirmation demandée)")
    en_hibp.add_argument("--case", required=True)

    ex = sub.add_parser("exfiltration", help="ce qui est sorti : mails, fichiers, partages, transfert, Teams…")
    ex_sub = ex.add_subparsers(dest="exfiltration_command", required=True)
    ex_show = ex_sub.add_parser("show", help="afficher ou exporter une section (le verdict se donne dans le web)")
    ex_show.add_argument("--case", required=True)
    ex_show.add_argument("--section", choices=exfiltration.SECTIONS, help="une seule section ; absent = toutes")
    _export_options(ex_show, " (une section, --section obligatoire)")
    ex_search = ex_sub.add_parser("shared-search", help="rechercher les accès aux fichiers partagés par le compte "
                                                        "(confirmation demandée)")
    ex_search.add_argument("--case", required=True)

    ap = sub.add_parser("applications", help="applications que le compte a autorisées ou utilisées, et ce qu'elles ont fait")
    ap_sub = ap.add_subparsers(dest="applications_command", required=True)
    ap_list = ap_sub.add_parser("list", help="les applications du compte, et l'état de leur recherche")
    ap_list.add_argument("--case", required=True)
    ap_search = ap_sub.add_parser("search", help="chercher ce que des applications ont fait, sur la période du dossier (confirmation demandée)")
    ap_search.add_argument("--case", required=True)
    ap_search.add_argument("--app", action="append", required=True, help="identifiant de l'application, donné par « applications list » (répétable)")
    ap_search.add_argument("--account-only", action="store_true", help="limiter au compte toutes les applications du lancement ; absent = toutes les boîtes")
    with_names(ap_search)
    ap_show = ap_sub.add_parser("show", help="fiche, événements et autres boîtes d'une application (le verdict se donne dans le web)")
    ap_show.add_argument("--case", required=True)
    ap_show.add_argument("--app", required=True, help="identifiant de l'application")

    ks = sub.add_parser("keys", help="clés d'API des services de géolocalisation et de Have I Been Pwned")
    ks_sub = ks.add_subparsers(dest="keys_command", required=True)
    ks_set = ks_sub.add_parser("set", help="enregistrer une clé (saisie masquée)")
    ks_set.add_argument("service", choices=keys.services())
    ks_sub.add_parser("list", help="services qui ont une clé")
    ks_del = ks_sub.add_parser("delete", help="supprimer une clé")
    ks_del.add_argument("service", choices=keys.services())
    return p


def main(argv: list[str] | None = None, **test_hooks) -> int:
    # La console Windows est en cp1252 : on force UTF-8 pour les accents.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = build_parser().parse_args(argv)
    cfg = load_config(args.config)
    try:
        if args.command == "case":
            case = create_case(cfg.cases_root, args.tenant, args.user, args.from_utc, args.to_utc)
            print(case.info.case_id)
            return 0
        if args.command == "collect":
            from .runner import ConfirmationRefused, run_collection

            if args.resume and args.failed_only:
                raise CaseError("--resume redemande aussi les sources en échec : l'employer sans --failed-only. Aucune connexion.")
            case = open_case(cfg.cases_root, args.case)
            names = _names(case, args)
            collect = partial(_task, partial(run_collection, case, cfg, owner="cli", names=names, on_progress=_print_progress, failed_only=args.failed_only,
                                             persistence=args.persistence, tampering=args.tampering, resume=args.resume), test_hooks)
            try:
                try:
                    collect(_confirm)
                except ChoiceNeeded as exc:  # confirmée une fois, la même collecte repart avec le compte choisi
                    if not _choose_account(case, exc):
                        return 2
                    collect(lambda items: True)
            except _Stopped as exc:
                return _say_stopped(f"collect --case {args.case} {'--failed-only' if args.failed_only else '--resume'}{_said_names(args)}", exc)
            except ConfirmationRefused as exc:
                print(str(exc), file=sys.stderr)
                return 2
            return 0
        if args.command == "sessions":
            return _sessions(args, cfg)
        if args.command == "serve":
            import uvicorn

            from .web.app import create_app

            # 127.0.0.1 seulement : les pages affichent des données clients.
            app = create_app(cfg)
            app.state.references.launch()  # en arrière-plan : la page s'ouvre avec les copies du poste
            uvicorn.run(app, host="127.0.0.1", port=args.port)
            return 0
        if args.command == "auth":
            existed = auth.logout()
            print("Cache de jetons purgé." if existed else "Aucun cache de jetons.")
            return 0
        if args.command == "activity":
            return _activity(args, cfg, test_hooks)
        if args.command == "geo":
            return _geo(args, cfg, test_hooks)
        if args.command == "account":
            return _account(args, cfg)
        if args.command == "timeline":
            return _timeline(args, cfg)
        if args.command == "entry":
            return _entry(args, cfg, test_hooks)
        if args.command == "exfiltration":
            return _exfiltration(args, cfg, test_hooks)
        if args.command == "applications":
            return _applications(args, cfg, test_hooks)
        if args.command == "keys":
            return _keys(args)
    except (CaseError, SheetError, auth.AuthError, keys.ApiKeyError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2
    return 1


def _sessions(args, cfg) -> int:
    """Liste des sessions, sans celles que les exclusions masquent, ou un tableau de synthèse."""
    case = open_case(cfg.cases_root, args.case)
    exporting = _wants_file(args)
    if not _say_files(case, exporting, cfg):
        return 0
    table = synthesis.SECTIONS[args.section] if args.section else "sessions"

    def read() -> list[dict]:
        rows = tables.get_rows(case, table)
        if table != "sessions":
            return rows
        masked = {m["session_key"] for m in synthesis.Synthesis(case).masked}
        return [r for r in rows if r["session_key"] not in masked]

    def said(rows: list[dict], where: str) -> list[str]:
        return synthesis.exclusion_lines(case, table, where, [r.get("session_key") for r in rows])

    if exporting:
        return _write_exports(args, cfg, case, table, read, lambda rows: said(rows, "ce fichier"))
    with noting_unreadable() as unreadable:
        rows = read()
    _say_older(case, "sessions")
    if table == "sessions":
        _print_lost(case, unreadable, table, rows)
    else:
        lost = losses.Losses(case, unreadable)
        for line in lost.section_lines(table, rows) + lost.modified_lines({table: rows}):
            print(line)
    for line in said(rows, "cette liste"):
        print(line)
    if table == "sessions":
        _print_sessions(rows)
        return 0
    if table == synthesis.DEVICES and (notice := synthesis.devices_notice(case, synthesis.Synthesis(case))):
        print(notice)
    if rows:
        _print_columns(rows, tables.COLUMNS[table])
    print(f"{len(rows)} ligne(s).")
    return 0


def _activity(args, cfg, test_hooks: dict) -> int:
    from .runner import ConfirmationRefused, run_activity_extraction

    case = open_case(cfg.cases_root, args.case)
    if args.activity_command == "extract":
        try:
            report = _task(partial(run_activity_extraction, case, cfg, owner="cli", on_progress=_print_progress, by_session=args.by_session, with_entry=args.entry,
                                   names=_names(case, args)), test_hooks,
                           lambda items: _confirm(items, INTRO_BOTH if args.entry else INTRO_ACTIVITY))
        except _Stopped as exc:
            return _say_stopped(f"activity extract --case {args.case}{' --by-session' if args.by_session else ''}{' --entry' if args.entry else ''}{_said_names(args)}", exc)
        except ConfirmationRefused as exc:
            print(str(exc), file=sys.stderr)
            return 2
        covered = (report or {}).get("covered") or []
        print(f"Intervalles couverts : {len(covered)}. Fil de l'activité : activity show --case {case.info.case_id}")
        return 0
    exporting = _wants_file(args)
    if not _say_files(case, exporting, cfg):
        return 0
    if exporting:
        return _write_exports(args, cfg, case, "activity", lambda: activity.timeline(case, cfg)["rows"])
    with noting_unreadable() as unreadable:
        data = activity.timeline(case, cfg)
    _say_older(case, "activity")
    _print_unreadable(unreadable)
    _print_lost(case, unreadable, "activity", data["rows"])
    if data["notice"]:
        print(journals.minutes(data["notice"]))
    if not data["ranges"]:
        print("Aucune session malveillante : aucune plage.")
        return 0
    for r in data["ranges"]:
        print(f"Plage {r['range_id']} : {r['from_utc']} → {r['to_utc']} ({len(r['sessions'])} session(s))")
    for row in data["rows"]:
        print("  ".join(tables.fmt(row[c]) for c in ("ts_utc", "range_id", "attribution", "source", "operation",
                                                       "ip", "detail")).replace("\n", " ; "))
    print(f"{len(data['rows'])} événement(s).")
    return 0


SECTION_TITLES = {"persistance": "Persistance", "admin": "Actions admin", "propagation": "Propagation", "securite": "Sécurité du compte"}


def _account(args, cfg) -> int:
    case = open_case(cfg.cases_root, args.case)
    exporting = _wants_file(args, "section")
    if not _say_files(case, exporting, cfg):
        return 0
    if exporting:
        table = f"account_{args.section}"
        return _write_exports(args, cfg, case, table, lambda: tables.get_rows(case, table, cfg=cfg))
    with noting_unreadable() as unreadable:
        sections = account.view(case, cfg)
        entra = account.entra_account(case)  # bloc d'état, avant les sections, jamais dans un CSV
    _say_older(case, "account")
    _print_unreadable(unreadable)
    print("== Compte Entra ==")
    if entra["reason"]:
        print(entra["reason"])
    else:
        print(f"Lu le {entra['read_utc']}")
        for f in entra["fields"]:
            print(f"{f['label']} : {f['value']}")
    for name in [args.section] if args.section else account.SECTIONS:
        data = sections[name]
        print(f"== {SECTION_TITLES[name]} ==")
        if data["notice"]:
            print(data["notice"])
        for line in readings.security_lines(case) if name == "securite" else ():
            print(line)
        for row in data["rows"]:
            marks = " ".join(f"[{f}]" for f in detections.shown(row["flags"]))
            verdict = {True: "malveillant", False: "légitime"}.get(row["malicious"], "")
            # Une ligne par élément : les lignes du détail sont jointes par « ; », comme activity show.
            print(("  ".join(tables.fmt(v) for v in (row["category"], row["ts_utc"], row["operation"], row["detail"],
                                                     row["ip"], row["where"], row["attribution"]))
                   + (f"  {marks}" if marks else "") + (f"  {verdict}" if verdict else "")).replace("\n", " ; "))
        print(f"{len(data['rows'])} ligne(s).")
    return 0


def _timeline(args, cfg) -> int:
    case = open_case(cfg.cases_root, args.case)
    exporting = _wants_file(args)
    if not _say_files(case, exporting, cfg):
        return 0
    def view() -> dict:
        return timeline.view(case, cfg, sources=args.source, levels=args.level)

    if exporting:
        return _write_exports(args, cfg, case, "timeline", lambda: view()["rows"])
    with noting_unreadable() as unreadable:
        data = view()
    _say_older(case, "timeline")
    _print_unreadable(unreadable)
    _print_lost(case, unreadable, "timeline", data["rows"])
    for r in data["ranges"]:
        print(f"Plage {r['range_id']} : {r['from_utc']} → {r['to_utc']} ({len(r['sessions'])} session(s))")
    for row in data["rows"]:
        marks = " ".join(f"[{f}]" for f in detections.shown(row["flags"]))
        print(("  ".join(tables.fmt(v) for v in (row["ts_utc"], row["level"], row["range_id"], row["attribution"],
                                                 row["sources"], row["operation"], row["ip"], row["detail"]))
               + (f"  {marks}" if marks else "")).replace("\n", " ; "))
    print(f"{len(data['rows'])} ligne(s).")
    return 0


def _posed_window(window: dict, set_utc: str) -> str:
    """« Fenêtre posée à la main le 23/12/2026 : <début> → <fin> »."""
    return f"Fenêtre {entry.posed_text(set_utc)} : {window['from_utc']} → {window['to_utc']}"


ENTRY_TITLES = {"mails": "Mails lus", "teams": "Teams", "failures": "Échecs de connexion", "audit": "Audit Entra",
                "leaks": "Fuites"}


def _entry(args, cfg, test_hooks: dict) -> int:
    from .runner import ConfirmationRefused, run_entry_extraction, run_hibp_task

    case = open_case(cfg.cases_root, args.case)
    if args.entry_command == "extract":
        hooks = {k: v for k, v in test_hooks.items() if k not in ("keys", "transport")}
        if (found := entry.frame(case, cfg)).set_utc:
            print(_posed_window(entry.bounds(found.window), found.set_utc))
        try:
            report = _task(partial(run_entry_extraction, case, cfg, owner="cli", on_progress=_print_progress, names=_names(case, args)), hooks,
                           lambda items: _confirm(items, INTRO_ENTRY))
        except _Stopped as exc:
            return _say_stopped(f"entry extract --case {args.case}{_said_names(args)}", exc)
        except ConfirmationRefused as exc:
            print(str(exc), file=sys.stderr)
            return 2
        trace = ((report or {}).get("extractions") or [{}])[-1].get("trace") or {}
        print(f"Message trace : {trace.get('status', 'non disponible')}"
              + (f" — {trace['reason']}" if trace.get("reason") else "")
              + f". Rubriques : entry show --case {case.info.case_id}")
        return 0
    if args.entry_command == "hibp":
        try:
            # Même journal que le web (logs/hibp-<run>.jsonl).
            result = run_hibp_task(case, owner="cli", on_progress=_print_progress,
                                   confirm=lambda items: _confirm(items, INTRO_HIBP),
                                   keys=test_hooks.get("keys") or keys.load_keys(),
                                   transport=test_hooks.get("transport"), sleep=test_hooks.get("sleep"))
        except ConfirmationRefused as exc:
            print(str(exc), file=sys.stderr)
            return 2
        print(result["notice"])
        print(f"{result['attribution']} — {result['attribution_url']}")
        return 0
    exporting = _wants_file(args, "rubrique")
    if not _say_files(case, exporting, cfg):
        return 0
    if exporting:
        table = f"entry_{args.section}"
        return _write_exports(args, cfg, case, table, lambda: tables.get_rows(case, table, cfg=cfg))
    with noting_unreadable() as unreadable:
        data = entry.view(case, cfg)
    _say_older(case, "entry")
    _print_unreadable(unreadable)
    if data["set_utc"]:
        print(_posed_window(data["window"], data["set_utc"]))
        if data["computed_window"]:
            print(f"Fenêtre calculée : {data['computed_window']['from_utc']} → {data['computed_window']['to_utc']}")
        else:
            print("Fenêtre posée à la main, aucune session malveillante.")
        if data["alert"]:
            print(data["alert"])
    elif data["anchor_utc"]:
        print(f"Ancre : {data['anchor_utc']} ; fenêtre des mails lus : {data['window']['from_utc']} → "
              f"{data['window']['to_utc']}")
    for name in [args.section] if args.section else entry.SECTIONS:
        section = data["sections"][name]
        cols = tables.COLUMNS[f"entry_{name}"]
        print(f"== {ENTRY_TITLES[name]} ==")
        if section["notice"]:
            print(journals.minutes(section["notice"]))
        for row in section["rows"]:
            print("  ".join(tables.fmt_shown(c, row[c]) for c in cols if c not in ("item_key", "raw_ref", "range_id", "attribution")))
        print(f"{len(section['rows'])} ligne(s).")
    print("Liens : " + ", ".join(link["url"] for link in data["links"]))
    print(f"{data['hibp']['attribution']} — {data['hibp']['attribution_url']}")
    return 0


def _exfiltration_line(row: dict, cols: tuple[str, ...]) -> str:
    verdict = {True: "malveillant", False: "légitime"}.get(row.get("malicious"), "")
    mark = "  [en évidence]" if row.get("highlight") else ""
    # Une ligne par élément : les lignes du détail sont jointes par « ; », comme account show.
    return ("  ".join(tables.fmt(row.get(c)) for c in cols) + mark
            + (f"  {verdict}" if verdict else "")).replace("\n", " ; ")


def _exfiltration(args, cfg, test_hooks: dict) -> int:
    from .runner import ConfirmationRefused, run_shared_search

    case = open_case(cfg.cases_root, args.case)
    if args.exfiltration_command == "shared-search":
        hooks = {k: v for k, v in test_hooks.items() if k not in ("keys", "transport")}
        try:
            report = _task(partial(run_shared_search, case, cfg, owner="cli", on_progress=_print_progress), hooks,
                           lambda items: _confirm(items, INTRO_SHARED))
        except _Stopped as exc:
            return _say_stopped(f"exfiltration shared-search --case {args.case}", exc)
        except ConfirmationRefused as exc:
            print(str(exc), file=sys.stderr)
            return 2
        last = report["extractions"][-1]
        print(f"Recherche : {last['status']}, {tables.fmt(last['event_count'])} enregistrement(s)"
              + (f" — {last['reason']}" if last.get("reason") else "")
              + f". Accès : exfiltration show --case {case.info.case_id} --section sharing")
        return 0
    exporting = _wants_file(args, "section")
    if not _say_files(case, exporting, cfg):
        return 0
    if exporting:
        table = f"exfiltration_{args.section}"
        return _write_exports(args, cfg, case, table, lambda: tables.get_rows(case, table, cfg=cfg))
    with noting_unreadable() as unreadable:
        sections = exfiltration.view(case, cfg, [args.section] if args.section else None)
    _say_older(case, "exfiltration")
    _print_unreadable(unreadable)
    for name, data in sections.items():
        print(f"== {exfiltration.LABELS[name]} ==")
        if data["notice"]:
            print(journals.minutes(data["notice"]))
        cols = ("operation", "detail", "photo") if name == "forwarding" else (
            "ts_utc", "operation", "detail", "ip", "actor", "range", "attribution")
        for row in data["rows"]:
            print(_exfiltration_line(row, cols))
        print(f"{len(data['rows'])} ligne(s).")
        if name == "sharing":
            print("-- Accès aux fichiers partagés --")
            if data["shared_notice"]:
                print(data["shared_notice"])
            for row in data["shared_rows"]:
                print(_exfiltration_line(row, ("ts_utc", "operation", "detail", "ip", "actor", "author")))
            print(f"{len(data['shared_rows'])} accès.")
    return 0


def _applications(args, cfg, test_hooks: dict) -> int:
    """Liste, recherche et fiche des applications."""
    from .runner import ConfirmationRefused, run_application_search

    case = open_case(cfg.cases_root, args.case)
    if args.applications_command == "search":
        hooks = {k: v for k, v in test_hooks.items() if k not in ("keys", "transport")}
        wanted = [(app.lower(), applications.ACCOUNT if args.account_only else applications.ALL) for app in args.app]
        try:
            _task(partial(run_application_search, case, cfg, wanted, owner="cli", on_progress=_print_progress, names=_names(case, args)), hooks, lambda items: _confirm(items, INTRO_APPLICATIONS))
        except _Stopped as exc:
            return _say_stopped(f"applications search --case {args.case} {' '.join(f'--app {a}' for a in args.app)}{' --account-only' if args.account_only else ''}{_said_names(args)}", exc)
        except ConfirmationRefused as exc:
            print(str(exc), file=sys.stderr)
            return 2
        for app, _ in dict.fromkeys(wanted):
            print(f"Voir : applications show --case {case.info.case_id} --app {app}")
        return 0
    if not _say_files(case, False, cfg):
        return 0
    if args.applications_command == "list":
        with noting_unreadable() as unreadable:
            rows = applications.rows(case)
        _say_older(case, "applications")
        _print_unreadable(unreadable)
        for text in filter(None, (applications.listing(case, rows)[k] for k in ("empty", "incomplete_text"))):
            print(text)
        for r in rows:
            print(f"{r['name']}  " + " ; ".join(journals.minutes(t) for t in (*applications.card(r), *r["said"])))
        print(f"{len(rows)} application(s).")
        return 0
    app_id = args.app.lower()
    if app_id not in {a.app_id for a in applications.listed(case)}:
        raise CaseError(f"application absente de la liste du dossier : {args.app}")
    with noting_unreadable() as unreadable:
        found = applications.view(case, cfg, [app_id])
    _say_older(case, "applications")
    _print_unreadable(unreadable)
    for line in readings.cut_lines(case, "applications", cfg):
        print(line)
    [r] = found["apps"]
    print(f"== {r['name']} ==")
    for line in (*applications.card(r), *applications.sentences(r), *([found["notice"]] if found["notice"] else [])):
        print(journals.minutes(line))
    for row in r["events"]:
        print(_exfiltration_line(row, ("ts_utc", "operation", "detail", "ip", "actor", "range", "attribution")))
    print(f"{len(r['events'])} événement(s) sur le compte.")
    for o in r["touched"]:
        print(f"{o['address']} : {journals.minutes(applications.touched_text(o))}")
    if r["touched"]:
        print(f"{len(r['touched'])} autre(s) boîte(s) ou site(s).")
    return 0


def _geo(args, cfg, test_hooks: dict) -> int:
    from .runner import ConfirmationRefused, run_geo_online

    case = open_case(cfg.cases_root, args.case)
    try:
        result = _task(partial(run_geo_online, case, cfg, owner="cli", on_progress=_print_progress,
                               include_analyzed=args.include_analyzed, ip=args.ip), test_hooks,
                       lambda items: _confirm(items, INTRO_GEO))
    except _Stopped as exc:
        return _say_stopped(f"geo --case {args.case}", exc)
    except ConfirmationRefused as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(f"{len(result['enriched'])} IP enrichie(s) sur {result['ips']}.")
    for s in result["services"].values():
        if s["stopped"]:
            print(f"  {s['label']} : {s['stopped']}")
    for s in result["skipped"]:
        print(f"  {s['label']} sauté : {s['reason']}")
    return 0


def _keys(args) -> int:
    if args.keys_command == "set":
        keys.set_key(args.service, getpass.getpass(f"Clé {args.service} (saisie masquée) : "))
        print(f"Clé {args.service} enregistrée (chiffrée par DPAPI).")
    elif args.keys_command == "list":
        services = keys.list_services()
        print("\n".join(services) if services else "Aucune clé enregistrée.")
    else:
        print(f"Clé {args.service} supprimée." if keys.delete_key(args.service) else f"Aucune clé {args.service}.")
    return 0


def _print_unreadable(found: list[dict]) -> None:
    """Bandeau des fichiers de raw/ illisibles, comme dans la page."""
    for line in unreadable_banner(found):
        print(line)


def _print_lost(case: Case, noted: Noted, table: str, rows: list[dict]) -> None:
    """Lignes sans leur original et fichiers modifiés, comme dans la page."""
    for line in losses.Losses(case, noted).page_lines(table, rows):
        print(line)


def _print_sessions(rows: list[dict]) -> None:
    if not rows:
        print("Aucune session.")
        return
    cols = ["first_ts_utc", "last_ts_utc", "n_signins", "top_ip", "top_os", "top_device", "countries",
            "any_success", "any_interactive", "flags", "session_key"]
    _print_columns(rows, cols)
    print(f"{len(rows)} session(s). Les clés « nosession:… » sont des pseudo-sessions (IP + jour UTC).")


def _print_columns(rows: list[dict], cols: list[str]) -> None:
    """Lignes alignées sous leurs colonnes ; les valeurs d'une cellule qui en a plusieurs sont jointes par « ; »."""
    data = [[tables.fmt_shown(c, r[c], r.get("n_signins")).replace("\n", " ; ") for c in cols] for r in rows]
    widths = [max(len(c), *(len(d[i]) for d in data)) for i, c in enumerate(cols)]
    print("  ".join(c.ljust(w) for c, w in zip(cols, widths)))
    for d in data:
        print("  ".join(v.ljust(w) for v, w in zip(d, widths)))
