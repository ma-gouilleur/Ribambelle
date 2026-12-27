"""Pont vers Exchange Online : powershell.exe 5.1 et le module ExchangeOnlineManagement.

Pourquoi un pont : Search-UnifiedAuditLog et les cmdlets de la boîte (Get-InboxRule,
Get-Mailbox…) n'existent que dans le module PowerShell ExchangeOnlineManagement.
Une collecte lance un seul processus, exo_session.ps1 (PowerShellSession), qui se
connecte une fois et traite ensuite chaque tâche : une ligne JSON par tâche sur
son entrée standard (le jeton n'apparaît pas sur la ligne de commande), une ligne
JSON par message sur sa sortie standard, décodée explicitement en UTF-8. Le repli
UAL et l'état de la boîte partagent donc la même connexion : au plus une fenêtre.

Pagination côté Exchange : avec -SessionCommand ReturnLargeSet et un même
-SessionId, chaque appel renvoie la tranche suivante (5 000 au plus), jusqu'à
50 000 résultats par session. Le script découpe donc la période en fenêtres
(24 h par défaut) et signale toute fenêtre qui dépasse cette limite.

Sous PowerShell 5.1, Connect-ExchangeOnline n'a pas -Device (PowerShell 7
seulement) : on tente -AccessToken avec un jeton MSAL, sinon une fenêtre de
connexion s'ouvre sur le poste.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path

from . import sources as sources_mod

SCRIPT = Path(__file__).with_name("exo_session.ps1")
# Code d'erreur de la session quand le module n'est pas installé.
MODULE_MISSING = "module_missing"


class ExoError(Exception):
    def __init__(self, message: str, code: str | None = None):
        super().__init__(message)
        self.code = code  # MODULE_MISSING, « connect_failed », ou None


def build_params(upn: str | list[str] | None, analyst: str | None, start_utc: str, end_utc: str, token: str | None,
                 window_hours: int = 24, operations: list[str] | None = None,
                 object_ids: list[str] | None = None) -> dict:
    """operations : valeurs de -Operations, ou None pour toutes les opérations.

    object_ids : valeurs de -ObjectIds (recherche des fichiers partagés) ; la recherche
    est alors faite sans -UserIds, et upn peut manquer. upn : une liste quand le compte est cherché sous plusieurs noms.
    """
    fb = sources_mod.source("ual")["fallback"]
    params = {
        "task": "ual_search",
        "upn": upn,
        "analyst": analyst,
        "start_utc": start_utc,
        "end_utc": end_utc,
        "token": token,
        "operations": operations,
        "window_hours": window_hours,
        "result_size": fb["max_result_size"],
        "max_results": fb["max_results_per_session"],
    }
    if object_ids is not None:
        params["upn"] = None
        params["object_ids"] = list(object_ids)
    return params


def mailbox_params(upn: str, analyst: str | None, token: str | None, sources: list[str] | None = None) -> dict:
    """Tâche « mailbox » : règles, transfert et permissions de la boîte upn.

    sources : sources de boîte à lire (rattrapage) ; None = les trois.
    """
    params = {"task": "mailbox", "upn": upn, "analyst": analyst, "token": token}
    if sources is not None:
        params["sources"] = list(sources)
    return params


def trace_params(upn: str, analyst: str | None, token: str | None, start_utc: str, end_utc: str,
                 message_ids: list[str] | None = None, recipient: str | None = None, result_size: int = 5000,
                 after: dict | None = None) -> dict:
    """Tâche « message_trace » : une commande Get-MessageTraceV2, par identifiants (-MessageId) ou par destinataire.
    after : « next » de la réponse précédente, dont celle-ci est la suite."""
    return {"task": "message_trace", "upn": upn, "analyst": analyst, "token": token, "start_utc": start_utc,
            "end_utc": end_utc, "message_ids": message_ids, "recipient": recipient, "result_size": result_size, "after": after}


class PowerShellSession:
    """Un seul powershell.exe pour toute une collecte.

    Appelée avec les paramètres d'une tâche, elle l'envoie au processus (lancé
    au premier appel) et produit ses messages jusqu'à {"type": "done"} ou
    {"type": "error"}. Le jeton et le compte de la première tâche servent à la
    connexion ; une connexion refusée n'est jamais retentée.
    """

    TERMINAL = ("done", "error")

    def __init__(self, script: Path = SCRIPT, module: str | None = None):
        self.script = script
        # Nom ou chemin du module Exchange : None = ExchangeOnlineManagement. Les
        # tests passent un module factice, pour ne jamais charger le vrai.
        self.module = module
        self.proc: subprocess.Popen | None = None
        self._stderr = None
        self._pending = False  # une tâche dont la fin n'a pas encore été lue
        self._killed = False

    def __call__(self, params: dict) -> Iterator[dict]:
        if self.proc is None:
            # stderr dans un fichier : un tube plein bloquerait le processus.
            self._stderr = tempfile.TemporaryFile()
            self.proc = subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(self.script)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self._stderr,
                # Son propre groupe : le Ctrl+C de la console arrête l'outil, qui l'arrête ensuite.
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
            )
            if self._killed:
                self.proc.kill()
        assert self.proc.stdin and self.proc.stdout
        if self._pending:  # tâche précédente abandonnée en cours de lecture : on lit sa fin
            for _ in self._messages():
                pass
        if self.module:
            params = {**params, "module": self.module}
        try:
            self.proc.stdin.write(json.dumps(params).encode("utf-8") + b"\n")
            self.proc.stdin.flush()
        except OSError:
            yield self._exit_error()
            return
        self._pending = True
        yield from self._messages()

    def _messages(self) -> Iterator[dict]:
        for raw_line in iter(self.proc.stdout.readline, b""):
            line = raw_line.decode("utf-8-sig", errors="replace").strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                yield {"type": "info", "message": line}
                continue
            msg["_raw"] = line.encode("utf-8")
            if msg.get("type") in self.TERMINAL:
                self._pending = False
                yield msg
                return
            yield msg
        self._pending = False
        yield self._exit_error()

    def _exit_error(self) -> dict:
        code = self.proc.wait()
        self._stderr.seek(0)
        err = self._stderr.read().decode("utf-8", errors="replace")
        return {"type": "error", "message": f"powershell.exe a quitté avec le code {code} : {err[:500]}"}

    def kill(self) -> None:
        """Arrêt demandé : termine le processus que l'outil a lancé, lui seul, sans attendre la commande en cours."""
        self._killed = True
        if (proc := self.proc) is not None:
            proc.kill()

    def close(self) -> None:
        if self.proc is None:
            return
        try:
            self.proc.stdin.close()  # fin des tâches : le script se déconnecte et sort
            self.proc.wait(timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            self.proc.kill()
        finally:
            self._stderr.close()
            self.proc = None


def search_ual(
    params: dict,
    on_message: Callable[[str], None],
    runner: Callable[[dict], Iterator[dict]],
) -> Iterator[tuple[str, bytes]]:
    """Produit (fenêtre, page JSON brute) pour chaque page de résultats.

    Lève ExoError si le script signale une erreur ou une fenêtre trop pleine
    (résultats incomplets).
    """
    overflow = []
    for msg in runner(params):
        kind = msg.get("type")
        if kind in ("info", "auth_prompt"):
            on_message(msg.get("message", ""))
        elif kind == "page":
            # Page brute = la ligne JSON exacte émise par PowerShell.
            body = msg.get("_raw") or json.dumps(msg, ensure_ascii=False).encode("utf-8")
            yield msg.get("window", ""), body
        elif kind == "window_overflow":
            overflow.append(f"{msg.get('window')} ({msg.get('result_count')} résultats)")
        elif kind == "error":
            raise ExoError(msg.get("message", "erreur inconnue"), msg.get("code"))
    if overflow:
        raise ExoError("fenêtres au-delà de la limite de 50 000 résultats, non collectées : " + "; ".join(overflow))
