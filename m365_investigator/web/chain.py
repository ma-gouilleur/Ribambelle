"""Plusieurs demandes en un seul envoi : une confirmation, puis les demandes l'une après l'autre.

La suite est en mémoire du serveur, une par dossier : outil fermé en route, ce qui n'est pas parti n'est pas relancé, et reste à demander. Un échec
n'arrête pas les suivantes. Ce qui dépend d'un résultat attendu est calculé à son tour ; si le calcul demande plus que ce qui a été confirmé, la demande
ne part pas et dit pourquoi.
"""

from __future__ import annotations

import itertools
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

WAITING, RUNNING, DONE, FAILED, STOPPED, NOT_SENT, CHOICE = "waiting", "running", "done", "error", "stopped", "not_sent", "choice"
POLL = 0.2
_NUMBERS = itertools.count(1)
STOPPED_BEFORE = "Pas partie : arrêtée à votre demande."
CHOICE_FIRST = "Pas partie : le compte est à choisir d'abord."
CHANGED = "Pas partie : {}. Rien de plus que ce que vous avez confirmé n'est envoyé ; demandez-la de nouveau pour voir ce qui partirait."


@dataclass
class Step:
    """Une demande. ask(confirmé, ce qui a été montré) : la route de la tâche, qui rend sa confirmation, « rien à demander », ou la lance ; key : son travail ;
    more(maintenant, confirmé) : ce qu'elle demanderait de plus, en mots, ou None."""
    task: str
    lines: list[str]
    label: str
    ask: Callable[[bool, dict | None], dict]
    key: str
    more: Callable[[dict, dict], str | None]
    shown: dict | None = None  # ce que la confirmation a montré
    state: str = WAITING
    why: str | None = None
    whys: list[dict] = field(default_factory=list)  # ce que Microsoft a répondu à ce qui a échoué, {"text", "dates"}
    failed: list[str] = field(default_factory=list)  # lignes à renvoyer, quand une partie seulement a échoué
    job: object = None

    def said(self) -> dict:
        return {"task": self.task, "lines": self.lines, "label": self.label, "state": self.state, "why": self.why, "whys": self.whys, "failed": self.failed}


@dataclass
class Chain:
    steps: list[Step]
    refusal: Callable[[Exception], str]  # phrase d'un refus
    job_of: Callable[[str], object]
    refused: Callable[[Step], tuple[list[dict], list[str]]] = lambda step: ([], [])  # ce qui a échoué dans une demande finie : ses phrases, ses lignes
    at: int = 0
    stopping: bool = False
    running: bool = True
    guard: threading.Lock = field(default_factory=threading.Lock)
    number: int = field(default_factory=lambda: next(_NUMBERS))  # distingue deux envois d'un même dossier

    def start(self) -> None:
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        try:
            for n, step in enumerate(self.steps):
                self.at = n
                if self.stopping:
                    step.state, step.why = NOT_SENT, STOPPED_BEFORE
                elif any(s.state == CHOICE for s in self.steps):
                    step.state, step.why = NOT_SENT, CHOICE_FIRST
                else:
                    self._do(step)
        finally:
            self.running = False

    def _do(self, step: Step) -> None:
        try:
            now = step.ask(False, None)  # recalculé : une demande précédente a pu changer ce qu'elle demanderait
            if now.get("nothing"):
                step.state, step.why = DONE, now.get("text")
                return
            if extra := step.more(now, step.shown or {}):
                step.state, step.why = NOT_SENT, CHANGED.format(extra)
                return
            if self.stopping:  # arrêt arrivé pendant le calcul
                step.state, step.why = NOT_SENT, STOPPED_BEFORE
                return
            step.state = RUNNING
            answer = step.ask(True, now)
        except Exception as exc:  # refus de la route : dossier pris, fichier illisible, dates impossibles
            step.state, step.why = FAILED, self.refusal(exc)
            return
        if answer.get("nothing"):
            step.state, step.why = DONE, answer.get("text")
            return
        if answer.get("confirm_required"):
            step.state, step.why = NOT_SENT, CHANGED.format("ce qui partirait a changé depuis votre confirmation")
            return
        self._wait(step, self.job_of(step.key))

    def _wait(self, step: Step, job) -> None:
        step.job, told = job, False
        while job is not None and job.state == "running":
            if self.stopping and not told:  # arrivé pendant que la tâche partait : elle ne l'a pas reçu
                told = True
                job.stop.request()
                continue
            time.sleep(POLL)
        ended = getattr(job, "state", "done")
        whys, failed = self.refused(step) if ended == "done" else ([], [])
        with self.guard:
            if whys:  # la tâche est allée au bout, et Microsoft a refusé une partie de ce qu'elle demandait
                step.state, step.whys, step.failed = FAILED, whys, failed
                return
            step.state = {"done": DONE, "stopped": STOPPED, "choice": CHOICE}.get(ended, FAILED)
            if step.state == FAILED and job is not None:
                step.why = next((e.get("text") for e in reversed(job.events) if e.get("type") == "error"), None)

    def follow(self, job) -> None:
        """La première demande, déjà partie autrement : un compte choisi relance la collecte arrêtée pour le demander."""
        self.steps[0].state, self.steps[0].job = RUNNING, job

        def wait() -> None:
            try:
                self._wait(self.steps[0], job)
            finally:
                self.running = False
        threading.Thread(target=wait, daemon=True).start()

    def stop(self) -> None:
        self.stopping = True

    def view(self) -> dict:
        return {"number": self.number, "running": self.running, "at": self.at, "stopping": self.stopping, "steps": [s.said() for s in self.steps]}
