"""Lectures en parallèle d'un même lancement.

Seules les requêtes partent dans d'autres threads. Le thread de la tâche reçoit les pages et les écrit, dans l'ordre où les lectures ont été
demandées : le dossier est celui qu'aurait fait une lecture après l'autre.
"""

from __future__ import annotations

import queue
import threading
from collections.abc import Callable, Iterable
from contextvars import copy_context

from .stopping import StopSignal, TaskStopped

MOST = 3  # lectures de connexions à la fois
TOO_MANY_SAID = "Microsoft limite les requêtes : la suite des connexions est lue une par une."
TOO_SLOW_SAID = "Microsoft répond trop lentement : la suite des connexions est lue une par une."


class Abandoned(Exception):
    """Une autre lecture a échoué : celle-ci n'envoie plus rien, son résultat ne servirait pas."""


class Brake:
    """Frein commun aux lectures de connexions d'un lancement. Un refus de Microsoft ou un délai dépassé les fait passer une par une,
    jusqu'à la dernière ; pendant l'attente que demande un refus, aucune n'envoie rien."""

    def __init__(self, stop: StopSignal, say: Callable[[str], None]):
        self._stop, self._say = stop, say
        self._moved = threading.Condition()
        self._sent = 0  # demandes parties, sans réponse encore
        self._refused: set[Turn] = set()  # lectures refusées, dont l'attente n'est pas finie
        self._alone: Turn | None = None  # une par une : celle qui a la main, jusqu'à sa fin
        self.one_by_one = False
        self.abandoned = False
        stop.on_request(self._wake)

    def _wake(self) -> None:
        with self._moved:
            self._moved.notify_all()

    def abandon(self) -> None:
        self.abandoned = True
        self._wake()

    def _allows(self, turn: Turn) -> bool:
        return not self._refused and (not self.one_by_one or self._alone in (None, turn) and not self._sent)


class Turn:
    """Une lecture, telle que GraphClient l'annonce au frein : enter avant chaque demande, answered à sa réponse, close à la fin."""

    def __init__(self, brake: Brake):
        self._brake = brake

    def enter(self) -> None:
        """Attend que cette lecture puisse envoyer une demande."""
        b = self._brake
        with b._moved:
            while True:
                b._stop.check()
                if b.abandoned:
                    raise Abandoned()
                if b._allows(self):
                    break
                b._moved.wait()
            if b.one_by_one:
                b._alone = self
            b._sent += 1

    def leave(self) -> None:
        """La demande n'est finalement pas partie."""
        self.answered()

    def still(self) -> bool:
        """Vrai si rien n'a freiné entre enter et le départ."""
        b = self._brake
        with b._moved:
            return not b.abandoned and not b._refused and (not b.one_by_one or b._alone is self)

    def answered(self, refused: bool = False, slow: bool = False) -> None:
        b, said = self._brake, None
        with b._moved:
            b._sent -= 1
            if refused:
                b._refused.add(self)
            if (refused or slow) and not b.one_by_one:
                b.one_by_one, said = True, TOO_MANY_SAID if refused else TOO_SLOW_SAID
            b._moved.notify_all()
        if said:
            b._say(said)

    def resume(self) -> None:
        """L'attente demandée par un refus est finie."""
        with self._brake._moved:
            self._brake._refused.discard(self)
            self._brake._moved.notify_all()

    def close(self) -> None:
        b = self._brake
        with b._moved:
            b._refused.discard(self)
            if b._alone is self:
                b._alone = None
            b._moved.notify_all()


class Aside(threading.Thread):
    """Travail mené à côté de la tâche, avec les mêmes règles de lecture des fichiers ; wait lève ce qui l'a arrêté."""

    def __init__(self, work: Callable[[], None]):
        super().__init__(daemon=True)
        self._context, self._work, self._error = copy_context(), work, None
        self.start()

    def run(self) -> None:
        try:
            self._context.run(self._work)
        except BaseException as exc:
            self._error = exc

    def wait(self) -> None:
        self.join()
        if error := self._error:
            self._error = None
            raise error


def read_together(reads: list[Callable[[Turn], Iterable]], brake: Brake, keep: Callable[[object], None]) -> dict[int, Exception]:
    """Fait ces lectures, MOST à la fois, et donne chaque page à keep, dans l'ordre des lectures. Au premier échec, aucune autre ne part.
    Rend {rang: échec}, vide si toutes ont réussi ; un arrêt est levé."""
    answers: queue.Queue = queue.Queue()
    pages: list[list] = [[] for _ in reads]
    running: dict[int, Aside] = {}
    ended: set[int] = set()
    errors: dict[int, BaseException] = {}
    started = shown = 0
    brake.abandoned = False

    def work(i: int) -> None:
        turn, error = Turn(brake), None
        try:
            for page in reads[i](turn):
                answers.put((i, page, False, None))
        except BaseException as exc:
            error = exc
        finally:
            turn.close()
            answers.put((i, None, True, error))

    def show(whole: bool) -> None:
        """whole : après un échec, ce qui a été reçu reste dans raw/ comme aujourd'hui."""
        nonlocal shown
        while shown < len(reads):
            while pages[shown]:
                keep(pages[shown].pop(0))
            if shown not in ended and not whole:
                return
            shown += 1

    try:
        while True:
            while started < len(reads) and not errors and len(running) < (1 if brake.one_by_one else MOST):
                running[started], started = Aside(lambda i=started: work(i)), started + 1
            if not running:
                break
            i, page, over, error = answers.get()
            if not over:
                pages[i].append(page)
            else:
                ended.add(i)
                running.pop(i).join()
                if error is not None:
                    errors[i] = error
                    brake.abandon()
            if not errors:
                show(whole=False)
        if errors:
            show(whole=True)
    finally:
        brake.abandon()
        for thread in running.values():
            thread.join()
    for error in sorted((e for e in errors.values() if not isinstance(e, Exception)), key=lambda e: isinstance(e, TaskStopped)):
        raise error
    return {i: e for i, e in errors.items() if not isinstance(e, Abandoned)}
