"""File des recherches Purview d'un lancement.

Toutes les recherches d'un lancement y passent, quelle que soit la lecture qui les attend. Elles tournent ensemble chez Microsoft ; seules leurs
créations se suivent. Une recherche prend une place de sa création jusqu'à ce qu'elle finisse, échoue, ou que la lecture qui l'attend s'arrête.
Refusée pour trop de requêtes, elle est redemandée quand une autre finit ; quand plus aucune n'est en cours, pendant 5 minutes au plus, qui
valent pour toutes celles qui attendent.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from .graph import TOO_MANY, AuditQueryUncertain, GraphError
from .stopping import StopSignal

REFUSED_FOR = 300.0  # secondes de refus, alors que rien n'est en cours, avant l'échec
RETRY_EVERY = 30.0  # attente entre deux essais quand Microsoft n'en demande pas une plus longue
ALONE_SAID = ("Microsoft refuse cette recherche alors qu'aucune autre de l'outil n'est en cours : nouveaux essais pendant "
              f"{REFUSED_FOR / 60:.0f} minutes au plus.")
REFUSED_REASON = f"Microsoft refuse cette recherche depuis {REFUSED_FOR / 60:.0f} minutes, alors qu'aucune autre de l'outil n'est en cours."


class CreationRefused(AuditQueryUncertain):
    """Microsoft a refusé cette recherche jusqu'au bout : elle échoue, sans repli par Exchange."""

    def __init__(self):
        Exception.__init__(self, REFUSED_REASON)
        self.cause = f"HTTP {TOO_MANY}"


@dataclass
class Waiter:
    """Une lecture qui attend une place pour ses recherches. spell : période de refus pendant laquelle elle attend ; busy : elle vient d'être
    refusée pendant que d'autres sont en cours."""
    spell: int | None = None
    busy: bool = False


@contextmanager
def alone(guard: threading.RLock, stop: StopSignal) -> Iterator[None]:
    """Attend son tour ; « Arrêter » interrompt l'attente."""
    while not guard.acquire(timeout=0.2):
        stop.check()
    try:
        stop.check()
        yield
    finally:
        guard.release()


class SearchQueue:
    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock, self._ahead = clock, 0.0  # fin de la dernière attente : celle d'un test est simulée
        self._creating, self._guard = threading.RLock(), threading.Lock()
        self._running: set[str] = set()
        self._ended = 0  # places rendues
        self._full: int | None = None  # places rendues quand Microsoft a refusé une recherche de plus
        self._refused_since: float | None = None  # refus alors que rien n'est en cours
        self._again = 0.0  # pas de nouvel essai avant
        self._spells = 0  # périodes de refus allées jusqu'à l'échec

    def _now(self) -> float:
        return max(self._clock(), self._ahead)

    def over(self, query_id: str) -> None:
        """Cette recherche ne prend plus de place."""
        with self._guard:
            if query_id in self._running:
                self._running.discard(query_id)
                self._ended += 1

    def _may_create(self, waiter: Waiter) -> bool:
        with self._guard:
            if self._refused_since is not None and self._now() - self._refused_since >= REFUSED_FOR:
                self._spells, self._full, self._refused_since = self._spells + 1, None, None
            if waiter.spell is not None and waiter.spell < self._spells:
                raise CreationRefused()
            if self._refused_since is not None:
                free = self._now() >= self._again
            else:
                free = self._full is None or self._ended > self._full or not self._running
            if not free:
                waiter.spell = self._spells
            return free

    def create(self, waiter: Waiter, make: Callable[[], dict], stop: StopSignal, say: Callable[[str], None]) -> dict | None:
        """La recherche que make crée, ou relit ; None si elle doit attendre. CreationRefused après 5 minutes de refus."""
        waiter.busy = False
        with alone(self._creating, stop):
            while self._may_create(waiter):
                ended = self._ended
                try:
                    query = make()
                except GraphError as err:
                    if err.status != TOO_MANY:
                        raise
                    if self._refused(waiter, ended, err.retry_after):
                        say(ALONE_SAID)
                    continue
                with self._guard:
                    self._running.add(query["id"])
                    self._full = self._refused_since = waiter.spell = None
                return query
        return None

    def _refused(self, waiter: Waiter, ended: int, delay: float | None) -> bool:
        """Vrai si c'est le premier refus depuis que plus rien n'est en cours."""
        with self._guard:
            waiter.spell = self._spells
            if self._ended > ended:  # une place s'est libérée pendant la demande
                return False
            if self._running:
                self._full, waiter.busy = ended, True
                return False
            now, first = self._now(), self._refused_since is None
            if first:
                self._refused_since = now
            self._again = now + max(delay or 0.0, RETRY_EVERY)
            return first

    def pause(self, most: float, stop: StopSignal, sleep: Callable[[float], None]) -> float:
        """Attend un nouvel essai, ou au plus most secondes ; rend ce qui a été attendu."""
        with self._guard:
            now = self._now()
            until = now + most
            if self._refused_since is not None:
                until = min(until, max(now, min(self._again, self._refused_since + REFUSED_FOR)))
        stop.wait(until - now, sleep)
        with self._guard:
            self._ahead = max(self._ahead, until)
        return until - now
