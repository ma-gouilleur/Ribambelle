"""Arrêt demandé d'une tâche, par « Arrêter » ou Ctrl+C.

Un signal par tâche : lu avant chaque requête, il interrompt toute attente. TaskStopped dérive de BaseException, comme
KeyboardInterrupt : aucun « except Exception » ne doit la prendre pour l'échec d'une source, ni lancer un repli.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from contextlib import contextmanager


class TaskStopped(BaseException):
    def __init__(self):
        super().__init__("arrêtée à votre demande")

    @property
    def said(self) -> str:
        """Ce qu'en dit le journal, et la page en direct."""
        return str(self)


class StopSignal:
    def __init__(self):
        self._event = threading.Event()
        self._guard = threading.Lock()  # plusieurs lectures à la fois
        self._calls: list[Callable[[], None]] = []
        self.searches: list[str] = []  # noms des recherches Purview créées chez le client, au résultat pas encore lu : un arrêt les laisse
        self.login = False  # fenêtre de connexion Microsoft ouverte : l'arrêt attend sa fermeture

    def is_set(self) -> bool:
        return self._event.is_set()

    def request(self) -> None:
        self._event.set()
        for call in list(self._calls):
            call()

    def on_request(self, call: Callable[[], None]) -> None:
        """call est appelé dès que l'arrêt est demandé (fermer la session Exchange)."""
        self._calls.append(call)
        if self.is_set():
            call()

    def opened(self, name: str) -> None:
        with self._guard:
            if name not in self.searches:
                self.searches = [*self.searches, name]

    def closed(self, name: str) -> None:
        with self._guard:
            self.searches = [n for n in self.searches if n != name]

    def check(self) -> None:
        if self.is_set():
            raise TaskStopped()

    def wait(self, seconds: float, sleep: Callable[[float], None] | None = None) -> None:
        """Attente que l'arrêt interrompt aussitôt. sleep : attente simulée d'un test."""
        if sleep is None or sleep is time.sleep:
            self._event.wait(seconds)
        else:
            sleep(seconds)
        self.check()

    @contextmanager
    def during_login(self):
        self.login = True
        try:
            yield
        finally:
            self.login = False
