"""Client Microsoft Graph minimal, en lecture seule.

Trois mécanismes à connaître :
- Pagination : Graph renvoie au plus une page (1 000 sign-ins par exemple) et,
  s'il en reste, une URL complète dans « @odata.nextLink ». On la suit telle
  quelle, sans la reconstruire : elle porte un jeton de reprise ($skiptoken).
- Throttling : 429 (trop de requêtes) et 503 (service indisponible) arrivent avec
  un en-tête Retry-After, en secondes. On annonce l'attente, puis on rejoue la même
  requête. Sans en-tête, on recule de façon exponentielle.
- Jeton : le fournisseur de jeton est appelé à chaque requête. MSAL renvoie le
  jeton en cache tant qu'il est valide et le rafraîchit en silence sinon, ce qui
  couvre une collecte UAL de plusieurs heures.
- Délais et coupures : un délai dépassé, une connexion coupée, un 502 ou un 504
  sont réessayés 3 fois, 30 s d'attente, chaque essai annoncé. Jamais pour le
  POST de création d'une recherche d'audit : la première a pu être créée, et un
  second POST en laisserait deux dans le tenant du client.
- Journaux Entra : Microsoft y permet 5 demandes en 10 secondes, par application
  et par tenant. Le client n'en envoie jamais plus, toutes lectures comprises ;
  ses autres demandes n'attendent pas.

Plusieurs threads peuvent s'en servir à la fois. turn :"""

from __future__ import annotations

import email.utils
import json
import math
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass

import httpx

from .calls import CallLog
from .case import CaseError
from .parallel import Turn
from .stopping import StopSignal
from .timeutil import utcnow

GRAPH_ROOT = "https://graph.microsoft.com"
TOO_MANY = 429
RETRY_STATUSES = (TOO_MANY, 503)
# Réponses ambiguës : la requête a pu aboutir côté Graph sans que la réponse arrive.
TIMED_OUT = 504
TRANSIENT_STATUSES = (502, TIMED_OUT)
TRANSIENT_ERRORS = (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError)
TRANSIENT_RETRIES = 3
TRANSIENT_WAIT = 30.0
# « 5 requests per 10 seconds » (https://learn.microsoft.com/en-us/graph/throttling-limits) ; la recherche Purview, /security/auditLog, n'en est pas.
JOURNALS = "/auditLogs/"
JOURNALS_AT_ONCE, JOURNALS_SPAN = 5, 10.0
JOURNALS_MARGIN = 0.1  # une attente peut finir un peu tôt


class GraphError(Exception):
    def __init__(self, status: int, code: str | None, message: str, url: str):
        super().__init__(f"HTTP {status} {code or ''} {message}".strip())
        self.status = status
        self.code = code
        self.message = message
        self.url = url
        self.waited = 0.0  # secondes attendues entre les essais avant de rendre cette erreur
        self.retry_after: float | None = None  # attente demandée par Microsoft


class SearchFailed(Exception):
    """Recherche d'audit créée, mais sans résultat : sa phrase la nomme."""


class AuditQueryUncertain(Exception):
    """Création d'une recherche d'audit sans réponse sûre : jamais renvoyée, la source passe en échec."""

    def __init__(self, cause: str):
        super().__init__(f"création de la recherche d'audit sans réponse ({cause}) : une recherche Purview a pu "
                         "être créée quand même dans le tenant du client. Elle n'a pas été redemandée.")
        self.cause = cause


@dataclass
class Page:
    url: str
    body: bytes
    data: dict
    date: str | None = None  # en-tête HTTP Date de la réponse


class GraphClient:
    """Seuls GET et la création de requêtes d'audit (POST) sont exposés."""

    # Le seul POST autorisé : créer une requête d'audit UAL (§ Contraintes).
    ALLOWED_POST_PREFIXES = ("/v1.0/security/auditLog/queries", "/beta/security/auditLog/queries")

    def __init__(
        self,
        token_provider: Callable[[], str],
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        max_retries: int = 6,
        timeout: float = 120.0,
        on_message: Callable[[str], None] | None = None,
        stop: StopSignal | None = None,
        calls: CallLog | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._token = token_provider
        self._stop = stop or StopSignal()  # arrêt demandé : aucune requête nouvelle, aucune attente
        self._sleep = sleep
        self._max_retries = max_retries
        self._on_message = on_message or (lambda text: None)
        self.calls = calls or CallLog()  # détail des appels : une ligne par essai
        self._http = httpx.Client(base_url=GRAPH_ROOT, transport=transport, timeout=timeout)
        self._clock = clock
        self._journals = threading.Lock()
        self._journals_sent: list[float] = []  # départ des dernières demandes de journaux Entra
        self._journals_free = 0.0  # fin de la dernière attente : celle d'un test est simulée

    def close(self) -> None:
        self._http.close()

    def _access_token(self) -> str:
        """Jeton de la requête qui part ; la fenêtre de connexion peut être restée ouverte pendant l'arrêt."""
        self._stop.check()
        try:
            return self._token()
        finally:
            self._stop.check()

    def sign_in(self) -> None:
        """Obtient le jeton avant toute requête : une fenêtre s'ouvre ici s'il en faut une."""
        self._access_token()

    def _journal_may_leave(self, turn: Turn | None) -> bool:
        """Attend que cette demande de journaux Entra tienne dans la limite de Microsoft, et la compte. Faux si les lectures de connexions ont
        été freinées pendant l'attente : elle ne part pas."""
        with self._journals:
            self._stop.check()
            now = max(self._clock(), self._journals_free)
            if len(self._journals_sent) >= JOURNALS_AT_ONCE and (free := self._journals_sent[-JOURNALS_AT_ONCE] + JOURNALS_SPAN + JOURNALS_MARGIN) > now:
                self._stop.wait(free - now, self._sleep)
                self._journals_free = now = free
            if turn and not turn.still():
                return False
            self._journals_sent = [*self._journals_sent[1 - JOURNALS_AT_ONCE:], now]
            return True

    def _leaving(self, url: str, turn: Turn | None) -> str:
        """Jeton d'une demande, une fois qu'elle peut partir."""
        while True:
            if turn:
                turn.enter()
            try:
                token = self._access_token()
                if JOURNALS not in httpx.URL(url).path or self._journal_may_leave(turn):
                    return token
            except BaseException:
                if turn:
                    turn.leave()
                raise
            turn.leave()

    def _send(self, method: str, url: str, json_body: dict | None, first: str, page: int, turn: Turn | None = None) -> tuple[httpx.Response, dict | None]:
        """Un essai, et sa ligne dans le détail des appels. first : première adresse d'un résultat, dont url est la page n° page.
        Le contenu d'une réponse n'est lu qu'une fois ; illisible, il est None et _json le dira."""
        headers = {"Authorization": f"Bearer {self._leaving(url, turn)}", "Accept": "application/json",
                   **({"ConsistencyLevel": "eventual"} if "$count" in httpx.URL(url).params else {})}
        started, clock, order = utcnow(), time.monotonic(), self.calls.depart()

        def told(**answer) -> None:
            self.calls.graph(method, first, json_body, page, started, time.monotonic() - clock, order=order, **answer)
        refused = slow = False
        try:
            resp = self._http.request(method, url, headers=headers, json=json_body)
            refused, slow = resp.status_code == TOO_MANY, resp.status_code == TIMED_OUT
        except Exception as exc:
            slow = isinstance(exc, httpx.TimeoutException)
            told(error=type(exc).__name__)
            raise
        finally:
            if turn:
                turn.answered(refused, slow)
        if resp.status_code >= 400:
            err = _to_error(resp)
            told(status=resp.status_code, error=" : ".join(t for t in (err.code, err.message) if t) or None)
            return resp, None
        try:
            data = _json(resp)
        except ValueError:
            data = None
        told(status=resp.status_code, data=data)
        return resp, data

    def _request(self, method: str, url: str, json_body: dict | None = None, first: str | None = None,
                 page: int = 1, insist: bool = True, turn: Turn | None = None) -> tuple[httpx.Response, dict | None]:
        """insist : faux, un 429 est rendu au premier refus, sans attendre."""
        attempt = 0
        transient = 0
        waited = 0.0
        while True:
            try:
                resp, data = self._send(method, url, json_body, first or url, page, turn)
            except TRANSIENT_ERRORS as exc:
                cause = type(exc).__name__
                if method == "POST":
                    raise AuditQueryUncertain(cause) from exc
                if transient >= TRANSIENT_RETRIES:
                    raise
                transient += 1
                self._wait_transient(cause, transient)
                continue
            if resp.status_code in TRANSIENT_STATUSES:
                if method == "POST":
                    raise AuditQueryUncertain(f"HTTP {resp.status_code}")
                if transient < TRANSIENT_RETRIES:
                    transient += 1
                    self._wait_transient(f"HTTP {resp.status_code}", transient)
                    continue
            if resp.status_code in RETRY_STATUSES and attempt < self._max_retries and (insist or resp.status_code != TOO_MANY):
                delay = _retry_delay(resp, attempt)
                attempt += 1
                cause = "trop de requêtes (429)" if resp.status_code == 429 else f"service indisponible ({resp.status_code})"
                self._on_message(f"Graph : {cause}, nouvel essai {attempt}/{self._max_retries} dans {math.ceil(delay)} s")
                self._stop.wait(delay, self._sleep)
                waited += delay
                if turn:
                    turn.resume()
                continue
            if resp.status_code >= 400:
                error = _to_error(resp)
                error.waited = waited
                raise error
            return resp, data

    def _wait_transient(self, cause: str, n: int) -> None:
        self._on_message(f"Graph : {cause}, nouvel essai {n}/{TRANSIENT_RETRIES} dans {TRANSIENT_WAIT:.0f} s")
        self._stop.wait(TRANSIENT_WAIT, self._sleep)

    def get(self, url: str, first: str | None = None, page: int = 1, turn: Turn | None = None) -> Page:
        resp, data = self._request("GET", url, first=first, page=page, turn=turn)
        return Page(url=str(resp.request.url), body=resp.content, data=_json(resp) if data is None else data)

    def post_audit_query(self, url: str, body: dict) -> Page:
        """Un refus pour trop de requêtes est rendu aussitôt : la file du lancement décide de la suite (search_queue)."""
        path = httpx.URL(url).path if url.startswith("http") else url.split("?")[0]
        if not path.startswith(self.ALLOWED_POST_PREFIXES):
            raise ValueError(f"POST refusé (lecture seule) : {url}")
        resp, data = self._request("POST", url, json_body=body, insist=False)
        return Page(url=str(resp.request.url), body=resp.content, data=_json(resp) if data is None else data, date=resp.headers.get("Date"))

    def iter_pages(self, url: str, params: dict | None = None, turn: Turn | None = None) -> Iterator[Page]:
        """Parcourt toutes les pages en suivant @odata.nextLink."""
        first = str(httpx.URL(url, params=params)) if params else url
        next_url: str | None = first
        n = 1
        while next_url:
            page = self.get(next_url, first, n, turn)
            yield page
            next_url, n = page.data.get("@odata.nextLink"), n + 1


def _json(resp: httpx.Response) -> dict:
    if not resp.content:
        return {}
    return json.loads(resp.content.decode("utf-8"))


def _retry_after(resp: httpx.Response) -> float | None:
    value = resp.headers.get("Retry-After")
    if value:
        try:
            return max(0.0, float(value))
        except ValueError:
            try:
                return max(0.0, email.utils.parsedate_to_datetime(value).timestamp() - time.time())
            except (TypeError, ValueError):  # ni un nombre, ni une date
                return None
    return None


def _retry_delay(resp: httpx.Response, attempt: int) -> float:
    asked = _retry_after(resp)
    return min(60.0, 2.0 ** attempt) if asked is None else asked


def _to_error(resp: httpx.Response) -> GraphError:
    code = None
    message = resp.text[:500]
    try:
        err = resp.json().get("error", {})
        code = err.get("code")
        message = err.get("message") or message
    except (ValueError, AttributeError):
        pass
    out = GraphError(resp.status_code, code, message, str(resp.request.url))
    out.retry_after = _retry_after(resp)
    return out


def classify_error(err: Exception, source_spec: dict) -> tuple[str, str]:
    """Traduit une erreur en (status, reason) du rapport d'extraction.

    Un 403 donne unavailable_license si le code ou le message Graph désigne une
    licence manquante (liste lue dans sources.yaml), sinon denied_role avec le
    rôle attendu. Toute autre erreur donne error.
    """
    if isinstance(err, (AuditQueryUncertain, SearchFailed)):
        return "error", str(err)
    if isinstance(err, GraphError):
        if is_license_error(err, source_spec):
            return "unavailable_license", f"Licence requise ({source_spec.get('license')}) : {err}"
        if err.status == 403:
            return "denied_role", f"Accès refusé (rôle attendu : {source_spec.get('role')}) : {err}"
        return "error", str(err)
    if isinstance(err, CaseError):  # fichier du dossier : la phrase de l'outil, qui le nomme
        return "error", str(err)
    return "error", f"{type(err).__name__}: {err}"


def is_license_error(err: GraphError, source_spec: dict) -> bool:
    codes = set(source_spec.get("license_error_codes") or [])
    if err.code and err.code in codes:
        return True
    if err.status == 403:
        text = (err.message or "").lower()
        return any(m in text for m in source_spec.get("license_error_messages") or [])
    return False
