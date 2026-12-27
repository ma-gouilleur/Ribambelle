"""À qui est une adresse qu'Entra ne trouve pas.

Ce que Microsoft répond ici concerne parfois d'autres personnes que le compte enquêté : un collègue a pu recevoir l'adresse. Tout reste en
mémoire jusqu'au choix de l'analyste ; ni le dossier, ni ses journaux, ni le détail des appels n'en gardent rien.
"""

from __future__ import annotations

import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field

import httpx

from .details import Dated, date_places, dated, when
from .graph import GraphClient, GraphError
from .normalize import guid_of
from .timeutil import iso_or_none

SELECT = "id,displayName,userPrincipalName,mail,proxyAddresses"
ACTIVE, DELETED, SIGNINS = "comptes actifs", "comptes supprimés", "connexions gardées par Entra"
AS_TYPED = "Collecter avec l'adresse tapée, sans compte connu"
NOBODY = "Compte supprimé depuis plus de 30 jours, ou adresse mal tapée."
WAITING = "L'adresse du dossier n'est l'adresse principale d'aucun compte : l'outil attend que le compte soit choisi dans 1 Collecte."


@dataclass
class Candidate:
    """Un compte relié à l'adresse. links : ce qui l'y relie, une phrase chacun."""
    id: str
    name: str | None = None
    address: str | None = None
    links: list[Dated | str] = field(default_factory=list)


class ChoiceNeeded(BaseException):
    """La collecte s'arrête pour que l'analyste choisisse. Comme TaskStopped, dérive de BaseException : ce n'est l'échec d'aucune source."""

    def __init__(self, address: str, found: list[Candidate], refused: list[str]):
        super().__init__(WAITING)
        self.address, self.found, self.refused = address, found, refused

    @property
    def said(self) -> str:
        return WAITING

    def shown(self) -> dict:
        """Ce que la page et la ligne de commande montrent, sans l'identifiant : un compte se choisit par son rang."""
        return {"address": self.address, "refused": self.refused, "as_typed": AS_TYPED, "nobody": None if self.found else NOBODY,
                "found": [{"name": c.name, "address": c.address, "links": [{"text": str(p), "dates": date_places(p)} for p in c.links]} for c in self.found]}


def chosen(case, account_id: str | None, at: str) -> None:
    """Écrit le compte choisi ; None : l'adresse tapée, sans compte connu."""
    case.write_identity({"account_id": account_id, "as_typed": account_id is None, "chosen_utc": at})


def _odata(text: str) -> str:
    """Valeur d'un filtre : l'apostrophe se double. Le reste, « # » compris, est codé avec l'adresse de la requête."""
    return text.replace("'", "''")


def search(graph: GraphClient, address: str) -> ChoiceNeeded:
    """une qui est refusée n'arrête pas les autres."""
    found: dict[str, Candidate] = {}
    refused: list[str] = []

    def attempt(what: str, ask: Callable[[], None]) -> None:
        try:
            ask()
        except GraphError as err:  # sans son message, qui peut nommer quelqu'un
            refused.append(f"{what} : Microsoft a refusé ({' '.join(str(v) for v in (err.status, err.code) if v)}).")
        except httpx.HTTPError as exc:  # réseau
            refused.append(f"{what} : pas lus ({type(exc).__name__}).")

    def add(user: dict, link: Dated | str | None = None) -> Candidate:
        own, upn = str(user["id"]).lower(), str(user.get("userPrincipalName") or "").lower()
        c = found.setdefault(own, Candidate(own))
        c.name, c.address = user.get("displayName") or c.name, upn.removeprefix(own.replace("-", "")) or c.address
        for text in (link, dated("compte supprimé le ", when(iso_or_none(user["deletedDateTime"]))) if user.get("deletedDateTime") else None):
            if text and str(text) not in map(str, c.links):
                c.links.append(text)
        return c

    def active() -> None:
        users = [u for flt in (f"proxyAddresses/any(p:p eq 'smtp:{_odata(address)}')", f"mail eq '{_odata(address)}'")
                 for page in graph.iter_pages("/v1.0/users", params={"$filter": flt, "$select": SELECT}) for u in page.data.get("value") or []]
        for u in users:
            main = {str(p)[5:].lower() for p in u.get("proxyAddresses") or [] if str(p).startswith("SMTP:")} or {str(u.get("mail") or "").lower()}
            add(u, "c'est son adresse principale de messagerie" if address in main else "cette adresse est un de ses alias")

    def deleted() -> None:
        params = {"$filter": f"endsWith(userPrincipalName,'{_odata(address)}')", "$count": "true", "$select": f"{SELECT},deletedDateTime"}
        for page in graph.iter_pages("/v1.0/directory/deletedItems/microsoft.graph.user", params=params):
            for u in page.data.get("value") or []:
                # « joann@ » finit aussi par « ann@ » : seul l'identifiant peut précéder l'adresse.
                if str(u.get("userPrincipalName") or "").lower() in (address, str(u["id"]).replace("-", "").lower() + address):
                    add(u)

    def signed() -> None:
        seen = set()
        for kind in ("interactiveUser", "nonInteractiveUser"):
            flt = f"userPrincipalName eq '{_odata(address)}' and signInEventTypes/any(t: t eq '{kind}')"
            for page in graph.iter_pages("/beta/auditLogs/signIns", params={"$filter": flt, "$top": 1000}):
                seen |= {guid_of(s.get("userId")) for s in page.data.get("value") or []}
        for ident in sorted(seen - {None}):
            user = {"id": ident}
            for url in (f"/v1.0/users/{ident}?$select={SELECT}", f"/v1.0/directory/deletedItems/{ident}?$select={SELECT},deletedDateTime"):
                try:
                    user = graph.get(url).data
                    break
                except GraphError as err:
                    if err.status != 404:
                        raise
            add(user, "s'est connecté avec cette adresse")

    with graph.calls.discreet():
        for what, ask in ((ACTIVE, active), (DELETED, deleted), (SIGNINS, signed)):
            attempt(what[0].upper() + what[1:], ask)
        for c in list(found.values()):
            attempt(f"Renommages de {c.address or 'ce compte'}", lambda c=c: _renamed(graph, c))
    return ChoiceNeeded(address, sorted(found.values(), key=lambda c: (c.address or "", c.id)), refused)


def _renamed(graph: GraphClient, c: Candidate) -> None:
    from .identity import renaming  # identity lit db, qui importe collect

    flt = f"activityDisplayName eq 'Update user' and targetResources/any(t: t/id eq '{c.id}')"
    times = [found["ts_utc"] for page in graph.iter_pages("/v1.0/auditLogs/directoryAudits", params={"$filter": flt})
             for record in page.data.get("value") or [] if (found := renaming(record))]
    if times:
        c.links.append(dated("compte renommé le ", when(max(times))))


def user_path(ident_or_address: str) -> str:
    return "/v1.0/users/" + urllib.parse.quote(ident_or_address, safe="@")

