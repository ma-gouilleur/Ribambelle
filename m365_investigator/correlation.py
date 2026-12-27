"""Sessions d'un événement : celles que Microsoft donne, sinon celles des
connexions qui ont le même numéro de corrélation.

Ce numéro relie des gestes d'un même appareil, mais le client le choisit et il peut revenir des heures plus tard : il ne vaut qu'à LIMIT au plus, et
ce qu'il relie n'est jamais dit comme une session donnée par Microsoft.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from .normalize import correlation_id, entra_session_ids, guid_of, ual_session_ids
from .timeutil import parse_utc

if TYPE_CHECKING:
    from .identity import Identity

LIMIT = timedelta(minutes=10)
NONE: frozenset[str] = frozenset()


class Links:
    """Connexions du dossier, par numéro de corrélation. signins : lignes de la base ; who : le compte enquêté."""

    def __init__(self, signins: Iterable[dict] = (), who: Identity | None = None):
        self.who = who
        self._seen: dict[str, list[tuple[datetime, str]]] = {}
        for s in signins:
            if (number := s.get("correlation_id")) and s["session_id"] and s["ts_utc"]:  # base d'avant cette colonne : aucun numéro
                self._seen.setdefault(number, []).append((parse_utc(s["ts_utc"]), s["session_key"]))

    def __bool__(self) -> bool:
        return bool(self._seen)

    def near(self, number: str | None, at: datetime) -> dict[str, timedelta]:
        """{clé de session: plus court écart} des connexions qui ont ce numéro."""
        out: dict[str, timedelta] = {}
        for seen, key in self._seen.get(number or "", ()):
            if (gap := abs(seen - at)) <= LIMIT and gap < out.get(key, timedelta.max):
                out[key] = gap
        return out

    def of(self, ts_utc: str | None, entra: dict | None = None, audit: dict | None = None) -> tuple[frozenset[str], bool]:
        """(sessions d'un événement, sans la casse ; vrai si son numéro les a trouvées). entra, audit : ses enregistrements dans l'audit Entra et dans
        l'audit unifié, l'un ou les deux."""
        given = entra_session_ids(entra or {}) | ual_session_ids(audit or {})
        if given or not self._seen or not ts_utc:
            return given, False
        numbers = {correlation_id(r) for r, ours in ((entra, self._ours_entra), (audit, self._ours_unified)) if r and ours(r)}
        found = frozenset(key.lower() for n in numbers for key in self.near(n, parse_utc(ts_utc)))
        return found, bool(found)

    # Fait par le compte, ou par un service de Microsoft sans personne nommée.
    def _ours_entra(self, record: dict) -> bool:
        user = (record.get("initiatedBy") or {}).get("user") or {}
        return not any(user.get(k) for k in ("userPrincipalName", "displayName", "id")) or self.who is not None and self.who.initiated(record)

    def _ours_unified(self, audit: dict) -> bool:
        if not entra_workload(audit):
            return False
        user = str(audit.get("UserId") or "")
        return not ("@" in user or guid_of(user)) or self.who is not None and self.who.did(audit, user)


def entra_workload(audit: dict) -> bool:
    """Événement d'Entra dans l'audit unifié."""
    return str(audit.get("Workload") or "").lower() == "azureactivedirectory"


def related(signins: Collection[dict], ticked: Collection[str]) -> dict[str, dict[str, timedelta]]:
    """{session pas cochée: {session cochée: plus court écart}} des sessions dont une connexion a le même numéro."""
    out: dict[str, dict[str, timedelta]] = {}
    links = Links(s for s in signins if s["session_key"] in ticked)
    for s in signins if links else ():
        if s["session_id"] and s["session_key"] not in ticked and s["ts_utc"]:
            for key, gap in links.near(s.get("correlation_id"), parse_utc(s["ts_utc"])).items():
                known = out.setdefault(s["session_key"], {})
                known[key] = min(gap, known.get(key, gap))
    return out
