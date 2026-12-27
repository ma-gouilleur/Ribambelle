"""Réseau d'où une session a servi, comparé à ceux de ses connexions.

La règle unknown_network, calculée avec la base, et le bloc « Suivi de la session », calculé à la lecture, lisent la même fonction. Le
réseau d'une connexion est celui d'Entra et celui d'IPinfo pour son IP : les deux comptent. Celui d'un événement vient d'IPinfo, tel que le
dossier l'a gardé.
"""

from __future__ import annotations

from collections.abc import Iterable

from .lookups import NOT_READ, Values

RULE = "unknown_network"
Network = tuple[str, str | None]  # (ASN, nom de l'opérateur)


def _fold(name: str | None) -> str:
    return (name or "").strip().casefold()


class Networks:
    def __init__(self, values: Values, ignored: Iterable[str]):
        self._values = values
        self._ignored = tuple(_fold(name) for name in ignored)

    def of_ip(self, ip: str | None) -> Network | None:
        found = self._values.ip(ip) or {}
        return (found["asn"], found.get("as_name")) if found.get("asn") else None

    def of_signin(self, signin: dict) -> list[Network]:
        """Réseaux d'une connexion, celui d'Entra d'abord."""
        said = signin.get("as_name")
        out = [(signin["asn"], self._values.operator(signin["asn"]) or (None if (said or "").startswith(NOT_READ) else said))] if signin.get("asn") else []
        return out + [n for n in (self.of_ip(signin.get("ip")),) if n and n not in out]

    def unknown(self, signins: Iterable[dict], used: Iterable[tuple[str | None, object]], logged: Iterable[str | None] = ()) -> dict[Network, list]:
        """{réseau: événements} de used, [(ip, événement)], venus d'un réseau qu'aucune connexion n'a. logged : IP des connexions que seul l'audit
        unifié a données."""
        known = [n for s in signins for n in self.of_signin(s)] + [n for ip in logged if (n := self.of_ip(ip))]
        if not known:
            return {}
        asns, names = {asn for asn, _ in known}, {_fold(name) for _, name in known if name}
        out: dict[Network, list] = {}
        for ip, event in used:
            network = self.of_ip(ip)
            if network is None or network[0] in asns or _fold(network[1]) in names or _fold(network[1]).startswith(self._ignored):
                continue
            out.setdefault(network, []).append(event)
        return out


def said(network: Network) -> str:
    """« Proton AG (AS62371) »."""
    asn, name = network
    return f"{name} ({asn})" if name else asn
