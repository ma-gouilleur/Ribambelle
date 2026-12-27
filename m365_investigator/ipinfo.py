"""Pays et ASN hors ligne à partir d'IPinfo Lite (copie du poste, tenue par references.py).

Le parquet contient ~3,9 millions de réseaux (« 8.8.8.0/24 », « 2001:4860::/96 »)
et des IP seules sans « /n ». Plutôt que l'extension inet de DuckDB (téléchargée
sur Internet au premier usage), on fait une recherche par préfixe le plus long :
pour chaque IP, on calcule en Python les réseaux qui la contiennent (33 en IPv4,
129 en IPv6) sous leur forme canonique, puis une seule requête DuckDB
« network IN (...) » parcourt le parquet. Le réseau le plus spécifique gagne.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import duckdb

from .case import patiently


class UnreadableBase(Exception):
    """La base ne s'ouvre pas : abîmée, sans une colonne attendue, ou tenue par un autre programme. Jamais l'erreur de DuckDB, dont le texte
    porte le chemin."""


def normalize_ip(value: str | None) -> str | None:
    """Forme canonique d'une IP, ou None si la valeur n'est pas une IP.

    Retire un port (« 192.0.2.1:443 », « [2001:db8::1]:443 ») et le préfixe
    IPv4-mapped (« ::ffff:192.0.2.1 »), comme le fait Hunt.sql de l'Analyzer.
    """
    if not value:
        return None
    text = str(value).strip()
    if text.startswith("[") and "]" in text:
        text = text[1 : text.index("]")]
    elif text.count(":") == 1 and "." in text:
        text = text.split(":", 1)[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.compressed


@contextmanager
def _reading(parquet: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    """Connexion pour lire le parquet ; UnreadableBase s'il ne s'ouvre pas."""
    try:
        patiently(lambda: open(parquet, "rb").close(), wait=0.2)
    except OSError:
        raise UnreadableBase() from None
    con = duckdb.connect()
    try:
        yield con
    except duckdb.OutOfMemoryException:  # le fichier n'y est pour rien
        raise
    except duckdb.Error:
        raise UnreadableBase() from None
    finally:
        con.close()


def count(parquet: Path, columns: tuple[str, ...]) -> int:
    """Nombre de réseaux d'une base qui a ces colonnes."""
    with _reading(parquet) as con:
        con.execute(f"SELECT {', '.join(columns)} FROM read_parquet(?) LIMIT 1", [str(parquet)]).fetchall()
        return con.execute("SELECT count(*) FROM read_parquet(?)", [str(parquet)]).fetchone()[0]


def operators(asns: list[str], parquet: Path) -> dict[str, str]:
    """{ASN: nom de son opérateur} ; aucune entrée pour un numéro absent du parquet."""
    asns = sorted(set(asns))
    if not asns:
        return {}
    with _reading(parquet) as con:
        return dict(con.execute(f"SELECT asn, min(as_name) FROM read_parquet(?) WHERE asn IN ({', '.join('?' for _ in asns)}) AND as_name IS NOT NULL GROUP BY asn",
                                [str(parquet), *asns]).fetchall())


def _candidates(ip: str) -> list[str]:
    addr = ipaddress.ip_address(ip)
    out = [addr.compressed]
    for plen in range(addr.max_prefixlen, -1, -1):
        out.append(ipaddress.ip_network(f"{addr}/{plen}", strict=False).with_prefixlen)
    return out


def lookup(ips: list[str], parquet: Path) -> dict[str, dict]:
    """Retourne {ip: {country_code, asn, as_name}} pour les IP trouvées ; aucune entrée pour une IP absente du parquet."""
    ips = sorted({ip for ip in ips if ip})
    if not ips:
        return {}
    rows = []
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        for cand in _candidates(ip):
            plen = int(cand.split("/")[1]) if "/" in cand else addr.max_prefixlen
            rows.append((ip, cand, plen))
    with _reading(parquet) as con:
        con.execute("CREATE TEMP TABLE cand(ip VARCHAR, network VARCHAR, plen INTEGER)")
        con.executemany("INSERT INTO cand VALUES (?, ?, ?)", rows)
        result = con.execute(
            """
            SELECT ip, country_code, asn, as_name FROM (
              SELECT c.ip, p.country_code, p.asn, p.as_name,
                     row_number() OVER (PARTITION BY c.ip ORDER BY c.plen DESC) AS rn
              FROM cand c JOIN read_parquet(?) p ON p.network = c.network
            ) WHERE rn = 1
            """,
            [str(parquet)],
        ).fetchall()
    return {
        ip: {"country_code": cc or None, "asn": asn or None, "as_name": name or None}
        for ip, cc, asn, name in result
    }
