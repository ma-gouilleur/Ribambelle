"""Enrichissement d'IP par Mourineez (API locale de l'utilisateur).

Appel : POST {mourineez_url}/run/IP?format=json, body {"IP": "<ip>"}. Le score
est dans results[0].summary. Un appel peut prendre plusieurs secondes (environ
14 services tiers interrogés), d'où un délai d'attente large.

La réponse est décodée explicitement en UTF-8 :  Le cache est le corps brut, octet pour octet, dans
enrichment/ip/<ip>.json."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import httpx

from .case import Case


class MourineezError(Exception):
    pass


def cache_path(case: Case, ip: str) -> Path:
    # « : » est interdit dans un nom de fichier Windows (IPv6).
    return case.enrichment_dir / f"{ip.replace(':', '_')}.json"


def parse(body: bytes) -> dict:
    """Extrait le résumé d'une réponse Mourineez.

    Retourne {"summary": {...} | None, "raw": <JSON complet>}. Sans summary,
    l'interface affiche le JSON brut.
    """
    data = json.loads(body.decode("utf-8"))
    summary = None
    results = data.get("results") if isinstance(data, dict) else None
    if isinstance(results, list) and results and isinstance(results[0], dict):
        s = results[0].get("summary")
        if isinstance(s, dict):
            summary = {k: s.get(k) for k in ("score", "verdict", "verdict_label", "level", "signals")}
    return {"summary": summary, "raw": data}


def enrich_ip(
    case: Case,
    ip: str,
    base_url: str,
    refresh: bool = False,
    transport: httpx.BaseTransport | None = None,
    timeout: float = 180.0,
) -> dict:
    try:
        ip = ipaddress.ip_address(ip.strip()).compressed
    except ValueError:
        raise MourineezError(f"IP invalide : {ip!r}") from None
    path = cache_path(case, ip)
    if path.exists() and not refresh:
        result = parse(path.read_bytes())
        result["cached"] = True
        result["ip"] = ip
        return result
    try:
        with httpx.Client(transport=transport, timeout=timeout) as client:
            resp = client.post(f"{base_url}/run/IP", params={"format": "json"}, json={"IP": ip})
    except httpx.HTTPError as exc:
        raise MourineezError(f"Mourineez injoignable sur {base_url} : {exc}") from exc
    if resp.status_code >= 400:
        raise MourineezError(f"Mourineez a répondu HTTP {resp.status_code} : {resp.content[:300].decode('utf-8', 'replace')}")
    body = resp.content
    result = parse(body)  # valide le JSON avant de l'écrire en cache
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    result["cached"] = False
    result["ip"] = ip
    return result
