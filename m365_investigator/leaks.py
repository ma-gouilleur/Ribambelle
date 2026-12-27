"""Recherche de fuites : Have I Been Pwned, sur action explicite et confirmée.

Seul l'UPN du dossier est envoyé, jamais un alias : c'est une donnée personnelle
du client, transmise à un tiers. Chaque réponse (code HTTP et corps, sans les
en-têtes de la requête, donc sans la clé) est gardée dans
enrichment/hibp/<horodatage>.json et n'est jamais écrasée ; la vue montre la
plus récente. Un 404 n'est pas une erreur : « the email address could not be
found and has therefore not been pwned ».
"""

from __future__ import annotations

import json
import math
import time
import urllib.parse
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

import httpx

from . import geo_online
from . import sources as sources_mod
from .case import Case, CaseError
from .timeutil import run_ts, to_iso, utcnow

SERVICE = "hibp"
NO_KEY = ("aucune clé d'API hibp enregistrée : l'ajouter dans « Données de référence », en haut de la page, ou par « keys set hibp ». "
          "Rien n'a été envoyé.")
NO_LEAK = "aucune fuite connue de HIBP"
NOT_QUERIED = "Have I Been Pwned non interrogé pour ce dossier"
BREACH_COLUMNS = ["name", "title", "domain", "breach_date", "added_date", "pwn_count", "data_classes", "is_verified",
                  "queried_utc"]


def spec() -> dict:
    return sources_mod.load_sources()["leak_services"][SERVICE]


def hibp_dir(case: Case) -> Path:
    return case.root / "enrichment" / "hibp"


def confirm_items(case: Case) -> list[dict]:
    return [{"id": "hibp_send",
             "text": f"L'adresse {case.info.upn} sera envoyée à Have I Been Pwned (haveibeenpwned.com), qui la verra."}]


def _save(case: Case, now: datetime, status: int, body) -> Path:
    folder = hibp_dir(case)
    folder.mkdir(parents=True, exist_ok=True)
    base, k = run_ts(now), 2
    path = folder / f"{base}.json"
    while path.exists():
        path, k = folder / f"{base}-{k}.json", k + 1
    data = {"queried_utc": to_iso(now), "account": case.info.upn, "http_status": status, "body": body}
    with open(path, "x", encoding="utf-8") as fh:  # « x » : une réponse n'est jamais écrasée
        fh.write(json.dumps(data, ensure_ascii=False, indent=2))
    return path


def run_hibp(case: Case, keys: dict[str, str], confirm: Callable[[list[dict]], bool],
             transport: httpx.BaseTransport | None = None, sleep: Callable[[float], None] | None = None,
             now: Callable[[], datetime] = utcnow, on_progress: Callable[[dict], None] | None = None) -> dict:
    """Interroge breachedAccount pour l'UPN du dossier ; renvoie la vue de la réponse enregistrée.

    Sans clé hibp : CaseError, aucun appel. Sans confirmation :
    ConfirmationRefused, aucun appel. Un 429 est réessayé après retry-after,
    comme la géolocalisation en ligne.
    """
    from .runner import ConfirmationRefused  # runner n'importe pas ce module au chargement

    key = keys.get(SERVICE)
    if not key:
        raise CaseError(NO_KEY)
    items = confirm_items(case)
    if not confirm(items):
        raise ConfirmationRefused(items, "Recherche HIBP annulée : rien n'a été envoyé.")
    s = spec()
    progress = on_progress or (lambda event: None)
    url = s["url"].replace("{account}", urllib.parse.quote(case.info.upn, safe=""))
    headers = {s["key_header"]: key, "user-agent": s["user_agent"], "Accept": "application/json"}
    sleep = sleep or time.sleep
    retries = 0
    progress({"type": "hibp", "text": "Adresse du compte envoyée à Have I Been Pwned."})
    with httpx.Client(transport=transport, timeout=30.0) as client:
        while True:
            try:
                resp = client.get(url, headers=headers, params=s.get("params") or {})
            except httpx.HTTPError as exc:
                raise CaseError(f"Have I Been Pwned injoignable : {type(exc).__name__}") from None
            if resp.status_code == 429 and retries < geo_online.RETRY_MAX:
                wait = geo_online.retry_wait(resp, now())
                if wait <= geo_online.RETRY_MAX_WAIT:
                    retries += 1
                    progress({"type": "message", "text": f"Have I Been Pwned : limite atteinte, nouvel essai dans "
                                                         f"{math.ceil(wait)} s ({retries}/{geo_online.RETRY_MAX})."})
                    sleep(wait)
                    continue
            break
    body = geo_online._scrub(geo_online._body(resp) if resp.content else None, key)
    _save(case, now(), resp.status_code, body)
    return view(case)


def latest(case: Case) -> dict | None:
    folder = hibp_dir(case)
    files = sorted(folder.glob("*.json")) if folder.exists() else []
    # Tri sur l'horodatage puis le suffixe -2, -3… d'une seconde déjà prise.
    files.sort(key=lambda p: (p.stem.split("-")[0], int(p.stem.split("-")[1]) if "-" in p.stem else 1))
    return json.loads(files[-1].read_text(encoding="utf-8")) if files else None


def view(case: Case) -> dict:
    """Dernière réponse : fuites (une ligne chacune), texte d'état, attribution exigée par HIBP."""
    s = spec()
    data = latest(case)
    out = {"attribution": s["attribution"], "attribution_url": s["attribution_url"], "queried_utc": None,
           "http_status": None, "rows": [], "notice": NOT_QUERIED}
    if data is None:
        return out
    out.update(queried_utc=data["queried_utc"], http_status=data["http_status"])
    status, body = data["http_status"], data.get("body")
    if status == 404:
        out["notice"] = NO_LEAK
    elif status == 200 and isinstance(body, list):
        out["rows"] = [{"name": b.get("Name"), "title": b.get("Title"), "domain": b.get("Domain") or None,
                        "breach_date": b.get("BreachDate"), "added_date": b.get("AddedDate"),
                        "pwn_count": b.get("PwnCount"), "data_classes": b.get("DataClasses") or [],
                        "is_verified": b.get("IsVerified"), "queried_utc": data["queried_utc"],
                        # Clé de la ligne (export des lignes affichées du point d'entrée) ; hors des colonnes.
                        "item_key": f"leak:{b.get('Name') or ''}"}
                       for b in body if isinstance(b, dict)]
        out["notice"] = f"{len(out['rows'])} fuite(s) connue(s) de HIBP"
    else:
        detail = body.get("message") if isinstance(body, dict) else body
        out["notice"] = f"Have I Been Pwned : erreur HTTP {status}" + (f" ({detail})" if detail else "")
    return out
