"""Géolocalisation en ligne des IP sans pays Entra (VirusTotal, IPinfo, IPGeolocation, AbuseIPDB).

Les connexions tirées de l'UAL et l'activité ne portent que l'IP : leur pays et
leur ASN viennent du parquet IPinfo Lite, hors ligne. Ce module interroge en plus
des services en ligne, sur action explicite de l'analyste, et garde chaque
analyse dans enrichment/geo/<ip>.json. build_db relit ce cache sans jamais
appeler le réseau.

Une analyse est une preuve datée : elle s'ajoute à l'historique de l'IP, elle
ne remplace jamais la précédente. Chaque service vote avec sa réponse réussie
la plus récente, toutes analyses confondues.

Valeur retenue, séparément pour le pays et pour l'ASN : la plus votée parmi le
parquet (une voix) et les services qui l'ont donnée. À égalité, y compris quand
le parquet en fait partie, aucune valeur n'est retenue : l'égalité est gardée
telle quelle, et les règles de détection voient une valeur inconnue.

Une clé d'API n'apparaît jamais dans le cache, un message ou une erreur :
IPGeolocation la prend en paramètre d'URL, donc aucune URL n'est conservée.
"""

from __future__ import annotations

import ipaddress
import json
import math
import time
from collections import Counter
from collections.abc import Callable
from datetime import datetime
from email.utils import parsedate_to_datetime
from pathlib import Path

import duckdb
import httpx

from . import ipinfo, lookups, references
from . import sources as sources_mod
from .case import Case, CaseError, patiently, write_atomic
from .config import Config
from .stopping import StopSignal, TaskStopped
from .timeutil import to_iso, utcnow

FIELDS = ("country_code", "asn")
TIE_FIELDS = {"country_code": "country_tie", "asn": "asn_tie"}
ProgressFn = Callable[[dict], None]

# Réessais sur un 429 : délai de Retry-After s'il vaut au plus RETRY_MAX_WAIT,
# sinon (quota journalier, typiquement) arrêt du service pour le lot.
RETRY_MAX = 3
RETRY_DEFAULT_WAIT = 60
RETRY_MAX_WAIT = 300


def service_specs() -> dict[str, dict]:
    return sources_mod.load_sources()["geo_services"]


# --- Cache ---------------------------------------------------------------

def cache_dir(case: Case) -> Path:
    return case.root / "enrichment" / "geo"


def cache_path(case: Case, ip: str) -> Path:
    return cache_dir(case) / f"{ip.replace(':', '_')}.json"


def analyses_of(data: dict) -> list[dict]:
    """Analyses d'un fichier de cache, dans l'ordre chronologique.

    Un fichier à l'ancien format (queried_utc et services à la racine) se lit
    comme une seule analyse.
    """
    if isinstance(data.get("analyses"), list):
        return [a for a in data["analyses"] if isinstance(a, dict)]
    if isinstance(data.get("services"), dict):
        return [{"queried_utc": data.get("queried_utc"), "services": data["services"]}]
    return []


def _service_states(analyses: list[dict]) -> dict[str, dict]:
    """Par service : sa réponse ok la plus récente, sinon sa dernière réponse, avec la date de l'analyse."""
    out: dict[str, dict] = {}
    for a in analyses:
        for name, s in (a.get("services") or {}).items():
            previous = out.get(name)
            if s.get("status") == "ok" or not previous or previous.get("status") != "ok":
                out[name] = {**s, "queried_utc": a.get("queried_utc")}
    return out


def load_cache(case: Case) -> dict[str, dict]:
    """Par IP du cache : {"ip", "analyses", "services"} (services : état de chaque service)."""
    out: dict[str, dict] = {}
    folder = cache_dir(case)
    if not folder.exists():
        return out
    for path in sorted(folder.glob("*.json")):
        try:
            data = json.loads(patiently(path.read_bytes))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and data.get("ip"):
            analyses = analyses_of(data)
            out[data["ip"]] = {"ip": data["ip"], "analyses": analyses, "services": _service_states(analyses)}
    return out


def unreadable_files(case: Case) -> list[tuple[str, str]]:
    """(chemin, motif) des fichiers du cache qui ne se lisent pas : load_cache les ignore."""
    out = []
    for path in sorted(cache_dir(case).glob("*.json")) if cache_dir(case).exists() else []:
        try:
            valid = bool(json.loads(patiently(path.read_bytes)).get("ip"))
        except PermissionError:
            out.append((path.relative_to(case.root).as_posix(), "fichier bloqué"))
            continue
        except (OSError, ValueError, AttributeError):
            valid = False
        if not valid:
            out.append((path.relative_to(case.root).as_posix(), "contenu invalide"))
    return out


def is_analyzed(entry: dict) -> bool:
    """Au moins une analyse de l'IP contient une réponse ok."""
    return any(s.get("status") == "ok" for a in analyses_of(entry) for s in (a.get("services") or {}).values())


def _append_analysis(case: Case, ip: str, analysis: dict) -> None:
    """Ajoute une analyse à la fin du fichier de l'IP, sans toucher aux précédentes."""
    path = cache_path(case, ip)
    previous: list[dict] = []
    if path.exists():
        previous = analyses_of(json.loads(patiently(path.read_bytes)))
    data = {"ip": ip, "analyses": [*previous, analysis]}
    write_atomic(path, json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"))


# --- Normalisation -----------------------------------------------------------

def _get(data, path: str | None):
    if not path:
        return None
    for part in path.split("."):
        if not isinstance(data, dict):
            return None
        data = data.get(part)
    return data


def norm_country(value) -> str | None:
    """ISO 3166-1 alpha-2 en majuscules, sinon None."""
    if not isinstance(value, str):
        return None
    text = value.strip().upper()
    return text if len(text) == 2 and text.isalpha() else None


def norm_asn(value) -> str | None:
    """« AS<n> », à partir d'un entier ou d'un texte « AS15169 » / « 15169 »."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return f"AS{value}" if value > 0 else None
    if not isinstance(value, str):
        return None
    text = value.strip().upper().removeprefix("AS").strip()
    return f"AS{int(text)}" if text.isdigit() and int(text) > 0 else None


def parse_response(service: str, data) -> dict:
    spec = service_specs()[service]
    name = _get(data, spec.get("as_name_field"))
    return {
        "country_code": norm_country(_get(data, spec.get("country_field"))),
        "asn": norm_asn(_get(data, spec.get("asn_field"))),
        "as_name": name.strip() if isinstance(name, str) and name.strip() else None,
    }


# --- Vote --------------------------------------------------------------------

def tally(parquet_value: str | None, service_values: list[str | None]) -> tuple[str | None, list[str] | None]:
    """(valeur retenue, None), ou (None, valeurs à égalité triées). Une valeur absente ne vote pas."""
    counts = Counter(v for v in [parquet_value, *service_values] if v)
    if not counts:
        return None, None
    best = max(counts.values())
    winners = sorted(v for v, n in counts.items() if n == best)
    if len(winners) == 1:
        return winners[0], None
    return None, winners


def vote(parquet_value: str | None, service_values: list[str | None]) -> str | None:
    return tally(parquet_value, service_values)[0]


def _answers(entry: dict) -> dict[str, dict]:
    """Réponses qui votent : pour chaque service, sa réponse ok la plus récente."""
    return {name: s for name, s in _service_states(analyses_of(entry)).items() if s.get("status") == "ok"}


def retained(parquet: dict | None, entry: dict) -> dict:
    """Pays, ASN, nom d'ASN retenus pour une IP enrichie, et les égalités (country_tie, asn_tie)."""
    parquet = parquet or {}
    answers = _answers(entry)
    out: dict = {}
    for f in FIELDS:
        out[f], out[TIE_FIELDS[f]] = tally(parquet.get(f), [a.get(f) for a in answers.values()])
    out["as_name"] = None
    if out["asn"]:
        if parquet.get("asn") == out["asn"] and parquet.get("as_name"):
            out["as_name"] = parquet["as_name"]
        else:
            out["as_name"] = next((a["as_name"] for a in answers.values()
                                   if a.get("asn") == out["asn"] and a.get("as_name")), None)
    return out


def disagreement(parquet: dict | None, entry: dict) -> dict[str, bool]:
    """Par champ : True si le parquet et les services ne donnent pas tous la même valeur."""
    parquet = parquet or {}
    answers = _answers(entry)
    return {f: len({v for v in [parquet.get(f), *(a.get(f) for a in answers.values())] if v}) > 1
            for f in FIELDS}


# --- IP concernées -------------------------------------------------------------

def _is_global(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _rows(case: Case, sql: str) -> list[dict]:
    from . import db  # db importe ce module

    try:
        return db.query(case, sql)
    except duckdb.Error:  # base antérieure à cette version : table absente ; une base occupée, elle, se dit (ToolFileError)
        return []


def _graph_and_wanted(case: Case) -> tuple[set[str], set[str]]:
    graph = {r["ip"] for r in _rows(case, "SELECT DISTINCT ip FROM signins WHERE source = 'graph_signins'")}
    wanted = {r["ip"] for r in _rows(case, "SELECT DISTINCT ip FROM signins WHERE source <> 'graph_signins'")}
    for table in ("activity_ual", "application_ual"):  # montrées avec l'activité, et dans 4 Applications
        wanted |= {r["ip"] for r in _rows(case, f"SELECT DISTINCT client_ip AS ip FROM {table}")}
    return graph, wanted


def _eligible_ips(case: Case) -> set[str]:
    """IP sans pays Entra, cache ignoré : connexions hors Graph et ClientIP de l'activité.

    Exclues : IP non routables, et toute IP d'une connexion Graph (elle n'est
    jamais envoyée, même si l'activité la porte aussi).
    """
    graph, wanted = _graph_and_wanted(case)
    out = set()
    for value in wanted:
        ip = ipinfo.normalize_ip(value)
        if ip and _is_global(ip) and ip not in graph and value not in graph:
            out.add(ip)
    return out


def candidate_ips(case: Case, include_analyzed: bool = False) -> list[str]:
    """IP éligibles ; sans include_analyzed, hors IP déjà analysées (une réponse ok au moins)."""
    eligible = _eligible_ips(case)
    if not include_analyzed:
        analyzed = {ip for ip, entry in load_cache(case).items() if is_analyzed(entry)}
        eligible -= analyzed
    return sorted(eligible)


def _refusal(case: Case, value: str) -> str:
    ip = ipinfo.normalize_ip(value)
    if not ip:
        return f"« {value} » n'est pas une adresse IP"
    if not _is_global(ip):
        return f"{ip} n'est pas routable : jamais envoyée"
    graph, wanted = _graph_and_wanted(case)
    if ip in graph or value in graph:
        return f"{ip} est l'IP d'une connexion Graph (pays Entra) : jamais envoyée"
    if ip not in {ipinfo.normalize_ip(w) for w in wanted}:
        return f"{ip} ne figure ni dans les connexions sans pays Entra ni dans l'activité du dossier"
    return f"{ip} n'est pas candidate"


def plan(case: Case, keys: dict[str, str], include_analyzed: bool = False, ip: str | None = None) -> dict:
    """IP à envoyer et services. Avec ip : cette IP seule, analysée ou non ; CaseError si elle n'est pas éligible."""
    if ip is not None:
        norm = ipinfo.normalize_ip(ip)
        if not norm or norm not in _eligible_ips(case):
            raise CaseError(f"Réanalyse refusée : {_refusal(case, ip)}. Aucune IP envoyée.")
        ips = [norm]
    else:
        ips = candidate_ips(case, include_analyzed)
    services = [s for s in service_specs() if keys.get(s)]
    return {"ips": ips, "services": services, "skipped": [s for s in service_specs() if not keys.get(s)]}


def confirm_items(p: dict) -> list[dict]:
    specs = service_specs()
    labels = ", ".join(specs[s]["label"] for s in p["services"])
    n = len(p["ips"])
    sent = "1 adresse IP envoyée" if n == 1 else f"{n} adresses IP envoyées"
    items = [{"id": "geo_send",
              "text": f"{sent} à : {labels}. Ces services tiers {'la' if n == 1 else 'les'} verront."}]
    if p["skipped"]:
        items.append({"id": "geo_skipped",
                      "text": "Sans clé d'API, donc sautés : " + ", ".join(specs[s]["label"] for s in p["skipped"]) + "."})
    return items


# --- Appels ----------------------------------------------------------------------

def _scrub(value, key: str):
    """Retire la clé d'un texte ou d'une réponse, au cas où un service la renverrait."""
    if not key:
        return value
    if isinstance(value, str):
        return value.replace(key, "***")
    return json.loads(json.dumps(value).replace(json.dumps(key)[1:-1], "***"))


def _request(client: httpx.Client, spec: dict, ip: str, key: str) -> httpx.Response:
    headers = {"Accept": "application/json"}
    params = {}
    if spec.get("key_header"):
        headers[spec["key_header"]] = f"{spec.get('key_prefix') or ''}{key}"
    if spec.get("key_param"):
        params[spec["key_param"]] = key
    if spec.get("ip_param"):
        params[spec["ip_param"]] = ip
    url = spec["url"].replace("{ip}", ip)
    return client.get(url, headers=headers, params=params)


def _body(resp: httpx.Response):
    try:
        return resp.json()
    except ValueError:
        return resp.text[:2000]


def retry_wait(resp: httpx.Response, now: datetime) -> float:
    """Délai demandé par un 429 : Retry-After en secondes ou en date HTTP, sinon RETRY_DEFAULT_WAIT."""
    value = (resp.headers.get("Retry-After") or "").strip()
    if not value:
        return float(RETRY_DEFAULT_WAIT)
    if value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return float(RETRY_DEFAULT_WAIT)  # illisible : comme absent
    if when.tzinfo is None:
        return float(RETRY_DEFAULT_WAIT)
    return max(0.0, (when - now).total_seconds())


def run(
    case: Case,
    keys: dict[str, str],
    p: dict | None = None,
    on_progress: ProgressFn | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] = utcnow,
    on_answer: Callable[[], None] | None = None,
    stop: StopSignal | None = None,
) -> dict:
    """Interroge chaque service pour chaque IP du plan et ajoute une analyse au cache.

    Un 429 est réessayé après le délai demandé (RETRY_MAX fois au plus, par IP),
    sauf si ce délai dépasse RETRY_MAX_WAIT ; le service est alors arrêté pour
    le reste du lot. Un quota épuisé ou une clé refusée l'arrête sans réessai.
    Toute analyse qui a envoyé l'IP à un service est enregistrée, même sans
    réponse réussie. on_answer est appelée une fois, juste avant l'enregistrement
    de la première analyse qui a une réponse réussie. Un arrêt demandé enregistre
    les réponses déjà reçues pour l'IP en cours : elle a été envoyée.
    """
    p = p or plan(case, keys)
    stop = stop or StopSignal()
    progress = on_progress or (lambda event: None)
    specs = service_specs()
    stopped: dict[str, str] = {}
    calls = {s: 0 for s in p["services"]}
    left = {s: 0 for s in p["services"]}  # IP envoyées à chaque service, une fois chacune, quelle que soit la réponse
    enriched, unanswered = [], []
    cache_dir(case).mkdir(parents=True, exist_ok=True)
    with httpx.Client(transport=transport, timeout=30.0) as client:
        for n, ip in enumerate(p["ips"], start=1):
            out: dict[str, dict] = {}
            sent = False
            for name in p["services"]:
                spec, key = specs[name], keys[name]
                if name in stopped:
                    out[name] = {"status": "stopped", "error": stopped[name]}
                    continue
                if stop.is_set():
                    out[name] = {"status": "stopped", "error": "arrêt demandé"}
                    continue
                retries = 0
                left[name] += 1
                while True:
                    calls[name] += 1
                    sent = True
                    try:
                        resp = _request(client, spec, ip, key)
                    except httpx.HTTPError as exc:
                        out[name] = {"status": "error", "error": _scrub(f"{type(exc).__name__}: {exc}", key)}
                        break
                    body = _scrub(_body(resp), key)
                    if resp.status_code == 429:
                        wait = retry_wait(resp, now())
                        if wait > RETRY_MAX_WAIT:
                            stopped[name] = (f"HTTP 429 : nouvel essai demandé dans {math.ceil(wait)} s "
                                             f"(plus de {RETRY_MAX_WAIT} s, quota probablement épuisé), "
                                             "service arrêté pour ce lot")
                        elif retries >= RETRY_MAX:
                            stopped[name] = (f"HTTP 429 : limite toujours atteinte après {retries + 1} essais, "
                                             "service arrêté pour ce lot")
                        else:
                            retries += 1
                            progress({"type": "message", "text": f"{spec['label']} : limite atteinte, nouvel essai "
                                                                 f"dans {math.ceil(wait)} s ({retries}/{RETRY_MAX}).", "sent": dict(left)})
                            try:
                                stop.wait(wait, sleep)
                            except TaskStopped:
                                out[name] = {"status": "error", "http_status": 429, "raw": body, "error": "HTTP 429, arrêt demandé"}
                                break
                            continue
                    elif resp.status_code >= 400 and "quota" in json.dumps(body, ensure_ascii=False).lower():
                        stopped[name] = f"HTTP {resp.status_code} : quota atteint, service arrêté pour ce lot"
                    elif resp.status_code in (401, 403):
                        stopped[name] = f"HTTP {resp.status_code} : clé refusée, service arrêté pour ce lot"
                    if name in stopped:
                        out[name] = {"status": "stopped", "http_status": resp.status_code, "raw": body,
                                     "error": stopped[name]}
                        progress({"type": "message", "text": f"{spec['label']} : {stopped[name]}."})
                    elif resp.status_code >= 400:
                        out[name] = {"status": "error", "http_status": resp.status_code, "raw": body,
                                     "error": f"HTTP {resp.status_code}"}
                    else:
                        out[name] = {"status": "ok", "http_status": resp.status_code, "raw": body,
                                     **parse_response(name, body)}
                    break
            for name in p["skipped"]:
                out[name] = {"status": "skipped", "error": "aucune clé d'API enregistrée"}
            answered = any(s["status"] == "ok" for s in out.values())
            if answered and not enriched and on_answer:
                on_answer()
            if sent:
                _append_analysis(case, ip, {"queried_utc": to_iso(now()), "services": out})
            if answered:
                enriched.append(ip)
            else:
                unanswered.append(ip)
            progress({"type": "message", "text": f"Géolocalisation : {n} / {len(p['ips'])} IP.", "sent": dict(left)})
            if n < len(p["ips"]) or any(s.get("error") == "arrêt demandé" for s in out.values()):
                stop.check()
    return {
        "ips": len(p["ips"]),
        "enriched": enriched,
        "unanswered": unanswered,
        "services": {s: {"label": specs[s]["label"], "calls": calls[s], "stopped": stopped.get(s)} for s in p["services"]},
        "skipped": [{"service": s, "label": specs[s]["label"], "reason": "aucune clé d'API enregistrée"} for s in p["skipped"]],
    }


# --- Affichage ---------------------------------------------------------------------

def view(case: Case, cfg: Config) -> dict[str, dict]:
    """Par IP du cache : chaque service, la base IPinfo telle que le dossier l'a lue, la valeur retenue ou l'égalité, et l'historique."""
    cache, values = load_cache(case), lookups.kept(case)
    geo = {ip: {k: found[k] for k in ("country_code", "asn", "as_name")} for ip in cache if (found := values.ip(ip)) and (found["country_code"] or found["asn"])}
    lost = references.problem(cfg, references.IPINFO) if any(values.ip(ip) is None for ip in cache) else None
    specs = service_specs()
    label = lambda name: specs.get(name, {}).get("label", name)  # noqa: E731
    out = {}
    for ip, entry in cache.items():
        services = {}
        for name, s in entry["services"].items():
            services[name] = {"label": label(name), "status": s.get("status"),
                              "country_code": s.get("country_code"), "asn": s.get("asn"),
                              "as_name": s.get("as_name"), "error": s.get("error"),
                              "queried_utc": s.get("queried_utc")}
        analyses = [{"queried_utc": a.get("queried_utc"),
                     "services": {name: {"label": label(name), "status": s.get("status")}
                                  for name, s in (a.get("services") or {}).items()}}
                    for a in entry["analyses"]]
        out[ip] = {"ip": ip, "queried_utc": analyses[-1]["queried_utc"] if analyses else None,
                   "analyzed": is_analyzed(entry), "services": services, "analyses": analyses,
                   "parquet": geo.get(ip), "parquet_error": f"base IPinfo {lost}" if lost and values.ip(ip) is None else None, "retained": retained(geo.get(ip), entry),
                   "disagreement": disagreement(geo.get(ip), entry)}
    return out
